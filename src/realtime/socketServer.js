const { randomUUID } = require('node:crypto');
const { Server } = require('socket.io');
const { z } = require('zod');
const { createMatchmakingService } = require('../services/matchmaking.service');
const { isAllowedOrigin } = require('../utils/allowedOrigin');

const messageSchema = z.object({
  text: z.string().trim().min(1).max(2_000),
}).strict();
const typingSchema = z.object({
  roomId: z.string().uuid(),
  isTyping: z.boolean(),
}).strict();
const mediaStateSchema = z.object({
  roomId: z.string().uuid(),
  cameraEnabled: z.boolean(),
}).strict();
const chatModeSchema = z.object({
  type: z.enum(['video', 'text']),
}).strict();

function createDescriptionSchema(type) {
  return z.object({
    type: z.literal(type),
    sdp: z.string().min(1).max(100_000),
  }).strict();
}

const candidateSchema = z.object({
  candidate: z.string().min(1).max(10_000),
  sdpMid: z.string().max(256).nullable().optional(),
  sdpMLineIndex: z.number().int().min(0).nullable().optional(),
  usernameFragment: z.string().max(256).nullable().optional(),
}).strict();

function createSignalEnvelopeSchema(signalSchema) {
  return z.object({
    roomId: z.string().uuid(),
    signal: signalSchema,
  }).strict();
}

const EVENT_LIMITS = {
  'match:start': { limit: 5, windowMs: 10_000 },
  'match:next': { limit: 5, windowMs: 10_000 },
  'match:cancel': { limit: 10, windowMs: 10_000 },
  'chat:send': { limit: 30, windowMs: 10_000 },
  'chat:typing': { limit: 20, windowMs: 10_000 },
  'media:state': { limit: 20, windowMs: 10_000 },
  'webrtc:offer': { limit: 10, windowMs: 10_000 },
  'webrtc:answer': { limit: 10, windowMs: 10_000 },
  'webrtc:ice-candidate': { limit: 60, windowMs: 10_000 },
};

function socketError(socket, code, message) {
  socket.emit('server:error', { code, message });
}

function createSocketServer(httpServer, {
  config,
  matchmaking,
  tokenService,
  tracking,
  logger,
}) {
  const io = new Server(httpServer, {
    cors: {
      origin(origin, callback) {
        if (isAllowedOrigin(origin, config)) return callback(null, true);
        return callback(new Error('Origin is not allowed.'));
      },
      methods: ['GET', 'POST'],
    },
    maxHttpBufferSize: 1_000_000,
    transports: ['websocket', 'polling'],
  });
  const matcher = matchmaking || createMatchmakingService();
  const activeGuests = new Map();
  const eventCounts = new Map();
  const conversationStartPromises = new Map();

  function publishOnlineCount() {
    const event = { online: activeGuests.size };
    io.emit('presence:count', event);
  }

  io.use((socket, next) => {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (typeof token !== 'string' || !token) {
      return next(new Error('A guest session is required.'));
    }
    try {
      const guest = tokenService.verifyGuestToken(token);
      socket.data.guestId = guest.sub;
      return next();
    } catch (error) {
      return next(error);
    }
  });

  io.on('connection', (socket) => {
    const guestId = socket.data.guestId;
    socket.join(`guest:${guestId}`);
    activeGuests.set(guestId, (activeGuests.get(guestId) || 0) + 1);
    publishOnlineCount();
    tracking?.registerSocket(socket);
    const connectionTracking = tracking
      ? tracking.recordConnected(socket).catch((error) => {
        logger.error({ err: error, eventName: 'user:connected' }, 'Activity tracking failed');
      })
      : Promise.resolve();
    socket.data.trackingConnectionPromise = connectionTracking;

    function trackConversationStart(match, type) {
      if (!tracking) return;
      const startPromise = tracking.recordConversationStarted({
        roomId: match.roomId,
        userIds: [guestId, match.peerId],
        type,
      }).catch((error) => {
        logger.error({ err: error, eventName: 'conversation:started' }, 'Conversation tracking failed');
      });
      conversationStartPromises.set(match.roomId, startPromise);
    }

    function trackConversationEnd(roomId, reason) {
      if (!tracking || !roomId) return;
      const startPromise = conversationStartPromises.get(roomId) || Promise.resolve();
      startPromise.then(() => tracking.recordConversationEnded(roomId, reason))
        .catch((error) => {
          logger.error({ err: error, eventName: 'conversation:ended' }, 'Conversation tracking failed');
        })
        .finally(() => conversationStartPromises.delete(roomId));
    }

    function enforceRateLimit(eventName) {
      const rule = EVENT_LIMITS[eventName];
      if (!rule) return true;

      const key = `${guestId}:${eventName}`;
      const now = Date.now();
      const current = eventCounts.get(key);
      if (!current || now - current.startedAt >= rule.windowMs) {
        eventCounts.set(key, { startedAt: now, count: 1 });
        return true;
      }
      current.count += 1;
      return current.count <= rule.limit;
    }

    function onEvent(eventName, handler) {
      socket.on(eventName, async (payload) => {
        try {
          if (!enforceRateLimit(eventName)) {
            socketError(socket, 'RATE_LIMITED', 'Too many requests. Please wait a moment.');
            return;
          }
          await handler(payload);
        } catch (error) {
          logger.error({ err: error, eventName, guestId }, 'Socket event failed');
          socketError(socket, 'SERVER_ERROR', 'The request could not be completed.');
        }
      });
    }

    function notifyPeerDisconnected(peerId, roomId, reason) {
      if (peerId) io.to(`guest:${peerId}`).emit('match:ended', { roomId, reason });
    }

    async function startMatching(type = 'text') {
      const result = matcher.start(guestId, type);
      if (result.status === 'waiting') {
        socket.emit('match:waiting');
        return;
      }
      if (result.status === 'mode-conflict') {
        socketError(socket, 'CHAT_MODE_MISMATCH', 'This guest session already has an active conversation in another chat mode.');
        return;
      }
      if (result.status === 'active') {
        socket.emit('match:found', result.match);
        return;
      }

      const { peerId, roomId } = result.match;
      trackConversationStart({ peerId, roomId }, type);
      io.to(`guest:${peerId}`).emit('match:found', { peerId: guestId, roomId });
      socket.emit('match:found', { peerId, roomId });
    }

    onEvent('match:start', async (payload) => {
      const parsed = chatModeSchema.safeParse(payload === undefined ? { type: 'text' } : payload);
      if (!parsed.success) {
        socketError(socket, 'INVALID_CHAT_MODE', 'Select a valid chat type before matching.');
        return;
      }
      socket.data.chatType = parsed.data.type;
      await startMatching(parsed.data.type);
    });

    onEvent('match:next', async () => {
      const previousMatch = matcher.cancel(guestId);
      trackConversationEnd(previousMatch.roomId, 'next');
      notifyPeerDisconnected(previousMatch.peerId, previousMatch.roomId, 'peer-left');
      socket.emit('match:ended', { roomId: previousMatch.roomId, reason: 'next' });
      await startMatching(socket.data.chatType || 'text');
    });

    onEvent('match:cancel', async () => {
      const match = matcher.cancel(guestId);
      trackConversationEnd(match.roomId, 'cancelled');
      socket.emit('match:ended', { roomId: match.roomId, reason: 'cancelled' });
      notifyPeerDisconnected(match.peerId, match.roomId, 'peer-left');
    });

    onEvent('chat:send', async (payload) => {
      const parsed = messageSchema.safeParse(payload);
      if (!parsed.success) {
        socketError(socket, 'INVALID_MESSAGE', 'Message must contain 1 to 2000 characters.');
        return;
      }

      const match = matcher.getMatch(guestId);
      if (!match) {
        socketError(socket, 'NOT_MATCHED', 'You need an active conversation to send messages.');
        return;
      }

      io.to(`guest:${match.peerId}`).emit('chat:message', {
        id: randomUUID(),
        text: parsed.data.text,
        sentAt: new Date().toISOString(),
      });
    });

    onEvent('chat:typing', async (payload) => {
      const parsed = typingSchema.safeParse(payload);
      if (!parsed.success) {
        socketError(socket, 'INVALID_TYPING_STATE', 'The typing state is invalid.');
        return;
      }

      const match = matcher.getMatch(guestId);
      if (!match) {
        socketError(socket, 'NOT_MATCHED', 'Typing state requires an active conversation.');
        return;
      }
      if (match.roomId !== parsed.data.roomId) {
        socketError(socket, 'STALE_SIGNAL', 'This typing state belongs to an ended conversation.');
        return;
      }

      io.to(`guest:${match.peerId}`).emit('chat:typing', {
        roomId: match.roomId,
        isTyping: parsed.data.isTyping,
      });
    });

    onEvent('media:state', async (payload) => {
      const parsed = mediaStateSchema.safeParse(payload);
      if (!parsed.success) {
        socketError(socket, 'INVALID_MEDIA_STATE', 'The camera state is invalid.');
        return;
      }

      const match = matcher.getMatch(guestId);
      if (!match) {
        socketError(socket, 'NOT_MATCHED', 'Camera state requires an active conversation.');
        return;
      }
      if (match.roomId !== parsed.data.roomId) {
        socketError(socket, 'STALE_SIGNAL', 'This camera state belongs to an ended conversation.');
        return;
      }

      io.to(`guest:${match.peerId}`).emit('media:state', {
        roomId: match.roomId,
        cameraEnabled: parsed.data.cameraEnabled,
      });
    });

    for (const [eventName, schema] of [
      ['webrtc:offer', createSignalEnvelopeSchema(createDescriptionSchema('offer'))],
      ['webrtc:answer', createSignalEnvelopeSchema(createDescriptionSchema('answer'))],
      ['webrtc:ice-candidate', createSignalEnvelopeSchema(candidateSchema)],
    ]) {
      onEvent(eventName, async (payload) => {
        const parsed = schema.safeParse(payload);
        if (!parsed.success) {
          socketError(socket, 'INVALID_SIGNAL', 'The WebRTC signal is invalid.');
          return;
        }

        const match = matcher.getMatch(guestId);
        if (!match) {
          socketError(socket, 'NOT_MATCHED', 'Signaling requires an active conversation.');
          return;
        }
        if (match.roomId !== parsed.data.roomId) {
          socketError(socket, 'STALE_SIGNAL', 'This WebRTC signal belongs to an ended conversation.');
          return;
        }

        io.to(`guest:${match.peerId}`).emit(eventName, {
          roomId: match.roomId,
          signal: parsed.data.signal,
        });
      });
    }

    socket.on('disconnect', () => {
      const socketCount = (activeGuests.get(guestId) || 1) - 1;
      if (socketCount > 0) {
        activeGuests.set(guestId, socketCount);
      } else {
        activeGuests.delete(guestId);
        for (const key of eventCounts.keys()) {
          if (key.startsWith(`${guestId}:`)) eventCounts.delete(key);
        }
        const match = matcher.cancel(guestId);
        trackConversationEnd(match.roomId, 'peer-disconnected');
        notifyPeerDisconnected(match.peerId, match.roomId, 'peer-left');
      }
      const disconnectTracking = Promise.resolve(socket.data.trackingConnectionPromise)
        .then(() => tracking?.recordDisconnected(socket, 'socket-disconnected'));
      socket.data.trackingDisconnectPromise = disconnectTracking;
      disconnectTracking
        .catch((error) => {
          logger.error({ err: error, eventName: 'user:disconnected' }, 'Activity tracking failed');
        })
        .finally(() => tracking?.unregisterSocket(socket))
        .finally(() => {
          delete socket.data.trackingConnectionPromise;
          delete socket.data.trackingDisconnectPromise;
        });
      publishOnlineCount();
    });
  });

  return io;
}

module.exports = { createSocketServer };
