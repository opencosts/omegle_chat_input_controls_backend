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
  'session:heartbeat': { limit: 1, windowMs: 10_000 },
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
  adminAuth,
  adminData,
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
  const heartbeatSockets = new Map();
  const eventCounts = new Map();
  const conversationStartPromises = new Map();
  let lastPublishedOnlineCount = -1;

  function publishOnlineCount() {
    const now = Date.now();
    const activeUserIds = new Set();
    for (const [socketId, heartbeat] of heartbeatSockets) {
      if (now - heartbeat.lastHeartbeatAt > 60_000) {
        heartbeatSockets.delete(socketId);
      } else {
        activeUserIds.add(heartbeat.guestId);
      }
    }
    const online = activeUserIds.size;
    if (online === lastPublishedOnlineCount) return;
    lastPublishedOnlineCount = online;
    const event = { online };
    io.emit('presence:count', event);
  }

  io.use((socket, next) => {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (typeof token !== 'string' || !token) return next(new Error('A guest session is required.'));
    let guest;
    try {
      guest = tokenService.verifyGuestToken(token);
    } catch (error) {
      return next(error);
    }
    socket.data.guestId = guest.sub;
    Promise.resolve(tracking?.recordSecurityIp?.(socket)).then(
      () => next(),
      (error) => {
        logger.error({ err: error, eventName: 'security:ip-capture' }, 'Guest connection security logging failed');
        const knownFailureCodes = {
          'Security IP history storage is not configured.': 'SECURITY_IP_STORAGE_UNCONFIGURED',
          'The direct peer address is not globally routable.': 'SECURITY_IP_ADDRESS_UNAVAILABLE',
          'The configured proxy did not provide a valid public client address.': 'SECURITY_IP_PROXY_HEADERS_INVALID',
          'Security IP encryption is not configured.': 'SECURITY_IP_ENCRYPTION_UNCONFIGURED',
        };
        const socketError = new Error('The guest session could not be securely initialized.');
        socketError.data = {
          code: knownFailureCodes[error?.message] || 'SECURITY_IP_CAPTURE_FAILED',
        };
        next(socketError);
      },
    );
  });

  io.on('connection', (socket) => {
    const guestId = socket.data.guestId;
    socket.data.connectedAt = new Date();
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

    onEvent('session:heartbeat', async () => {
      await socket.data.trackingConnectionPromise;
      if (!socket.connected) return;
      heartbeatSockets.set(socket.id, {
        guestId,
        lastHeartbeatAt: Date.now(),
      });
      await tracking?.recordSecurityHeartbeat?.(socket);
      await tracking?.recordHeartbeat?.(socket);
      publishOnlineCount();
    });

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

      const key = `${eventName === 'session:heartbeat' ? socket.id : guestId}:${eventName}`;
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
      heartbeatSockets.delete(socket.id);
      socket.data.lastHeartbeatAt = null;
      const socketCount = (activeGuests.get(guestId) || 1) - 1;
      if (socketCount > 0) {
        activeGuests.set(guestId, socketCount);
      } else {
        activeGuests.delete(guestId);
        const match = matcher.cancel(guestId);
        trackConversationEnd(match.roomId, 'peer-disconnected');
        notifyPeerDisconnected(match.peerId, match.roomId, 'peer-left');
      }
      for (const key of eventCounts.keys()) {
        if (key.startsWith(`${socket.id}:`)) eventCounts.delete(key);
        if (socketCount <= 0 && key.startsWith(`${guestId}:`)) eventCounts.delete(key);
      }
      const disconnectTracking = Promise.resolve(socket.data.trackingConnectionPromise)
        .then(() => Promise.all([
          tracking?.recordDisconnected(socket, 'socket-disconnected'),
          tracking?.recordSecurityDisconnected?.(socket),
        ]));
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

  if (adminAuth && adminData) {
    const adminNamespace = io.of('/admin');
    const adminSocketAttempts = new Map();
    adminNamespace.use((socket, next) => {
      const admin = adminAuth.verifySocketToken(socket.handshake.auth?.token);
      if (!admin) {
        next(new Error('An administrator session is required.'));
        return;
      }
      const now = Date.now();
      const current = adminSocketAttempts.get(admin.subject);
      if (current && now - current.startedAt < 60_000 && current.count >= 30) {
        next(new Error('Too many administrator dashboard connections.'));
        return;
      }
      adminSocketAttempts.set(admin.subject, current && now - current.startedAt < 60_000
        ? { ...current, count: current.count + 1 }
        : { startedAt: now, count: 1 });
      socket.data.admin = admin;
      next();
    });

    let statsInterval;
    async function publishAdminStats() {
      if (!adminNamespace.sockets.size) return;
      try {
        adminNamespace.emit('dashboard:stats', await adminData.getRealtimeDashboard());
      } catch (error) {
        logger.error({ err: error, eventName: 'dashboard:stats' }, 'Admin dashboard update failed');
        adminNamespace.emit('dashboard:stats:error', {
          message: 'Live dashboard statistics could not be loaded.',
        });
      }
      try {
        adminNamespace.emit('dashboard:active-users', {
          items: await adminData.getActiveUsers(),
          updatedAt: new Date().toISOString(),
        });
      } catch (error) {
        logger.error({ err: error, eventName: 'dashboard:active-users' }, 'Admin active user update failed');
        adminNamespace.emit('dashboard:active-users:error', {
          message: 'The active user list could not be loaded.',
        });
      }
    }

    adminNamespace.on('connection', (socket) => {
      const tokenExpiresIn = socket.data.admin.expiresAt - Date.now();
      const tokenExpiryTimer = Number.isFinite(tokenExpiresIn) && tokenExpiresIn > 0
        ? setTimeout(() => socket.disconnect(true), tokenExpiresIn)
        : null;
      tokenExpiryTimer?.unref?.();
      adminAuth.recordAudit(socket.data.admin.subject, 'admin:dashboard:stream:connected')
        .catch((error) => logger.error({ err: error, adminId: socket.data.admin.subject }, 'Admin dashboard audit failed'));
      socket.on('disconnect', () => {
        if (tokenExpiryTimer) clearTimeout(tokenExpiryTimer);
        adminAuth.recordAudit(socket.data.admin.subject, 'admin:dashboard:stream:disconnected')
          .catch((error) => logger.error({ err: error, adminId: socket.data.admin.subject }, 'Admin dashboard audit failed'));
        if (!adminNamespace.sockets.size && statsInterval) {
          clearInterval(statsInterval);
          statsInterval = null;
        }
      });
      publishAdminStats();
      if (!statsInterval) {
        statsInterval = setInterval(publishAdminStats, 10_000);
        statsInterval.unref?.();
      }
    });
  }

  const presenceInterval = setInterval(publishOnlineCount, 15_000);
  presenceInterval.unref?.();

  return io;
}

module.exports = { createSocketServer };
