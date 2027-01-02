const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { io: createClient } = require('socket.io-client');
const { createSocketServer } = require('../src/realtime/socketServer');
const { createGuestTokenService } = require('../src/services/guestToken.service');
const { createMatchmakingService } = require('../src/services/matchmaking.service');

const config = {
  clientOrigins: ['http://localhost:5173'],
  jwtSecret: 'a-test-only-secret-with-at-least-thirty-two-characters',
  jwtIssuer: 'stranger-chat-api',
  jwtAudience: 'stranger-chat-client',
  guestTokenTtl: '1h',
};
const logger = { error() {} };

function waitFor(socket, event) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error(`Timed out waiting for ${event}`)), 5_000);
    socket.once(event, (payload) => {
      clearTimeout(timeout);
      resolve(payload);
    });
  });
}

test('matched guests exchange messages and WebRTC signals only through their match', async () => {
  const tokenService = createGuestTokenService(config);
  const firstSession = tokenService.issueGuestToken();
  const secondSession = tokenService.issueGuestToken();
  const httpServer = http.createServer();
  const ioServer = createSocketServer(httpServer, {
    config,
    matchmaking: createMatchmakingService(),
    tokenService,
    logger,
  });
  const clients = [];

  await new Promise((resolve) => httpServer.listen(0, resolve));
  const address = httpServer.address();
  const connectClient = async (token) => {
    const client = createClient(`http://127.0.0.1:${address.port}`, {
      auth: { token },
      transports: ['websocket'],
    });
    clients.push(client);
    await waitFor(client, 'connect');
    return client;
  };

  try {
    const first = await connectClient(firstSession.token);
    const second = await connectClient(secondSession.token);

    const presenceUpdate = waitFor(first, 'presence:count');
    first.emit('session:heartbeat');
    assert.equal((await presenceUpdate).online, 1);

    const waiting = waitFor(first, 'match:waiting');
    first.emit('match:start');
    await waiting;

    const firstMatch = waitFor(first, 'match:found');
    const secondMatch = waitFor(second, 'match:found');
    second.emit('match:start');
    const [firstResult, secondResult] = await Promise.all([firstMatch, secondMatch]);
    assert.equal(firstResult.roomId, secondResult.roomId);
    assert.equal(firstResult.peerId, secondSession.guestId);
    assert.equal(secondResult.peerId, firstSession.guestId);

    const typingStarted = waitFor(second, 'chat:typing');
    first.emit('chat:typing', { roomId: firstResult.roomId, isTyping: true });
    assert.deepEqual(await typingStarted, { roomId: firstResult.roomId, isTyping: true });

    const incomingMessage = waitFor(second, 'chat:message');
    first.emit('chat:send', { text: 'hello stranger' });
    assert.equal((await incomingMessage).text, 'hello stranger');

    const typingStopped = waitFor(second, 'chat:typing');
    first.emit('chat:typing', { roomId: firstResult.roomId, isTyping: false });
    assert.deepEqual(await typingStopped, { roomId: firstResult.roomId, isTyping: false });

    const cameraDisabled = waitFor(second, 'media:state');
    first.emit('media:state', {
      roomId: firstResult.roomId,
      cameraEnabled: false,
    });
    assert.deepEqual(await cameraDisabled, {
      roomId: firstResult.roomId,
      cameraEnabled: false,
    });

    const invalidMediaStateError = waitFor(first, 'server:error');
    first.emit('media:state', {
      roomId: firstResult.roomId,
      cameraEnabled: 'false',
    });
    assert.equal((await invalidMediaStateError).code, 'INVALID_MEDIA_STATE');

    const staleMediaStateError = waitFor(first, 'server:error');
    first.emit('media:state', {
      roomId: '00000000-0000-4000-8000-000000000000',
      cameraEnabled: true,
    });
    assert.equal((await staleMediaStateError).code, 'STALE_SIGNAL');

    const incomingOffer = waitFor(second, 'webrtc:offer');
    first.emit('webrtc:offer', {
      roomId: firstResult.roomId,
      signal: { type: 'offer', sdp: 'test-sdp' },
    });
    const offer = await incomingOffer;
    assert.equal(offer.roomId, firstResult.roomId);
    assert.equal(offer.signal.sdp, 'test-sdp');

    const staleSignalError = waitFor(first, 'server:error');
    first.emit('webrtc:offer', {
      roomId: '00000000-0000-4000-8000-000000000000',
      signal: { type: 'offer', sdp: 'stale-sdp' },
    });
    assert.equal((await staleSignalError).code, 'STALE_SIGNAL');

    const ended = waitFor(second, 'match:ended');
    first.emit('match:cancel');
    assert.equal((await ended).reason, 'peer-left');
  } finally {
    clients.forEach((client) => client.disconnect());
    await new Promise((resolve) => ioServer.close(resolve));
  }
});

test('socket connections require a signed guest token', async () => {
  const tokenService = createGuestTokenService(config);
  const httpServer = http.createServer();
  const ioServer = createSocketServer(httpServer, {
    config,
    matchmaking: createMatchmakingService(),
    tokenService,
    logger,
  });
  await new Promise((resolve) => httpServer.listen(0, resolve));
  const address = httpServer.address();
  const client = createClient(`http://127.0.0.1:${address.port}`, {
    auth: {},
    transports: ['websocket'],
    reconnection: false,
  });

  try {
    const error = await waitFor(client, 'connect_error');
    assert.match(error.message, /guest session/i);
  } finally {
    client.disconnect();
    await new Promise((resolve) => ioServer.close(resolve));
  }
});

test('security IP capture uses the direct socket peer and ignores forwarded headers', async () => {
  const tokenService = createGuestTokenService(config);
  const session = tokenService.issueGuestToken();
  let capturedSocket;
  const tracking = {
    async recordSecurityIp(socket) { capturedSocket = socket; },
    registerSocket() {},
    unregisterSocket() {},
    async recordConnected() {},
    async recordDisconnected() {},
    async recordSecurityDisconnected() {},
  };
  const httpServer = http.createServer();
  const ioServer = createSocketServer(httpServer, {
    config,
    matchmaking: createMatchmakingService(),
    tokenService,
    tracking,
    logger,
  });
  await new Promise((resolve) => httpServer.listen(0, resolve));
  const address = httpServer.address();
  const client = createClient(`http://127.0.0.1:${address.port}`, {
    auth: { token: session.token },
    extraHeaders: { 'x-forwarded-for': '8.8.8.8' },
    transports: ['websocket'],
  });

  try {
    await waitFor(client, 'connect');
    assert.ok(capturedSocket);
    assert.notEqual(capturedSocket.handshake.address, '8.8.8.8');
    assert.equal(capturedSocket.data.guestId, session.guestId);
  } finally {
    client.disconnect();
    await new Promise((resolve) => ioServer.close(resolve));
  }
});

test('guest sockets are rejected when configured security IP persistence fails', async () => {
  const tokenService = createGuestTokenService(config);
  const session = tokenService.issueGuestToken();
  const httpServer = http.createServer();
  const ioServer = createSocketServer(httpServer, {
    config,
    matchmaking: createMatchmakingService(),
    tokenService,
    tracking: {
      async recordSecurityIp() { throw new Error('database unavailable'); },
    },
    logger,
  });
  await new Promise((resolve) => httpServer.listen(0, resolve));
  const address = httpServer.address();
  const client = createClient(`http://127.0.0.1:${address.port}`, {
    auth: { token: session.token },
    transports: ['websocket'],
    reconnection: false,
  });

  try {
    const error = await waitFor(client, 'connect_error');
    assert.match(error.message, /securely initialized/i);
    assert.equal(error.data?.code, 'SECURITY_IP_CAPTURE_FAILED');
  } finally {
    client.disconnect();
    await new Promise((resolve) => ioServer.close(resolve));
  }
});

test('matched room lifecycle records server-selected mode and close reason once', async () => {
  const tokenService = createGuestTokenService(config);
  const firstSession = tokenService.issueGuestToken();
  const secondSession = tokenService.issueGuestToken();
  const started = [];
  const recordedEnds = [];
  const tracking = {
    registerSocket() {},
    unregisterSocket() {},
    async recordConnected() {},
    async recordDisconnected() {},
    async recordConversationStarted(record) { started.push(record); },
    async recordConversationEnded(roomId, reason) { recordedEnds.push({ roomId, reason }); },
  };
  const httpServer = http.createServer();
  const ioServer = createSocketServer(httpServer, {
    config,
    matchmaking: createMatchmakingService(),
    tokenService,
    tracking,
    logger,
  });
  const clients = [];

  await new Promise((resolve) => httpServer.listen(0, resolve));
  const address = httpServer.address();
  const connectClient = async (token) => {
    const client = createClient(`http://127.0.0.1:${address.port}`, {
      auth: { token },
      transports: ['websocket'],
    });
    clients.push(client);
    await waitFor(client, 'connect');
    return client;
  };

  try {
    const first = await connectClient(firstSession.token);
    const second = await connectClient(secondSession.token);
    const waiting = waitFor(first, 'match:waiting');
    first.emit('match:start', { type: 'video' });
    await waiting;
    const matched = waitFor(first, 'match:found');
    second.emit('match:start', { type: 'video' });
    const match = await matched;
    const ended = waitFor(first, 'match:ended');
    first.emit('match:cancel');
    const endEvent = await ended;
    assert.equal(endEvent.reason, 'cancelled');
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(started.length, 1);
    assert.equal(started[0].roomId, match.roomId);
    assert.equal(started[0].type, 'video');
    assert.deepEqual(new Set(started[0].userIds), new Set([firstSession.guestId, secondSession.guestId]));
    assert.deepEqual(recordedEnds, [{ roomId: match.roomId, reason: 'cancelled' }]);
  } finally {
    clients.forEach((client) => client.disconnect());
    await new Promise((resolve) => ioServer.close(resolve));
  }
});

test('in-memory matchmaking matches once and reliably clears both peers', () => {
  const matchmaking = createMatchmakingService();
  assert.deepEqual(matchmaking.start('guest-one'), { status: 'waiting' });
  assert.deepEqual(matchmaking.start('guest-one'), { status: 'waiting' });

  const result = matchmaking.start('guest-two');
  assert.equal(result.status, 'matched');
  assert.equal(result.match.peerId, 'guest-one');
  assert.equal(matchmaking.getMatch('guest-one').roomId, result.match.roomId);

  const cancelled = matchmaking.cancel('guest-two');
  assert.deepEqual(cancelled, {
    peerId: 'guest-one',
    roomId: result.match.roomId,
  });
  assert.equal(matchmaking.getMatch('guest-one'), null);
  assert.equal(matchmaking.getMatch('guest-two'), null);
  assert.deepEqual(matchmaking.cancel('guest-two'), { peerId: null, roomId: null });
});

test('video and text matchmaking queues stay isolated', () => {
  const matchmaking = createMatchmakingService();
  assert.equal(matchmaking.start('video-one', 'video').status, 'waiting');
  assert.equal(matchmaking.start('text-one', 'text').status, 'waiting');
  assert.equal(matchmaking.start('video-two', 'video').status, 'matched');
  assert.equal(matchmaking.start('text-two', 'text').status, 'matched');
  assert.equal(matchmaking.start('video-one', 'text').status, 'mode-conflict');
  assert.equal(matchmaking.getMatch('video-one').peerId, 'video-two');
  assert.equal(matchmaking.getMatch('text-one').peerId, 'text-two');
});

test('admin dashboard Socket.IO namespace requires a short-lived admin token', async () => {
  const httpServer = http.createServer();
  const ioServer = createSocketServer(httpServer, {
    config,
    matchmaking: createMatchmakingService(),
    tokenService: createGuestTokenService(config),
    adminAuth: {
      verifySocketToken: (token) => token === 'signed-admin-token'
        ? { subject: 'admin-one', expiresAt: Date.now() + 60_000 }
        : null,
      async recordAudit() {},
    },
    adminData: {
      async getRealtimeDashboard() {
        return {
          currentlyActiveUsers: 1,
          totalOnlineStrangers: 1,
          totalConnectionsToday: 2,
          totalConnections: 3,
          activeVideoChats: 1,
          totalUniqueVisitors: 4,
          newVisitorsToday: 1,
          returningVisitors: 2,
        };
      },
      async getActiveUsers() {
        return [{ userId: 'guest-active', connectionStatus: 'active' }];
      },
    },
    logger,
  });
  const clients = [];

  await new Promise((resolve) => httpServer.listen(0, resolve));
  const address = httpServer.address();
  const invalid = createClient(`http://127.0.0.1:${address.port}/admin`, {
    auth: { token: 'invalid' },
    transports: ['websocket'],
    reconnection: false,
  });
  clients.push(invalid);

  try {
    assert.match((await waitFor(invalid, 'connect_error')).message, /administrator session/i);
    const admin = createClient(`http://127.0.0.1:${address.port}/admin`, {
      auth: { token: 'signed-admin-token' },
      transports: ['websocket'],
      reconnection: false,
    });
    clients.push(admin);
    const statsPromise = waitFor(admin, 'dashboard:stats');
    const activeUsersPromise = waitFor(admin, 'dashboard:active-users');
    const [stats, activeUsers] = await Promise.all([statsPromise, activeUsersPromise]);
    assert.equal(stats.activeVideoChats, 1);
    assert.equal(stats.totalConnections, 3);
    assert.equal(activeUsers.items[0].userId, 'guest-active');
  } finally {
    clients.forEach((client) => client.disconnect());
    await new Promise((resolve) => ioServer.close(resolve));
  }
});
