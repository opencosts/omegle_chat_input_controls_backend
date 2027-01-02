const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createPrivateDataService } = require('../src/services/privateData.service');
const { createTrackingService } = require('../src/services/tracking.service');

function matches(document, query) {
  return Object.entries(query).every(([key, expected]) => {
    if (key === '$or') return expected.some((branch) => matches(document, branch));
    const actual = document[key];
    if (expected && typeof expected === 'object' && '$in' in expected) return expected.$in.includes(actual);
    if (expected && typeof expected === 'object' && '$gt' in expected) return actual > expected.$gt;
    if (expected && typeof expected === 'object' && '$exists' in expected) {
      return Object.hasOwn(document, key) === expected.$exists;
    }
    return actual === expected;
  });
}

class MemoryCollection {
  constructor() {
    this.documents = [];
  }

  async findOne(query) {
    return this.documents.find((document) => matches(document, query)) || null;
  }

  async updateOne(query, update, options = {}) {
    let document = this.documents.find((entry) => matches(entry, query));
    let inserted = false;
    if (!document && options.upsert) {
      document = { ...query };
      this.documents.push(document);
      inserted = true;
    }
    if (!document) return { matchedCount: 0, modifiedCount: 0, upsertedCount: 0 };
    if (Array.isArray(update)) {
      const values = update[0].$set;
      if (Object.hasOwn(values, 'activeConnections')) {
        document.activeConnections = Math.max(0, (document.activeConnections || 0) - 1);
        document.isOnline = document.activeConnections > 0;
      }
      if (values.lastSeenAt) document.lastSeenAt = values.lastSeenAt;
      if (values.expiresAt) document.expiresAt = values.expiresAt;
      return { matchedCount: 1, modifiedCount: 1, upsertedCount: 0 };
    }
    if (update.$setOnInsert && options.upsert && !document.__inserted) {
      Object.assign(document, update.$setOnInsert);
      document.__inserted = true;
    }
    if (update.$set) Object.assign(document, update.$set);
    if (update.$inc) {
      Object.entries(update.$inc).forEach(([key, value]) => {
        document[key] = (document[key] || 0) + value;
      });
    }
    if (update.$unset) Object.keys(update.$unset).forEach((key) => delete document[key]);
    return {
      matchedCount: inserted ? 0 : 1,
      modifiedCount: 1,
      upsertedCount: Number(inserted),
    };
  }

  async insertOne(document) {
    if (document._id && this.documents.some((entry) => entry._id === document._id)) {
      const error = new Error('Duplicate key');
      error.code = 11000;
      throw error;
    }
    this.documents.push(document);
    return { insertedId: document._id };
  }

  async updateMany(query, update) {
    const found = this.documents.filter((document) => matches(document, query));
    for (const document of found) {
      if (update.$set) Object.assign(document, update.$set);
    }
    return { modifiedCount: found.length };
  }

  async deleteOne(query) {
    const index = this.documents.findIndex((document) => matches(document, query));
    if (index === -1) return { deletedCount: 0 };
    this.documents.splice(index, 1);
    return { deletedCount: 1 };
  }

  async deleteMany(query) {
    const before = this.documents.length;
    this.documents = this.documents.filter((document) => !matches(document, query));
    return { deletedCount: before - this.documents.length };
  }

  aggregate(pipeline) {
    const collection = this;
    const filter = pipeline.find((stage) => stage.$match)?.$match || {};
    return {
      async toArray() {
        const counts = new Map();
        collection.documents.filter((document) => matches(document, filter)).forEach((document) => {
          counts.set(document.conversationId, (counts.get(document.conversationId) || 0) + 1);
        });
        return [...counts].map(([_id, count]) => ({ _id, count }));
      },
    };
  }

  async bulkWrite(operations) {
    for (const operation of operations) {
      await this.updateOne(operation.updateOne.filter, operation.updateOne.update);
    }
    return { modifiedCount: operations.length };
  }

  find(query) {
    const collection = this;
    const cursor = {
      project() { return cursor; },
      async toArray() { return collection.documents.filter((entry) => matches(entry, query)); },
    };
    return cursor;
  }

  async findOneAndUpdate(query, update) {
    const document = this.documents.find((entry) => matches(entry, query));
    if (!document) return null;
    const before = { ...document, participants: document.participants };
    const set = update[0].$set;
    document.endedAt = set.endedAt;
    document.status = set.status;
    document.endReason = set.endReason;
    document.durationMs = Math.max(0, set.endedAt.getTime() - document.startedAt.getTime());
    document.expiresAt = set.expiresAt;
    return before;
  }
}

function createMemoryDatabase() {
  const collections = new Map();
  return {
    collection(name) {
      if (!collections.has(name)) collections.set(name, new MemoryCollection());
      return collections.get(name);
    },
  };
}

test('security IP history is separate from optional analytics and conversation metadata is idempotent', async () => {
  const database = createMemoryDatabase();
  const encryptionKey = Buffer.alloc(32, 9);
  const privateData = createPrivateDataService(encryptionKey);
  const config = {
    nodeEnv: 'test',
    trackingConfigured: true,
    securityIpRetentionDays: 90,
    ipEncryptionKey: encryptionKey,
  };
  const tracking = createTrackingService({
    config,
    database: { getDatabase: async () => database },
    privateData,
    geoIp: {
      lookup: async () => ({
        latitude: 37.5,
        longitude: -122.4,
        accuracyRadiusKm: 25,
        country: 'Example Country',
      }),
    },
    logger: { error() {} },
  });

  const socket = {
    id: 'socket-one',
    data: { guestId: 'guest-one' },
    handshake: {
      address: '8.8.8.8',
      headers: { 'user-agent': 'Mozilla/5.0 Chrome/124.0 Windows NT 10.0' },
    },
  };
  assert.equal(await tracking.recordSecurityIp(socket), true);
  tracking.registerSocket(socket);
  assert.equal(await tracking.recordConnected(socket), false);
  assert.equal(await database.collection('users').findOne({ userId: 'guest-one' }), null);
  await tracking.updateConsent('guest-one', true);

  const storedUser = await database.collection('users').findOne({ userId: 'guest-one' });
  assert.equal(storedUser.ipAddress, undefined);
  assert.equal(storedUser.encryptedIp, undefined);
  assert.equal(storedUser.ipHash, undefined);
  assert.equal(storedUser.browser, 'Chrome');
  assert.equal(storedUser.browserVersion, '124.0');
  assert.equal(storedUser.deviceType, 'desktop');
  assert.equal(storedUser.ipVersion, 4);
  const securitySession = await database.collection('security_ip_history')
    .findOne({ sessionId: socket.id });
  assert.equal(privateData.decryptIp(securitySession.encryptedIp), '8.8.8.8');
  const optionalSession = await database.collection('user_sessions').findOne({ sessionId: socket.id });
  assert.equal(optionalSession.encryptedIp, undefined);
  assert.deepEqual(await tracking.getConsent('guest-one'), { trackingAvailable: true, granted: true });
  const ipLocations = await database.collection('user_locations').find({ userId: 'guest-one' }).toArray();
  assert.equal(ipLocations.length, 1);
  assert.equal(ipLocations[0].source, 'ip-approximate');

  await tracking.recordConversationStarted({
    roomId: 'room-one',
    userIds: ['guest-one', 'guest-two'],
    type: 'video',
  });
  assert.equal(tracking.getLiveStats().activeVideoChats, 1);
  await tracking.recordConversationStarted({
    roomId: 'room-one',
    userIds: ['guest-one', 'guest-two'],
    type: 'video',
  });
  const conversation = await database.collection('conversations').findOne({ _id: 'room-one' });
  const participantRecords = await database.collection('conversation_participants')
    .find({ conversationId: 'room-one' }).toArray();
  assert.equal(participantRecords.length, 1);
  assert.equal(participantRecords[0].userId, 'guest-one');
  assert.equal(participantRecords[0].encryptedIp, undefined);
  assert.equal(conversation.participantCount, 1);
  assert.equal(conversation.participants, undefined);
  assert.equal(conversation.userId, undefined);
  assert.equal(conversation.expiresAt, undefined);
  assert.equal(participantRecords[0].expiresAt, undefined);
  assert.equal(await database.collection('users').findOne({ userId: 'guest-two' }), null);

  await tracking.recordConversationEnded('room-one', 'peer-disconnected');
  assert.equal(tracking.getLiveStats().activeVideoChats, 0);
  await tracking.recordConversationEnded('room-one', 'peer-disconnected');
  const finished = await database.collection('conversations').findOne({ _id: 'room-one' });
  const updatedUser = await database.collection('users').findOne({ userId: 'guest-one' });
  assert.equal(finished.status, 'completed');
  assert.ok(finished.durationMs >= 0);
  assert.ok(finished.expiresAt.getTime() > Date.now() + 89 * 24 * 60 * 60 * 1000);
  const endedParticipant = await database.collection('conversation_participants').findOne({
    conversationId: 'room-one',
    userId: 'guest-one',
  });
  assert.ok(endedParticipant.expiresAt.getTime() > Date.now() + 29 * 24 * 60 * 60 * 1000);
  assert.equal(updatedUser.totalConversations, 1);
  assert.equal(updatedUser.totalVideoCalls, 1);
  assert.equal(updatedUser.totalCompletedCalls, 1);
  assert.equal(updatedUser.totalSessions, 1);

  await tracking.updateConsent('guest-one', false);
  assert.notEqual(
    await database.collection('security_ip_history').findOne({ sessionId: socket.id }),
    null,
  );
  assert.equal(await database.collection('users').findOne({ userId: 'guest-one' }), null);
  assert.equal(await database.collection('user_sessions').findOne({ userId: 'guest-one' }), null);
  assert.equal(await database.collection('activity_logs').findOne({ userId: 'guest-one' }), null);
  assert.equal((await database.collection('conversation_participants').find({ userId: 'guest-one' }).toArray()).length, 0);
  const anonymizedConversation = await database.collection('conversations').findOne({ _id: 'room-one' });
  assert.equal(anonymizedConversation.participantCount, 0);
  assert.equal(anonymizedConversation.userId, undefined);
  assert.equal(anonymizedConversation.participants, undefined);
  tracking.unregisterSocket(socket);
});

test('live presence counts only sockets with a recent authenticated-session heartbeat', async () => {
  const tracking = createTrackingService({
    config: { trackingConfigured: false },
    database: { getDatabase: async () => null },
    privateData: createPrivateDataService(null),
    geoIp: { lookup: async () => null },
    logger: { error() {} },
  });
  const socket = { id: 'heartbeat-socket', data: { guestId: 'guest-heartbeat' } };
  tracking.registerSocket(socket);
  assert.equal(tracking.getLiveStats().currentlyActiveUsers, 0);

  await tracking.recordHeartbeat(socket);
  assert.equal(tracking.getLiveStats().currentlyActiveUsers, 1);
  assert.equal(tracking.getLiveStats().totalOnlineStrangers, 1);

  socket.data.lastHeartbeatAt = new Date(Date.now() - 61_000);
  assert.equal(tracking.getLiveStats().currentlyActiveUsers, 0);
  tracking.unregisterSocket(socket);
});

test('active user list includes current room metadata only for heartbeat-validated users', async () => {
  const tracking = createTrackingService({
    config: { trackingConfigured: false },
    database: { getDatabase: async () => null },
    privateData: createPrivateDataService(null),
    geoIp: { lookup: async () => null },
    logger: { error() {} },
  });
  const sockets = ['guest-active-one', 'guest-active-two'].map((guestId) => ({
    id: `${guestId}-socket`,
    data: { guestId, connectedAt: new Date(Date.now() - 5_000) },
  }));
  sockets.forEach((socket) => tracking.registerSocket(socket));
  await Promise.all(sockets.map((socket) => tracking.recordHeartbeat(socket)));
  await tracking.recordConversationStarted({
    roomId: 'room-active',
    userIds: sockets.map((socket) => socket.data.guestId),
    type: 'video',
  });

  const activeUsers = await tracking.getActiveUsers();
  assert.equal(activeUsers.length, 2);
  assert.equal(activeUsers[0].connectionStatus, 'active');
  assert.equal(activeUsers[0].activeChat.roomId, 'room-active');
  assert.equal(activeUsers[0].activeChat.type, 'video');
  assert.equal(activeUsers[0].ipAddress, null);
  assert.ok(activeUsers[0].connectionDurationMs >= 0);

  await tracking.recordConversationEnded('room-active', 'peer-left');
  assert.equal((await tracking.getActiveUsers())[0].activeChat, null);
  sockets.forEach((socket) => tracking.unregisterSocket(socket));
});

test('IP values are authenticated ciphertext and normalized only when valid', () => {
  const service = createPrivateDataService(Buffer.alloc(32, 3));
  const encrypted = service.encryptIp('2001:db8::1');
  assert.equal(service.decryptIp(encrypted), '2001:db8::1');
  assert.equal(service.normalizeIp('::ffff:192.0.2.1'), '192.0.2.1');
  assert.equal(service.normalizeIp('not-an-ip'), '');
  assert.equal(service.isPublicIp('8.8.8.8'), true);
  assert.equal(service.isPublicIp('2001:4860:4860::8888'), true);
  assert.equal(service.isPublicIp('127.0.0.1'), false);
  assert.equal(service.isPublicIp('192.168.1.2'), false);
  assert.equal(service.isPublicIp('192.88.99.1'), false);
  assert.equal(service.isPublicIp('2001:db8::1'), false);
  assert.equal(service.isPublicIp('2001:2::1'), false);
  assert.equal(service.isPublicIp('2001:20::1'), false);
  const modified = { ...encrypted, value: Buffer.alloc(24).toString('base64') };
  assert.throws(() => service.decryptIp(modified), { code: 'IP_DECRYPTION_FAILED' });
});

test('security IP history is encrypted, consent-independent, session-specific, and expires within 90 days', async () => {
  const database = createMemoryDatabase();
  const privateData = createPrivateDataService(Buffer.alloc(32, 7));
  const tracking = createTrackingService({
    config: { nodeEnv: 'test', trackingConfigured: true, securityIpRetentionDays: 90 },
    database: { getDatabase: async () => database },
    privateData,
    geoIp: { lookup: async () => ({ city: 'Approximate City', country: 'Example' }) },
    logger: { error() {} },
  });
  const socket = {
    id: 'socket-security-1',
    data: { guestId: 'guest-security-1' },
    handshake: {
      address: '8.8.8.8',
      headers: { 'x-forwarded-for': '1.1.1.1' },
    },
  };

  assert.equal(await tracking.recordSecurityIp(socket), true);
  const history = database.collection('security_ip_history').documents[0];
  assert.equal(history.userId, socket.data.guestId);
  assert.equal(history.sessionId, socket.id);
  assert.equal(history.ipVersion, 4);
  assert.equal(privateData.decryptIp(history.encryptedIp), '8.8.8.8');
  assert.equal(JSON.stringify(history).includes('"8.8.8.8"'), false);
  assert.equal(history.expiresAt.getTime() - history.connectedAt.getTime(), 90 * 24 * 60 * 60 * 1000);

  const lastSeenAt = new Date(socket.data.securityIpLastSeenAt.getTime() + 61_000);
  await tracking.recordSecurityHeartbeat(socket, lastSeenAt);
  socket.data.connectedAt = new Date(lastSeenAt.getTime() - 5_000);
  socket.data.lastHeartbeatAt = lastSeenAt;
  tracking.registerSocket(socket);
  const activeUser = (await tracking.getActiveUsers()).find((user) => user.userId === socket.data.guestId);
  assert.equal(activeUser.ipAddress, '8.8.8.8');
  assert.equal(activeUser.ipVersion, 4);
  await tracking.recordSecurityDisconnected(socket, new Date(lastSeenAt.getTime() + 1_000));
  assert.equal(history.lastSeenAt.getTime(), lastSeenAt.getTime() + 1_000);
  assert.equal(history.disconnectedAt.getTime(), lastSeenAt.getTime() + 1_000);
  tracking.unregisterSocket(socket);

  const untrustedForwardedAddress = {
    id: 'socket-private-peer',
    data: { guestId: 'guest-private-peer' },
    handshake: {
      address: '192.168.1.20',
      headers: { 'x-forwarded-for': '8.8.8.8' },
    },
  };
  assert.equal(await tracking.recordSecurityIp(untrustedForwardedAddress), false);
  assert.equal(database.collection('security_ip_history').documents.length, 1);
  const productionTracking = createTrackingService({
    config: { nodeEnv: 'production', securityIpRetentionDays: 90 },
    database: { getDatabase: async () => database },
    privateData,
    geoIp: { lookup: async () => null },
    logger: { error() {} },
  });
  await assert.rejects(productionTracking.recordSecurityIp(untrustedForwardedAddress),
    /direct peer address is not globally routable/);
  assert.equal(database.collection('security_ip_history').documents.length, 1);
  await tracking.updateConsent(socket.data.guestId, false);
  assert.equal(database.collection('security_ip_history').documents.length, 1);
});

test('security IP capture trusts forwarded client IPs only from configured proxy peers', async () => {
  const database = createMemoryDatabase();
  const privateData = createPrivateDataService(Buffer.alloc(32, 10));
  const tracking = createTrackingService({
    config: {
      nodeEnv: 'production',
      securityIpRetentionDays: 90,
      trustedProxyIps: ['127.0.0.1'],
    },
    database: { getDatabase: async () => database },
    privateData,
    geoIp: { lookup: async () => null },
    logger: { error() {} },
  });
  const socket = {
    id: 'socket-proxy-peer',
    data: { guestId: 'guest-proxy-peer' },
    handshake: {
      address: '::ffff:127.0.0.1',
      headers: {
        'x-forwarded-for': '198.51.100.23, 10.0.0.8, 8.8.8.8',
      },
    },
  };

  assert.equal(await tracking.recordSecurityIp(socket), true);
  const history = database.collection('security_ip_history').documents[0];
  assert.equal(privateData.decryptIp(history.encryptedIp), '8.8.8.8');
});

test('security IP capture supports one trusted CDN hop and rejects inconsistent proxy headers', async () => {
  const database = createMemoryDatabase();
  const privateData = createPrivateDataService(Buffer.alloc(32, 11));
  const tracking = createTrackingService({
    config: {
      nodeEnv: 'production',
      securityIpRetentionDays: 90,
      trustedProxyHops: 1,
    },
    database: { getDatabase: async () => database },
    privateData,
    geoIp: { lookup: async () => null },
    logger: { error() {} },
  });
  const socket = {
    id: 'socket-cdn-proxy',
    data: { guestId: 'guest-cdn-proxy' },
    handshake: {
      address: '10.0.0.8',
      headers: {
        'x-forwarded-for': '203.0.113.25, 8.8.8.8',
        'x-real-ip': '8.8.8.8',
      },
    },
  };

  assert.equal(await tracking.recordSecurityIp(socket), true);
  const history = database.collection('security_ip_history').documents[0];
  assert.equal(privateData.decryptIp(history.encryptedIp), '8.8.8.8');

  const inconsistentHeaders = {
    ...socket,
    id: 'socket-cdn-proxy-invalid',
    handshake: {
      address: '10.0.0.8',
      headers: {
        'x-forwarded-for': '8.8.8.8, 1.1.1.1',
        'x-real-ip': '8.8.8.8',
      },
    },
  };
  await assert.rejects(
    tracking.recordSecurityIp(inconsistentHeaders),
    /configured proxy did not provide a valid public client address/,
  );
  assert.equal(database.collection('security_ip_history').documents.length, 1);
});

test('stranger connection records require both users to opt in and are removed when consent is revoked', async () => {
  const database = createMemoryDatabase();
  const encryptionKey = Buffer.alloc(32, 5);
  const privateData = createPrivateDataService(encryptionKey);
  const tracking = createTrackingService({
    config: {
      nodeEnv: 'test',
      trackingConfigured: true,
      securityIpRetentionDays: 90,
      ipEncryptionKey: encryptionKey,
    },
    database: { getDatabase: async () => database },
    privateData,
    geoIp: { lookup: async () => ({ city: 'Example City', country: 'Example Country' }) },
    logger: { error() {} },
  });
  const sockets = [
    { id: 'socket-a', data: { guestId: 'guest-a' }, handshake: { address: '8.8.8.8', headers: {} } },
    { id: 'socket-b', data: { guestId: 'guest-b' }, handshake: { address: '8.8.4.4', headers: {} } },
  ];
  await Promise.all(sockets.map((socket) => tracking.recordSecurityIp(socket)));
  await Promise.all(sockets.map((socket) => tracking.updateConsent(socket.data.guestId, true)));
  sockets.forEach((socket) => tracking.registerSocket(socket));
  await Promise.all(sockets.map((socket) => tracking.recordConnected(socket)));

  await tracking.recordConversationStarted({
    roomId: 'room-consented',
    userIds: ['guest-a', 'guest-b'],
    type: 'video',
  });
  const connection = await database.collection('strangers').findOne({ connectionId: 'room-consented' });
  const guestA = await database.collection('users').findOne({ userId: 'guest-a' });
  assert.equal(connection.userAId, 'guest-a');
  assert.equal(connection.userBId, 'guest-b');
  assert.equal(connection.userAIp, undefined);
  assert.equal(guestA.encryptedIp, undefined);
  const securityHistoryA = await database.collection('security_ip_history')
    .findOne({ sessionId: 'socket-a' });
  assert.equal(privateData.decryptIp(securityHistoryA.encryptedIp), '8.8.8.8');
  assert.equal(guestA.ipLocation.city, 'Example City');

  await tracking.recordConversationEnded('room-consented', 'peer-disconnected');
  const completed = await database.collection('strangers').findOne({ connectionId: 'room-consented' });
  assert.equal(completed.status, 'completed');
  assert.ok(completed.endedAt instanceof Date);

  await tracking.updateConsent('guest-a', false);
  assert.equal(await database.collection('strangers').findOne({ connectionId: 'room-consented' }), null);
  sockets.forEach((socket) => tracking.unregisterSocket(socket));
});

test('multiple tabs keep presence online until the final consented socket disconnects', async () => {
  const database = createMemoryDatabase();
  const encryptionKey = Buffer.alloc(32, 7);
  const tracking = createTrackingService({
    config: { trackingConfigured: true, ipEncryptionKey: encryptionKey },
    database: { getDatabase: async () => database },
    privateData: createPrivateDataService(encryptionKey),
    geoIp: { lookup: async () => null },
    logger: { error() {} },
  });
  await tracking.updateConsent('guest-tabs', true);
  const sockets = ['tab-one', 'tab-two'].map((id) => ({
    id,
    data: { guestId: 'guest-tabs' },
    handshake: { address: '1.1.1.1', headers: { 'user-agent': 'Firefox/124 Windows' } },
  }));
  sockets.forEach((socket) => tracking.registerSocket(socket));
  await Promise.all(sockets.map((socket) => tracking.recordConnected(socket)));

  let user = await database.collection('users').findOne({ userId: 'guest-tabs' });
  assert.equal(user.totalSessions, 2);
  assert.equal(user.activeConnections, 2);
  await tracking.recordDisconnected(sockets[0], 'socket-disconnected');
  user = await database.collection('users').findOne({ userId: 'guest-tabs' });
  assert.equal(user.activeConnections, 1);
  assert.equal(user.isOnline, true);
  await tracking.recordDisconnected(sockets[1], 'socket-disconnected');
  user = await database.collection('users').findOne({ userId: 'guest-tabs' });
  assert.equal(user.activeConnections, 0);
  assert.equal(user.isOnline, false);
});
