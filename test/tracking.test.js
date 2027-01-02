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

test('opted-in tracking encrypts IPs and stores idempotent conversation metadata only', async () => {
  const database = createMemoryDatabase();
  const encryptionKey = Buffer.alloc(32, 9);
  const privateData = createPrivateDataService(encryptionKey);
  const config = { trackingConfigured: true, ipEncryptionKey: encryptionKey };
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
      address: '203.0.113.7',
      headers: { 'user-agent': 'Mozilla/5.0 Chrome/124.0 Windows NT 10.0' },
    },
  };
  tracking.registerSocket(socket);
  assert.equal(await tracking.recordConnected(socket), false);
  assert.equal(await database.collection('users').findOne({ userId: 'guest-one' }), null);
  await tracking.updateConsent('guest-one', true);

  const storedUser = await database.collection('users').findOne({ userId: 'guest-one' });
  assert.equal(storedUser.ipAddress, undefined);
  assert.notEqual(storedUser.encryptedIp.value, '203.0.113.7');
  assert.equal(privateData.decryptIp(storedUser.encryptedIp), '203.0.113.7');
  assert.equal(storedUser.browser, 'Chrome');
  assert.equal(storedUser.browserVersion, '124.0');
  assert.equal(storedUser.deviceType, 'desktop');
  assert.equal(storedUser.ipVersion, 4);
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
  const modified = { ...encrypted, value: Buffer.alloc(24).toString('base64') };
  assert.throws(() => service.decryptIp(modified));
});

test('stranger connection records require both users to opt in and are removed when consent is revoked', async () => {
  const database = createMemoryDatabase();
  const encryptionKey = Buffer.alloc(32, 5);
  const privateData = createPrivateDataService(encryptionKey);
  const tracking = createTrackingService({
    config: { trackingConfigured: true, ipEncryptionKey: encryptionKey },
    database: { getDatabase: async () => database },
    privateData,
    geoIp: { lookup: async () => ({ city: 'Example City', country: 'Example Country' }) },
    logger: { error() {} },
  });
  const sockets = [
    { id: 'socket-a', data: { guestId: 'guest-a' }, handshake: { address: '203.0.113.1', headers: {} } },
    { id: 'socket-b', data: { guestId: 'guest-b' }, handshake: { address: '203.0.113.2', headers: {} } },
  ];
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
  assert.equal(privateData.decryptIp(guestA.encryptedIp), '203.0.113.1');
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
    handshake: { address: '203.0.113.8', headers: { 'user-agent': 'Firefox/124 Windows' } },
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
