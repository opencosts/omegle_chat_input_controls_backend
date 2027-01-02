const { test } = require('node:test');
const assert = require('node:assert/strict');
const { recoverPersistentData } = require('../src/services/databaseRecovery.service');

function matches(document, filter) {
  return Object.entries(filter).every(([key, expected]) => {
    const value = document[key];
    if (expected && typeof expected === 'object' && '$exists' in expected) {
      return Object.hasOwn(document, key) === expected.$exists;
    }
    if (expected && typeof expected === 'object' && '$gt' in expected) return value > expected.$gt;
    if (expected && typeof expected === 'object' && '$in' in expected) return expected.$in.includes(value);
    return value === expected;
  });
}

function createDatabase(seed) {
  const collections = new Map(Object.entries(seed).map(([name, documents]) => [name, documents]));
  return {
    collection(name) {
      const documents = collections.get(name) || [];
      collections.set(name, documents);
      return {
        find(filter) {
          return { toArray: async () => documents.filter((document) => matches(document, filter)) };
        },
        async updateOne(filter, update) {
          const document = documents.find((item) => matches(item, filter));
          if (!document) return { matchedCount: 0, modifiedCount: 0 };
          Object.assign(document, update.$set || {});
          for (const [key, amount] of Object.entries(update.$inc || {})) {
            document[key] = (document[key] || 0) + amount;
          }
          return { matchedCount: 1, modifiedCount: 1 };
        },
        async updateMany(filter, update) {
          const found = documents.filter((document) => matches(document, filter));
          found.forEach((document) => Object.assign(document, update.$set || {}));
          return { matchedCount: found.length, modifiedCount: found.length };
        },
      };
    },
  };
}

test('database recovery closes stale sessions and conversations once', async () => {
  const recoveredAt = new Date('2026-12-30T12:00:00.000Z');
  const startedAt = new Date(recoveredAt.getTime() - 5_000);
  const lastSeenAt = new Date(recoveredAt.getTime() - 60_000);
  const connectedAt = new Date(lastSeenAt.getTime() - 45_000);
  const database = createDatabase({
    user_sessions: [{ sessionId: 'session-one', userId: 'guest-one', connectedAt, lastSeenAt }],
    security_ip_history: [{
      sessionId: 'socket-session-one',
      userId: 'guest-one',
      connectedAt,
      lastSeenAt,
      expiresAt: new Date(lastSeenAt.getTime() + 90 * 24 * 60 * 60 * 1000),
    }],
    users: [{ userId: 'guest-one', activeConnections: 2, totalConversationDurationMs: 10, totalOnlineDurationMs: 0, lastSeenAt }],
    conversations: [{ _id: 'room-one', startedAt, status: 'active' }],
    strangers: [{ connectionId: 'room-one', status: 'active' }],
    conversation_participants: [{ conversationId: 'room-one', userId: 'guest-one' }],
  });

  const retention = {
    identifiableRetentionDays: 7,
    conversationRetentionDays: 14,
    securityIpRetentionDays: 90,
  };
  await recoverPersistentData(database, recoveredAt, retention);
  await recoverPersistentData(database, recoveredAt, retention);

  const session = (await database.collection('user_sessions').find({}).toArray())[0];
  const user = (await database.collection('users').find({}).toArray())[0];
  const conversation = (await database.collection('conversations').find({}).toArray())[0];
  const participant = (await database.collection('conversation_participants').find({}).toArray())[0];
  const stranger = (await database.collection('strangers').find({}).toArray())[0];
  const securitySession = (await database.collection('security_ip_history').find({}).toArray())[0];
  assert.equal(session.disconnectReason, 'server-restart');
  assert.equal(session.expiresAt.getTime(), lastSeenAt.getTime() + 7 * 24 * 60 * 60 * 1000);
  assert.equal(session.onlineDurationMs, 45_000);
  assert.equal(user.activeConnections, 0);
  assert.equal(user.isOnline, false);
  assert.equal(user.totalConversationDurationMs, 5_010);
  assert.equal(user.totalOnlineDurationMs, 45_000);
  assert.equal(conversation.status, 'interrupted');
  assert.equal(conversation.durationMs, 5_000);
  assert.equal(stranger.status, 'interrupted');
  assert.equal(stranger.durationMs, 5_000);
  assert.equal(conversation.expiresAt.getTime(), recoveredAt.getTime() + 14 * 24 * 60 * 60 * 1000);
  assert.equal(stranger.expiresAt.getTime(), recoveredAt.getTime() + 7 * 24 * 60 * 60 * 1000);
  assert.equal(participant.expiresAt.getTime(), recoveredAt.getTime() + 7 * 24 * 60 * 60 * 1000);
  assert.equal(securitySession.disconnectedAt.getTime(), recoveredAt.getTime());
  assert.equal(securitySession.expiresAt.getTime(), lastSeenAt.getTime() + 90 * 24 * 60 * 60 * 1000);
});
