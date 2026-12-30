const { MongoClient } = require('mongodb');

function createMongoService(config) {
  let client;
  let databasePromise;

  async function getDatabase() {
    if (!config.mongoUri) return null;
    if (!databasePromise) {
      client = new MongoClient(config.mongoUri, {
        serverSelectionTimeoutMS: 5_000,
        maxPoolSize: 30,
      });
      databasePromise = client.connect()
        .then(async () => {
          const database = client.db(config.mongoDatabase);
          await Promise.all([
            database.collection('users').createIndexes([
              { key: { userId: 1 }, unique: true, name: 'users_user_id' },
              { key: { lastSeenAt: -1 }, name: 'users_last_seen' },
              { key: { 'ipLocation.city': 1, 'ipLocation.country': 1 }, name: 'users_location' },
              { key: { ipHash: 1 }, name: 'users_ip_hash' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'users_retention' },
            ]),
            database.collection('user_sessions').createIndexes([
              { key: { sessionId: 1 }, unique: true, name: 'sessions_session_id' },
              { key: { userId: 1, connectedAt: -1 }, name: 'sessions_user_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'sessions_retention' },
            ]),
            database.collection('conversations').createIndexes([
              { key: { startedAt: -1 }, name: 'conversations_start_date' },
              { key: { type: 1, startedAt: -1 }, name: 'conversations_type_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'conversations_retention' },
            ]),
            database.collection('conversation_participants').createIndexes([
              { key: { conversationId: 1, userId: 1 }, unique: true, name: 'conversation_participants_unique' },
              { key: { userId: 1, conversationId: 1 }, name: 'participants_user_conversations' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'participants_retention' },
            ]),
            database.collection('activity_logs').createIndexes([
              { key: { userId: 1, timestamp: -1 }, name: 'activity_user_date' },
              { key: { eventType: 1, timestamp: -1 }, name: 'activity_type_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'activity_retention' },
            ]),
            database.collection('user_locations').createIndexes([
              { key: { userId: 1, source: 1 }, unique: true, name: 'locations_user_source' },
              { key: { source: 1, coordinates: '2dsphere' }, name: 'locations_source_geo' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'locations_retention' },
            ]),
            database.collection('tracking_consents').createIndexes([
              { key: { userId: 1 }, unique: true, name: 'consent_user_id' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'consent_retention' },
            ]),
            database.collection('admin_audit_logs').createIndexes([
              { key: { timestamp: -1 }, name: 'admin_audit_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'admin_audit_retention' },
            ]),
          ]);

          const recoveredAt = new Date();
          await database.collection('user_sessions').updateMany(
            { disconnectedAt: { $exists: false } },
            [{
              $set: {
                disconnectedAt: recoveredAt,
                disconnectReason: 'server-restart',
                expiresAt: {
                  $dateAdd: {
                    startDate: '$lastSeenAt',
                    unit: 'day',
                    amount: 30,
                  },
                },
              },
            }],
          );
          await database.collection('users').updateMany(
            { activeConnections: { $gt: 0 } },
            [{
              $set: {
                activeConnections: 0,
                isOnline: false,
                expiresAt: {
                  $dateAdd: {
                    startDate: '$lastSeenAt',
                    unit: 'day',
                    amount: 30,
                  },
                },
              },
            }],
          );

          const openConversations = await database.collection('conversations')
            .find({ status: 'active' })
            .project({ startedAt: 1 })
            .toArray();
          if (openConversations.length) {
            const expiresAt = new Date(recoveredAt.getTime() + 90 * 24 * 60 * 60 * 1000);
            await database.collection('conversations').bulkWrite(openConversations.map((conversation) => ({
              updateOne: {
                filter: { _id: conversation._id, status: 'active' },
                update: [{
                  $set: {
                    endedAt: recoveredAt,
                    status: 'interrupted',
                    endReason: 'server-restart',
                    durationMs: { $max: [0, { $subtract: [recoveredAt, '$startedAt'] }] },
                    expiresAt,
                  },
                }],
              },
            })));
            const openConversationIds = openConversations.map((conversation) => conversation._id);
            await database.collection('conversation_participants').updateMany(
              { conversationId: { $in: openConversationIds } },
              { $set: { expiresAt: new Date(recoveredAt.getTime() + 30 * 24 * 60 * 60 * 1000) } },
            );
            const participants = await database.collection('conversation_participants')
              .find({ conversationId: { $in: openConversationIds } })
              .project({ conversationId: 1, userId: 1 })
              .toArray();
            const conversationMap = new Map(openConversations.map((conversation) => [conversation._id, conversation]));
            const durationByUser = new Map();
            for (const participant of participants) {
              const conversation = conversationMap.get(participant.conversationId);
              if (!conversation) continue;
              const durationMs = Math.max(0, recoveredAt.getTime() - conversation.startedAt.getTime());
              durationByUser.set(
                participant.userId,
                (durationByUser.get(participant.userId) || 0) + durationMs,
              );
            }
            if (durationByUser.size) {
              await database.collection('users').bulkWrite([...durationByUser].map(([userId, durationMs]) => ({
                updateOne: {
                  filter: { userId },
                  update: { $inc: { totalConversationDurationMs: durationMs } },
                },
              })));
            }
          }
          return database;
        })
        .catch((error) => {
          databasePromise = null;
          client = null;
          throw error;
        });
    }
    return databasePromise;
  }

  async function close() {
    const currentClient = client;
    databasePromise = null;
    client = null;
    if (currentClient) await currentClient.close();
  }

  return {
    configured: Boolean(config.mongoUri),
    getDatabase,
    close,
  };
}

module.exports = { createMongoService };
