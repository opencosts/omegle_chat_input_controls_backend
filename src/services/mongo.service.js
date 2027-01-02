const { MongoClient } = require('mongodb');
const { recoverPersistentData } = require('./databaseRecovery.service');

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
              { key: { lastHeartbeatAt: -1 }, name: 'users_last_heartbeat' },
              { key: { 'ipLocation.city': 1, 'ipLocation.country': 1 }, name: 'users_location' },
              { key: { ipHash: 1 }, name: 'users_ip_hash' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'users_retention' },
            ]),
            database.collection('user_sessions').createIndexes([
              { key: { sessionId: 1 }, unique: true, name: 'sessions_session_id' },
              { key: { userId: 1, connectedAt: -1 }, name: 'sessions_user_date' },
              { key: { 'encryptedIp.hash': 1, connectedAt: -1 }, name: 'sessions_ip_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'sessions_retention' },
            ]),
            database.collection('security_ip_history').createIndexes([
              { key: { sessionId: 1 }, unique: true, name: 'security_ip_session_id' },
              { key: { userId: 1, connectedAt: -1 }, name: 'security_ip_user_date' },
              { key: { 'encryptedIp.hash': 1, lastSeenAt: -1 }, name: 'security_ip_hash_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'security_ip_retention' },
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
            database.collection('admin_users').createIndexes([
              { key: { username: 1 }, unique: true, name: 'admin_users_username' },
            ]),
            database.collection('strangers').createIndexes([
              { key: { connectionId: 1 }, unique: true, name: 'strangers_connection_id' },
              { key: { userAId: 1, connectedAt: -1 }, name: 'strangers_user_a_date' },
              { key: { userBId: 1, connectedAt: -1 }, name: 'strangers_user_b_date' },
              { key: { connectedAt: -1 }, name: 'strangers_connection_date' },
              { key: { expiresAt: 1 }, expireAfterSeconds: 0, name: 'strangers_retention' },
            ]),
          ]);

          await recoverPersistentData(database, new Date(), {
            identifiableRetentionDays: config.identifiableRetentionDays,
            conversationRetentionDays: config.conversationRetentionDays,
            securityIpRetentionDays: config.securityIpRetentionDays,
          });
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
