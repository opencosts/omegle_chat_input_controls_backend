const { randomUUID } = require('node:crypto');
const { HttpError } = require('../utils/httpError');

const IDENTIFIABLE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const CONVERSATION_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;

function readUserAgent(userAgent = '') {
  const browser = /Edg\//.test(userAgent) ? 'Edge'
    : /Firefox\//.test(userAgent) ? 'Firefox'
      : /Chrome\//.test(userAgent) ? 'Chrome'
        : /Safari\//.test(userAgent) && !/Chrome\//.test(userAgent) ? 'Safari'
          : 'Other';
  const operatingSystem = /Windows/.test(userAgent) ? 'Windows'
    : /Android/.test(userAgent) ? 'Android'
      : /iPhone|iPad|iPod/.test(userAgent) ? 'iOS'
        : /Mac OS/.test(userAgent) ? 'macOS'
          : /Linux/.test(userAgent) ? 'Linux'
            : 'Other';
  const deviceType = /iPad|Tablet|PlayBook|Silk/.test(userAgent) ? 'tablet'
    : /Mobile|iPhone|Android/.test(userAgent) ? 'mobile'
      : 'desktop';
  return { browser, operatingSystem, deviceType };
}

function createTrackingService({ config, mongo, privateData, geoIp, logger }) {
  const connectedSockets = new Map();
  const activeConversationParticipants = new Map();
  const pendingOperations = new Map();

  function withTrackingOperation(userIds, operation) {
    let release;
    const done = new Promise((resolve) => { release = resolve; });
    const uniqueUserIds = [...new Set(userIds)];
    for (const userId of uniqueUserIds) {
      const operations = pendingOperations.get(userId) || new Set();
      operations.add(done);
      pendingOperations.set(userId, operations);
    }
    return Promise.resolve().then(operation).finally(() => {
      release();
      for (const userId of uniqueUserIds) {
        const operations = pendingOperations.get(userId);
        operations?.delete(done);
        if (!operations?.size) pendingOperations.delete(userId);
      }
    });
  }

  async function getDatabase() {
    if (!config.trackingConfigured) return null;
    return mongo.getDatabase();
  }

  async function upsertOne(collection, filter, update) {
    try {
      return await collection.updateOne(filter, update, { upsert: true });
    } catch (error) {
      if (error.code !== 11000) throw error;
      return collection.updateOne(filter, update);
    }
  }

  async function hasConsent(database, userId) {
    return Boolean(await database.collection('tracking_consents').findOne({
      userId,
      active: true,
      expiresAt: { $gt: new Date() },
    }, { projection: { _id: 1 } }));
  }

  async function recordActivity(database, userId, eventType, options = {}) {
    if (!await hasConsent(database, userId)) return;
    const now = options.timestamp || new Date();
    await database.collection('activity_logs').insertOne({
      eventId: randomUUID(),
      userId,
      sessionId: options.sessionId || null,
      conversationId: options.conversationId || null,
      eventType,
      timestamp: now,
      metadata: options.metadata || {},
      expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS),
    });
  }

  async function updateLocation(database, userId, location, source, now) {
    if (!location || !Number.isFinite(location.latitude) || !Number.isFinite(location.longitude)) return;
    const coordinates = [location.longitude, location.latitude];
    await upsertOne(database.collection('user_locations'),
      { userId, source },
      {
        $set: {
          source,
          coordinates: { type: 'Point', coordinates },
          latitude: location.latitude,
          longitude: location.longitude,
          accuracy: location.accuracy ?? null,
          accuracyRadiusKm: location.accuracyRadiusKm ?? null,
          country: location.country || null,
          region: location.region || null,
          city: location.city || null,
          isp: location.isp || null,
          updatedAt: now,
          expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS),
        },
      });
  }

  async function updateConsent(userId, granted) {
    const database = await getDatabase();
    if (!database) {
      throw new HttpError(503, 'Privacy tracking is not configured on this server.', 'TRACKING_UNAVAILABLE');
    }

    if (!granted) {
      const now = new Date();
      await database.collection('tracking_consents').updateOne(
        { userId, active: true },
        { $set: { active: false, revokedAt: now } },
      );
      const activeSockets = [...(connectedSockets.get(userId) || [])];
      await Promise.all([
        ...activeSockets.flatMap((socket) => [
          socket.data.trackingConnectionPromise,
          socket.data.trackingDisconnectPromise,
        ]),
        ...(pendingOperations.get(userId) || []),
      ]);
      for (const socket of connectedSockets.get(userId) || []) {
        delete socket.data.trackingSessionId;
      }
      const participantRecords = await database.collection('conversation_participants')
        .find({ userId })
        .project({ conversationId: 1 })
        .toArray();
      const conversationIds = [...new Set(participantRecords.map((participant) => participant.conversationId))];
      await Promise.all([
        database.collection('tracking_consents').deleteOne({ userId }),
        database.collection('users').deleteOne({ userId }),
        database.collection('user_sessions').deleteMany({ userId }),
        database.collection('activity_logs').deleteMany({ userId }),
        database.collection('user_locations').deleteMany({ userId }),
        database.collection('conversation_participants').deleteMany({ userId }),
        database.collection('admin_audit_logs').deleteMany({ targetId: userId }),
      ]);
      if (conversationIds.length) {
        const remainingParticipants = await database.collection('conversation_participants').aggregate([
          { $match: { conversationId: { $in: conversationIds } } },
          { $group: { _id: '$conversationId', count: { $sum: 1 } } },
        ]).toArray();
        const countByConversation = new Map(remainingParticipants.map((entry) => [entry._id, entry.count]));
        await database.collection('conversations').bulkWrite(conversationIds.map((conversationId) => ({
          updateOne: {
            filter: { _id: conversationId },
            update: { $set: { participantCount: countByConversation.get(conversationId) || 0 } },
          },
        })));
      }
      return { granted: false };
    }

    const now = new Date();
    await upsertOne(database.collection('tracking_consents'),
      { userId },
      {
        $set: {
          active: true,
          consentVersion: '1',
          grantedAt: now,
          expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS),
        },
      });
    await ensureConsentSessions([userId]);
    return { granted: true, grantedAt: now.toISOString() };
  }

  async function ensureConsentSessions(userIds) {
    await Promise.all([...new Set(userIds)].flatMap((userId) => (
      [...(connectedSockets.get(userId) || [])].map(async (socket) => {
        await socket.data.trackingConnectionPromise;
        if (socket.data.trackingSessionId) return;
        const connectionPromise = recordConnected(socket);
        socket.data.trackingConnectionPromise = connectionPromise;
        await connectionPromise;
      })
    )));
  }

  async function getConsent(userId) {
    const database = await getDatabase();
    if (!database) return { trackingAvailable: false, granted: false };
    const granted = await hasConsent(database, userId);
    const location = granted
      ? await database.collection('user_locations').findOne(
        { userId, source: 'browser-gps' },
        { projection: { _id: 1 } },
      )
      : null;
    return {
      trackingAvailable: true,
      granted,
      locationShared: Boolean(location),
    };
  }

  async function recordConnected(socket) {
    if (socket.data.trackingSessionId) return true;
    if (socket.data.trackingWritePromise) return socket.data.trackingWritePromise;
    const connectionPromise = recordConnectedInternal(socket);
    socket.data.trackingWritePromise = connectionPromise;
    try {
      return await connectionPromise;
    } finally {
      if (socket.data.trackingWritePromise === connectionPromise) {
        delete socket.data.trackingWritePromise;
      }
    }
  }

  async function recordConnectedInternal(socket) {
    const database = await getDatabase();
    if (!database || !await hasConsent(database, socket.data.guestId)) return false;

    const userId = socket.data.guestId;
    const sessionId = socket.id;
    const now = new Date();
    const previousUser = await database.collection('users').findOne(
      { userId },
      { projection: { isOnline: 1, lastSeenAt: 1 } },
    );
    const recentlyDisconnected = previousUser
      && !previousUser.isOnline
      && previousUser.lastSeenAt
      && now.getTime() - previousUser.lastSeenAt.getTime() <= 5 * 60 * 1000;
    const remoteAddress = privateData.normalizeIp(socket.handshake.address);
    const encryptedIp = remoteAddress ? privateData.encryptIp(remoteAddress) : null;
    const userAgent = socket.handshake.headers['user-agent'] || '';
    const clientInfo = readUserAgent(userAgent);
    let ipLocation = null;
    if (remoteAddress) {
      try {
        ipLocation = await geoIp.lookup(remoteAddress);
      } catch (error) {
        logger.error({ err: error }, 'Local GeoIP lookup failed; continuing without approximate location');
      }
    }
    const expiresAt = new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS);

    await upsertOne(database.collection('users'),
      { userId },
      {
        $set: {
          lastSeenAt: now,
          isOnline: true,
          encryptedIp,
          ipHash: encryptedIp?.hash || null,
          ...clientInfo,
          ipLocation,
          expiresAt,
        },
        $setOnInsert: {
          userId,
          displayName: null,
          firstSeenAt: now,
          totalConversations: 0,
          totalVideoCalls: 0,
          totalTextChats: 0,
          totalCompletedCalls: 0,
          totalConversationDurationMs: 0,
        },
        $inc: { totalSessions: 1, activeConnections: 1 },
      });
    await database.collection('user_sessions').insertOne({
      sessionId,
      userId,
      connectedAt: now,
      lastSeenAt: now,
      encryptedIp,
      ...clientInfo,
      expiresAt,
    });
    if (ipLocation) await updateLocation(database, userId, ipLocation, 'ip-approximate', now);
    socket.data.trackingSessionId = sessionId;
    await recordActivity(database, userId, 'user:connected', { sessionId, timestamp: now });
    if (recentlyDisconnected) {
      await recordActivity(database, userId, 'user:reconnected', { sessionId, timestamp: now });
    }
    return true;
  }

  function registerSocket(socket) {
    const userId = socket.data.guestId;
    const sockets = connectedSockets.get(userId) || new Set();
    sockets.add(socket);
    connectedSockets.set(userId, sockets);
  }

  function unregisterSocket(socket) {
    const sockets = connectedSockets.get(socket.data.guestId);
    if (!sockets) return;
    sockets.delete(socket);
    if (!sockets.size) connectedSockets.delete(socket.data.guestId);
  }

  async function recordDisconnected(socket, reason) {
    return withTrackingOperation(
      [socket.data.guestId],
      () => recordDisconnectedInternal(socket, reason),
    );
  }

  async function recordDisconnectedInternal(socket, reason) {
    const database = await getDatabase();
    const userId = socket.data.guestId;
    const sessionId = socket.data.trackingSessionId;
    if (!database || !sessionId || !await hasConsent(database, userId)) return;

    const now = new Date();
    const expiresAt = new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS);
    const sessionResult = await database.collection('user_sessions').updateOne(
      { sessionId, userId, disconnectedAt: { $exists: false } },
      { $set: { disconnectedAt: now, disconnectReason: reason, lastSeenAt: now, expiresAt } },
    );
    if (!sessionResult.modifiedCount) return;

    const activeConnections = {
      $max: [0, { $subtract: [{ $ifNull: ['$activeConnections', 0] }, 1] }],
    };
    await database.collection('users').updateOne(
      { userId },
      [{
        $set: {
          activeConnections,
          isOnline: { $gt: [activeConnections, 0] },
          lastSeenAt: now,
          expiresAt,
        },
      }],
    );
    await recordActivity(database, userId, 'user:disconnected', {
      sessionId,
      timestamp: now,
      metadata: { reason },
    });
  }

  async function recordConversationStarted({ roomId, userIds, type }) {
    activeConversationParticipants.set(roomId, userIds);
    return withTrackingOperation(userIds, async () => {
      await ensureConsentSessions(userIds);
      await recordConversationStartedInternal({ roomId, userIds, type });
    });
  }

  async function recordConversationStartedInternal({ roomId, userIds, type }) {
    const database = await getDatabase();
    if (!database || !['video', 'text'].includes(type)) return;
    const now = new Date();
    const consents = await database.collection('tracking_consents')
      .find({ userId: { $in: userIds }, active: true, expiresAt: { $gt: now } })
      .project({ userId: 1 })
      .toArray();
    const consentedIds = new Set(consents.map((consent) => consent.userId));
    if (consentedIds.size === 0) return;

    const users = await database.collection('users')
      .find({ userId: { $in: [...consentedIds] } })
      .project({ userId: 1, encryptedIp: 1, ipLocation: 1 })
      .toArray();
    const usersById = new Map(users.map((user) => [user.userId, user]));
    const participants = [...consentedIds].map((userId) => ({
      userId,
      encryptedIp: usersById.get(userId)?.encryptedIp || null,
    }));
    try {
      await database.collection('conversations').insertOne({
        _id: roomId,
        type,
        participantCount: participants.length,
        startedAt: now,
        status: 'active',
      });
    } catch (error) {
      if (error.code === 11000) return;
      throw error;
    }
    await Promise.all(participants.map(({ userId, encryptedIp }) => upsertOne(
      database.collection('conversation_participants'),
      { conversationId: roomId, userId },
      {
        $setOnInsert: {
          conversationId: roomId,
          userId,
          encryptedIp,
          joinedAt: now,
        },
      },
    )));

    const currentConsents = await database.collection('tracking_consents')
      .find({ userId: { $in: [...consentedIds] }, active: true, expiresAt: { $gt: new Date() } })
      .project({ userId: 1 })
      .toArray();
    const currentlyConsentedIds = new Set(currentConsents.map((consent) => consent.userId));
    const validParticipants = participants.filter((participant) => currentlyConsentedIds.has(participant.userId));
    if (!validParticipants.length) {
      await database.collection('conversation_participants').deleteMany({ conversationId: roomId });
      await database.collection('conversations').updateOne(
        { _id: roomId },
        { $set: { participantCount: 0 } },
      );
      return;
    }
    if (validParticipants.length !== participants.length) {
      await database.collection('conversation_participants').deleteMany({
        conversationId: roomId,
        userId: { $nin: [...currentlyConsentedIds] },
      });
      await database.collection('conversations').updateOne(
        { _id: roomId },
        { $set: { participantCount: validParticipants.length } },
      );
    }

    await Promise.all(validParticipants.map(async ({ userId }) => {
      await upsertOne(database.collection('users'),
        { userId },
        {
          $setOnInsert: {
            userId,
            displayName: null,
            firstSeenAt: now,
            lastSeenAt: now,
            totalSessions: 0,
            totalCompletedCalls: 0,
            totalConversationDurationMs: 0,
            activeConnections: 0,
          },
          $inc: {
            totalConversations: 1,
            [type === 'video' ? 'totalVideoCalls' : 'totalTextChats']: 1,
          },
        });
      await recordActivity(database, userId, 'conversation:started', {
        conversationId: roomId,
        timestamp: now,
        metadata: { type },
      });
      await recordActivity(database, userId, `${type}:started`, {
        conversationId: roomId,
        timestamp: now,
      });
    }));
  }

  async function recordConversationEnded(roomId, reason) {
    const userIds = activeConversationParticipants.get(roomId) || [];
    return withTrackingOperation(userIds, () => recordConversationEndedInternal(roomId, reason))
      .finally(() => activeConversationParticipants.delete(roomId));
  }

  async function recordConversationEndedInternal(roomId, reason) {
    const database = await getDatabase();
    if (!database || !roomId) return;
    const now = new Date();
    const conversation = await database.collection('conversations').findOneAndUpdate(
      { _id: roomId, status: 'active' },
      [{
        $set: {
          endedAt: now,
          status: 'completed',
          endReason: reason,
          durationMs: { $max: [0, { $subtract: [now, '$startedAt'] }] },
          expiresAt: new Date(now.getTime() + CONVERSATION_RETENTION_MS),
        },
      }],
      { returnDocument: 'before' },
    );
    if (!conversation) return;
    const durationMs = Math.max(0, now.getTime() - conversation.startedAt.getTime());
    const participants = await database.collection('conversation_participants')
      .find({ conversationId: roomId })
      .toArray();
    await database.collection('conversation_participants').updateMany(
      { conversationId: roomId },
      { $set: { expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS) } },
    );
    await Promise.all(participants.map(async ({ userId }) => {
      if (!await hasConsent(database, userId)) return;
      await database.collection('users').updateOne(
        { userId },
        {
          $inc: {
            totalConversationDurationMs: durationMs,
            ...(conversation.type === 'video' ? { totalCompletedCalls: 1 } : {}),
          },
        },
      );
      await recordActivity(database, userId, 'conversation:ended', {
        conversationId: roomId,
        timestamp: now,
        metadata: { type: conversation.type, durationMs, reason },
      });
      await recordActivity(database, userId, `${conversation.type}:ended`, {
        conversationId: roomId,
        timestamp: now,
        metadata: { durationMs, reason },
      });
    }));
  }

  async function saveBrowserLocation(userId, location) {
    return withTrackingOperation([userId], () => saveBrowserLocationInternal(userId, location));
  }

  async function saveBrowserLocationInternal(userId, location) {
    const database = await getDatabase();
    if (!database || !await hasConsent(database, userId)) {
      throw new HttpError(403, 'Enable optional activity tracking before sharing your location.', 'LOCATION_CONSENT_REQUIRED');
    }
    const now = new Date();
    await updateLocation(database, userId, location, 'browser-gps', now);
    await database.collection('users').updateOne(
      { userId },
      {
        $set: {
          gpsLocation: {
            latitude: location.latitude,
            longitude: location.longitude,
            accuracy: location.accuracy,
            updatedAt: now,
          },
          expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS),
        },
      },
    );
    await recordActivity(database, userId, 'user:location-shared', { timestamp: now });
    if (!await hasConsent(database, userId)) {
      await removeBrowserLocation(userId);
      throw new HttpError(403, 'Location consent was revoked before the location could be saved.', 'LOCATION_CONSENT_REVOKED');
    }
  }

  async function removeBrowserLocation(userId) {
    const database = await getDatabase();
    if (!database) {
      throw new HttpError(503, 'Privacy tracking is not configured on this server.', 'TRACKING_UNAVAILABLE');
    }
    await Promise.all([
      database.collection('user_locations').deleteOne({ userId, source: 'browser-gps' }),
      database.collection('users').updateOne({ userId }, { $unset: { gpsLocation: '' } }),
    ]);
  }

  function decryptIp(encryptedIp) {
    return privateData.decryptIp(encryptedIp);
  }

  return {
    configured: config.trackingConfigured,
    updateConsent,
    getConsent,
    registerSocket,
    unregisterSocket,
    recordConnected,
    recordDisconnected,
    recordConversationStarted,
    recordConversationEnded,
    saveBrowserLocation,
    removeBrowserLocation,
    hasConsent,
    decryptIp,
  };
}

module.exports = {
  createTrackingService,
  IDENTIFIABLE_RETENTION_MS,
  CONVERSATION_RETENTION_MS,
};
