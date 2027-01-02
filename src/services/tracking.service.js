const { randomUUID } = require('node:crypto');
const { HttpError } = require('../utils/httpError');

const IDENTIFIABLE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const CONVERSATION_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;

function readUserAgent(userAgent = '') {
  const browserMatch = userAgent.match(/Edg\/([\d.]+)/)
    || userAgent.match(/Firefox\/([\d.]+)/)
    || userAgent.match(/Chrome\/([\d.]+)/)
    || userAgent.match(/Version\/([\d.]+)/);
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
  return { browser, browserVersion: browserMatch?.[1] || null, operatingSystem, deviceType };
}

function createTrackingService({ config, database, privateData, geoIp, logger }) {
  const IDENTIFIABLE_RETENTION_MS = (config.identifiableRetentionDays || 30) * 24 * 60 * 60 * 1000;
  const CONVERSATION_RETENTION_MS = (config.conversationRetentionDays || 90) * 24 * 60 * 60 * 1000;
  const SECURITY_IP_RETENTION_MS = (config.securityIpRetentionDays || 90) * 24 * 60 * 60 * 1000;
  const SECURITY_IP_HEARTBEAT_INTERVAL_MS = 60 * 1000;
  const trustedProxyIps = new Set((config.trustedProxyIps || [])
    .map((address) => privateData.normalizeIp(address).toLowerCase())
    .filter(Boolean));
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
    return database.getDatabase();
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

  async function recordSecurityIp(socket) {
    const db = await database.getDatabase();
    if (!db) {
      if (config.nodeEnv === 'production') {
        throw new Error('Security IP history storage is not configured.');
      }
      return false;
    }

    const sessionId = typeof socket.id === 'string' ? socket.id : randomUUID();
    const directAddress = privateData.normalizeIp(socket.handshake.address);
    const directAddressIsTrustedProxy = trustedProxyIps.has(directAddress.toLowerCase());
    const headers = socket.handshake.headers || {};
    const usesTrustedProxyHops = config.trustedProxyHops > 0;
    let remoteAddress = usesTrustedProxyHops
      ? resolveSingleTrustedProxyAddress(headers)
      : directAddressIsTrustedProxy
        ? resolveForwardedAddress(headers)
        : directAddress;
    if (!privateData.isPublicIp(remoteAddress)) remoteAddress = '';
    if (!privateData.isPublicIp(remoteAddress)) {
      socket.data.securityIpStored = false;
      logger?.warn?.({ userId: socket.data.guestId, sessionId },
        'Skipping security IP history because a globally routable client address could not be resolved');
      if (config.nodeEnv === 'production') {
        throw new Error(usesTrustedProxyHops
          ? 'The configured proxy did not provide a valid public client address.'
          : 'The direct peer address is not globally routable.');
      }
      return false;
    }

    const encryptedIp = privateData.encryptIp(remoteAddress);
    if (!encryptedIp) throw new Error('Security IP encryption is not configured.');

    const connectedAt = new Date();
    let ipLocation = null;
    try {
      ipLocation = await geoIp.lookup(remoteAddress);
    } catch (error) {
      logger.error({ err: error }, 'Local GeoIP lookup failed; continuing without approximate location');
    }

    await db.collection('security_ip_history').insertOne({
      sessionId,
      userId: socket.data.guestId,
      encryptedIp,
      ipVersion: remoteAddress.includes(':') ? 6 : 4,
      ipLocation,
      connectedAt,
      lastSeenAt: connectedAt,
      expiresAt: new Date(connectedAt.getTime() + SECURITY_IP_RETENTION_MS),
    });
    socket.data.securityIpSessionId = sessionId;
    socket.data.securityIpLastSeenAt = connectedAt;
    socket.data.securityIpStored = true;
    return true;
  }

  function resolveForwardedAddress(headers) {
    const forwardedFor = Array.isArray(headers['x-forwarded-for'])
      ? headers['x-forwarded-for'].join(',')
      : headers['x-forwarded-for'];
    if (typeof forwardedFor === 'string' && forwardedFor.trim()) {
      const chain = forwardedFor.split(',').map((value) => privateData.normalizeIp(value.trim()));
      if (chain.some((address) => !address)) return '';
      for (let index = chain.length - 1; index >= 0; index -= 1) {
        const address = chain[index];
        if (!trustedProxyIps.has(address.toLowerCase())) return address;
      }
      return '';
    }

    const realIp = Array.isArray(headers['x-real-ip']) ? headers['x-real-ip'][0] : headers['x-real-ip'];
    return privateData.normalizeIp(realIp);
  }

  function resolveSingleTrustedProxyAddress(headers) {
    const forwardedFor = Array.isArray(headers['x-forwarded-for'])
      ? headers['x-forwarded-for'].join(',')
      : headers['x-forwarded-for'];
    if (typeof forwardedFor !== 'string' || !forwardedFor.trim()) return '';

    const forwardedChain = forwardedFor.split(',');
    const lastForwardedAddress = privateData.normalizeIp(forwardedChain[forwardedChain.length - 1].trim());
    const realIpHeader = headers['x-real-ip'];
    const realIp = privateData.normalizeIp(
      Array.isArray(realIpHeader)
        ? realIpHeader.length === 1 ? realIpHeader[0] : ''
        : realIpHeader,
    );
    if (!lastForwardedAddress || !realIp || lastForwardedAddress !== realIp) return '';
    return lastForwardedAddress;
  }

  async function recordSecurityHeartbeat(socket, now = new Date()) {
    const sessionId = socket.data.securityIpSessionId;
    const lastSeenAt = socket.data.securityIpLastSeenAt;
    if (!socket.data.securityIpStored || !sessionId
      || (lastSeenAt && now.getTime() - lastSeenAt.getTime() < SECURITY_IP_HEARTBEAT_INTERVAL_MS)) {
      return;
    }
    const db = await database.getDatabase();
    if (!db) throw new Error('Security IP history storage is unavailable.');
    await db.collection('security_ip_history').updateOne(
      { sessionId, userId: socket.data.guestId, disconnectedAt: { $exists: false } },
      {
        $set: {
          lastSeenAt: now,
          expiresAt: new Date(now.getTime() + SECURITY_IP_RETENTION_MS),
        },
      },
    );
    socket.data.securityIpLastSeenAt = now;
  }

  async function recordSecurityDisconnected(socket, now = new Date()) {
    const sessionId = socket.data.securityIpSessionId;
    if (!socket.data.securityIpStored || !sessionId) return;
    const db = await database.getDatabase();
    if (!db) throw new Error('Security IP history storage is unavailable.');
    await db.collection('security_ip_history').updateOne(
      { sessionId, userId: socket.data.guestId, disconnectedAt: { $exists: false } },
      {
        $set: {
          disconnectedAt: now,
          lastSeenAt: now,
          expiresAt: new Date(now.getTime() + SECURITY_IP_RETENTION_MS),
        },
      },
    );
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
          timeZone: location.timeZone || null,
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
        database.collection('strangers').deleteMany({
          $or: [{ userAId: userId }, { userBId: userId }],
        }),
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
    return {
      trackingAvailable: true,
      granted: await hasConsent(database, userId),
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
    const directAddress = privateData.normalizeIp(socket.handshake.address);
    const remoteAddress = privateData.isPublicIp(directAddress) ? directAddress : '';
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
          ipVersion: remoteAddress ? (remoteAddress.includes(':') ? 6 : 4) : null,
          ...clientInfo,
          ipLocation,
          expiresAt,
        },
        $unset: { encryptedIp: '', ipHash: '' },
        $setOnInsert: {
          userId,
          displayName: null,
          firstSeenAt: now,
          totalConversations: 0,
          totalVideoCalls: 0,
          totalTextChats: 0,
          totalCompletedCalls: 0,
          totalConversationDurationMs: 0,
          totalOnlineDurationMs: 0,
        },
        $inc: { totalSessions: 1, activeConnections: 1 },
      });
    await database.collection('user_sessions').insertOne({
      sessionId,
      userId,
      connectedAt: now,
      lastSeenAt: now,
      ipVersion: remoteAddress ? (remoteAddress.includes(':') ? 6 : 4) : null,
      ipLocation,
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

  async function recordHeartbeat(socket) {
    const now = new Date();
    socket.data.lastHeartbeatAt = now;

    return withTrackingOperation(
      [socket.data.guestId],
      () => recordHeartbeatInternal(socket, now),
    );
  }

  async function recordHeartbeatInternal(socket, now) {
    const database = await getDatabase();
    const userId = socket.data.guestId;
    const sessionId = socket.data.trackingSessionId;
    if (!database || !sessionId || !await hasConsent(database, userId)) return;

    const expiresAt = new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS);
    await Promise.all([
      database.collection('user_sessions').updateOne(
        { sessionId, userId, disconnectedAt: { $exists: false } },
        { $set: { lastSeenAt: now, expiresAt } },
      ),
      database.collection('users').updateOne(
        { userId },
        { $set: { lastHeartbeatAt: now, lastSeenAt: now, isOnline: true, expiresAt } },
      ),
    ]);
  }

  function getLiveStats() {
    const now = Date.now();
    const activeUserIds = new Set();
    let activeSessions = 0;
    for (const [userId, sockets] of connectedSockets) {
      for (const socket of sockets) {
        if (socket.data.lastHeartbeatAt
          && now - socket.data.lastHeartbeatAt.getTime() <= 60_000) {
          activeUserIds.add(userId);
          activeSessions += 1;
        }
      }
    }
    return {
      currentlyActiveUsers: activeSessions,
      totalOnlineStrangers: activeUserIds.size,
      activeSessions,
      activeVideoChats: [...activeConversationParticipants.values()]
        .filter((conversation) => conversation.type === 'video').length,
    };
  }

  async function getActiveUsers() {
    const now = Date.now();
    const activeUsers = new Map();
    for (const [userId, sockets] of connectedSockets) {
      let connectedAt = null;
      let lastActivityAt = null;
      const sessionIds = [];
      for (const socket of sockets) {
        const heartbeatAt = socket.data.lastHeartbeatAt instanceof Date
          ? socket.data.lastHeartbeatAt.getTime()
          : new Date(socket.data.lastHeartbeatAt).getTime();
        if (!Number.isFinite(heartbeatAt) || now - heartbeatAt > 60_000) continue;
        const socketConnectedAt = socket.data.connectedAt instanceof Date
          ? socket.data.connectedAt.getTime()
          : new Date(socket.data.connectedAt || heartbeatAt).getTime();
        connectedAt = connectedAt === null || socketConnectedAt < connectedAt
          ? socketConnectedAt
          : connectedAt;
        lastActivityAt = lastActivityAt === null || heartbeatAt > lastActivityAt
          ? heartbeatAt
          : lastActivityAt;
        if (typeof socket.data.securityIpSessionId === 'string') {
          sessionIds.push(socket.data.securityIpSessionId);
        }
      }
      if (connectedAt === null || lastActivityAt === null) continue;
      activeUsers.set(userId, {
        userId,
        connectionStatus: 'active',
        connectedAt: new Date(connectedAt).toISOString(),
        lastActivityAt: new Date(lastActivityAt).toISOString(),
        connectionDurationMs: Math.max(0, now - connectedAt),
        activeChat: null,
        ipAddress: null,
        ipLocation: null,
        sessionIds,
      });
    }

    for (const [roomId, conversation] of activeConversationParticipants) {
      if (!conversation.userIds.every((userId) => activeUsers.has(userId))) continue;
      for (const userId of conversation.userIds) {
        const user = activeUsers.get(userId);
        const connectedStrangerId = conversation.userIds.find((participantId) => participantId !== userId);
        user.activeChat = {
          roomId,
          connectedStrangerId,
          type: conversation.type,
          startedAt: conversation.startedAt.toISOString(),
          connectionDurationMs: Math.max(0, now - conversation.startedAt.getTime()),
        };
      }
    }

    const db = await database.getDatabase();
    if (db && activeUsers.size) {
      const sessionIds = [...activeUsers.values()].flatMap((user) => user.sessionIds);
      if (sessionIds.length) {
        const records = await db.collection('security_ip_history')
          .find({ sessionId: { $in: sessionIds } })
          .toArray();
        records.sort((left, right) => right.lastSeenAt - left.lastSeenAt);
        for (const record of records) {
          const activeUser = activeUsers.get(record.userId);
          if (!activeUser || activeUser.ipAddress) continue;
          activeUser.ipAddress = privateData.decryptIp(record.encryptedIp);
          activeUser.ipVersion = record.ipVersion || null;
          activeUser.ipLocation = record.ipLocation || null;
        }
      }
      const usersWithoutSecurityIp = [...activeUsers.values()]
        .filter((user) => !user.ipAddress)
        .map((user) => user.userId);
      if (usersWithoutSecurityIp.length) {
        const consents = await db.collection('tracking_consents')
          .find({
            userId: { $in: usersWithoutSecurityIp },
            active: true,
            expiresAt: { $gt: new Date(now) },
          })
          .project({ userId: 1 }).toArray();
        const consentedIds = consents.map((consent) => consent.userId);
        if (consentedIds.length) {
          const records = await db.collection('users').find({ userId: { $in: consentedIds } })
            .project({ userId: 1, encryptedIp: 1, ipLocation: 1, ipVersion: 1 })
            .toArray();
          for (const record of records) {
            const activeUser = activeUsers.get(record.userId);
            if (!activeUser || activeUser.ipAddress) continue;
            activeUser.ipAddress = privateData.decryptIp(record.encryptedIp);
            activeUser.ipVersion = record.ipVersion || null;
            activeUser.ipLocation = record.ipLocation || null;
          }
        }
      }
    }

    return [...activeUsers.values()].map(({ sessionIds, ...user }) => user)
      .sort((left, right) => right.lastActivityAt.localeCompare(left.lastActivityAt));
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
    const session = await database.collection('user_sessions').findOne({ sessionId, userId });
    const onlineDurationMs = Math.max(0, now.getTime() - session.connectedAt.getTime());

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
    await database.collection('users').updateOne(
      { userId },
      { $inc: { totalOnlineDurationMs: onlineDurationMs } },
    );
    await database.collection('user_sessions').updateOne(
      { sessionId, userId },
      { $set: { onlineDurationMs } },
    );
    await recordActivity(database, userId, 'user:disconnected', {
      sessionId,
      timestamp: now,
      metadata: { reason },
    });
  }

  async function recordConversationStarted({ roomId, userIds, type }) {
    const startedAt = new Date();
    activeConversationParticipants.set(roomId, { userIds, type, startedAt });
    return withTrackingOperation(userIds, async () => {
      await ensureConsentSessions(userIds);
      await recordConversationStartedInternal({ roomId, userIds, type, startedAt });
    });
  }

  async function recordConversationStartedInternal({ roomId, userIds, type, startedAt }) {
    const database = await getDatabase();
    if (!database || !['video', 'text'].includes(type)) return;
    const now = startedAt || new Date();
    const consents = await database.collection('tracking_consents')
      .find({ userId: { $in: userIds }, active: true, expiresAt: { $gt: now } })
      .project({ userId: 1 })
      .toArray();
    const consentedIds = new Set(consents.map((consent) => consent.userId));
    if (consentedIds.size === 0) return;

    const participants = [...consentedIds].map((userId) => ({ userId }));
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
    await Promise.all(participants.map(({ userId }) => upsertOne(
      database.collection('conversation_participants'),
      { conversationId: roomId, userId },
      {
        $setOnInsert: {
          conversationId: roomId,
          userId,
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

    if (userIds.length === 2 && validParticipants.length === 2) {
      const [userAId, userBId] = userIds;
      await database.collection('strangers').insertOne({
        _id: roomId,
        connectionId: roomId,
        userAId,
        userBId,
        type,
        connectedAt: now,
        status: 'active',
        expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS),
      });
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
    const conversation = activeConversationParticipants.get(roomId);
    const userIds = conversation?.userIds || [];
    activeConversationParticipants.delete(roomId);
    return withTrackingOperation(userIds, () => recordConversationEndedInternal(roomId, reason))
      .finally(() => activeConversationParticipants.delete(roomId));
  }

  async function recordConversationEndedInternal(roomId, reason) {
    const database = await getDatabase();
    if (!database || !roomId) return;
    const now = new Date();
    const conversation = await database.collection('conversations')
      .findOne({ _id: roomId, status: 'active' });
    if (!conversation) return;
    const durationMs = Math.max(0, now.getTime() - conversation.startedAt.getTime());
    const updateResult = await database.collection('conversations').updateOne(
      { _id: roomId, status: 'active' },
      {
        $set: {
          endedAt: now,
          status: 'completed',
          endReason: reason,
          durationMs,
          expiresAt: new Date(now.getTime() + CONVERSATION_RETENTION_MS),
        },
      },
    );
    if (!updateResult.matchedCount) return;
    await database.collection('strangers').updateOne(
      { connectionId: roomId, status: 'active' },
      {
        $set: {
          endedAt: now,
          status: 'completed',
          endReason: reason,
          durationMs,
          expiresAt: new Date(now.getTime() + IDENTIFIABLE_RETENTION_MS),
        },
      },
    );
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

  function decryptIp(encryptedIp) {
    return privateData.decryptIp(encryptedIp);
  }

  return {
    configured: config.trackingConfigured,
    updateConsent,
    getConsent,
    registerSocket,
    unregisterSocket,
    recordHeartbeat,
    getLiveStats,
    getActiveUsers,
    recordConnected,
    recordDisconnected,
    recordSecurityIp,
    recordSecurityHeartbeat,
    recordSecurityDisconnected,
    recordConversationStarted,
    recordConversationEnded,
    hasConsent,
    decryptIp,
  };
}

module.exports = {
  createTrackingService,
  IDENTIFIABLE_RETENTION_MS,
  CONVERSATION_RETENTION_MS,
};
