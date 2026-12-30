const { HttpError } = require('../utils/httpError');

const DAY_MS = 24 * 60 * 60 * 1000;

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function createAdminDataService({ database: databaseService, privateData, tracking, config }) {
  async function database() {
    const db = await databaseService.getDatabase();
    if (!db) throw new HttpError(503, 'Admin data storage is not configured.', 'ADMIN_DATA_UNAVAILABLE');
    return db;
  }

  function dateFilter(from, to, field = 'startedAt') {
    const filter = {};
    if (from || to) {
      filter[field] = {};
      if (from) filter[field].$gte = new Date(from);
      if (to) filter[field].$lte = new Date(to);
    }
    return filter;
  }

  async function getConversationParticipants(db, conversationIds) {
    if (!conversationIds.length) return new Map();
    const participantRecords = await db.collection('conversation_participants')
      .find({ conversationId: { $in: conversationIds } })
      .toArray();
    const userIds = [...new Set(participantRecords.map((participant) => participant.userId))];
    const users = userIds.length
      ? await db.collection('users').find({ userId: { $in: userIds } })
        .project({ userId: 1, displayName: 1, ipLocation: 1 }).toArray()
      : [];
    const userMap = new Map(users.map((user) => [user.userId, user]));
    const participantsByConversation = new Map();
    for (const participant of participantRecords) {
      const user = userMap.get(participant.userId);
      const details = participantsByConversation.get(participant.conversationId) || [];
      details.push({
        userId: participant.userId,
        name: user?.displayName || 'Anonymous guest',
        ipAddress: tracking.decryptIp(participant.encryptedIp),
        location: user?.ipLocation || null,
      });
      participantsByConversation.set(participant.conversationId, details);
    }
    return participantsByConversation;
  }

  async function getDashboard({ from, to }) {
    const db = await database();
    const range = dateFilter(from, to);
    const activeRange = dateFilter(from, to, 'lastSeenAt');
    const conversationCollection = db.collection('conversations');
    const [
      totalUsers,
      activeUsers,
      currentlyOnlineUsers,
      totalVideoCalls,
      totalTextConversations,
      totalCompletedCalls,
      totalStrangerConnections,
      durationSummary,
      uniqueIpHashes,
      dailyActiveUsers,
      typeDistribution,
      locationDistribution,
    ] = await Promise.all([
      db.collection('users').countDocuments({}),
      db.collection('users').countDocuments(activeRange),
      db.collection('users').countDocuments({ activeConnections: { $gt: 0 } }),
      conversationCollection.countDocuments({ ...range, type: 'video' }),
      conversationCollection.countDocuments({ ...range, type: 'text' }),
      conversationCollection.countDocuments({ ...range, type: 'video', status: 'completed' }),
      db.collection('strangers').countDocuments({ ...dateFilter(from, to, 'connectedAt') }),
      conversationCollection.aggregate([
        { $match: { ...range, type: 'video', status: 'completed' } },
        { $group: { _id: null, durationMs: { $sum: '$durationMs' }, averageMs: { $avg: '$durationMs' } } },
      ]).toArray(),
      db.collection('users').aggregate([
        { $match: { ipHash: { $type: 'string' } } },
        { $group: { _id: '$ipHash' } },
        { $count: 'count' },
      ]).toArray(),
      db.collection('activity_logs').aggregate([
        { $match: { ...dateFilter(from, to, 'timestamp'), eventType: 'user:connected' } },
        { $group: { _id: { day: { $dateToString: { date: '$timestamp', format: '%Y-%m-%d' } }, userId: '$userId' } } },
        { $group: { _id: '$_id.day', users: { $sum: 1 } } },
        { $sort: { _id: 1 } },
      ]).toArray(),
      conversationCollection.aggregate([
        { $match: range },
        { $group: { _id: '$type', count: { $sum: 1 } } },
      ]).toArray(),
      db.collection('users').aggregate([
        { $match: { 'ipLocation.country': { $type: 'string' } } },
        { $group: { _id: '$ipLocation.country', users: { $sum: 1 } } },
        { $sort: { users: -1 } },
        { $limit: 12 },
      ]).toArray(),
    ]);
    const duration = durationSummary[0] || { durationMs: 0, averageMs: 0 };
    return {
      totalUsers,
      activeUsers,
      currentlyOnlineUsers,
      totalVideoCalls,
      totalTextConversations,
      totalCompletedCalls,
      totalStrangerConnections,
      totalCallDurationMs: duration.durationMs || 0,
      averageCallDurationMs: Math.round(duration.averageMs || 0),
      uniqueIpAddresses: uniqueIpHashes[0]?.count || 0,
      dailyActiveUsers: dailyActiveUsers.map((item) => ({ date: item._id, users: item.users })),
      typeDistribution: typeDistribution.map((item) => ({ type: item._id, count: item.count })),
      locationDistribution: locationDistribution.map((item) => ({ country: item._id, users: item.users })),
    };
  }

  async function listUsers({ search, from, to, page, limit }) {
    const db = await database();
    const filter = dateFilter(from, to, 'firstSeenAt');
    if (search) {
      const escaped = new RegExp(escapeRegex(search), 'i');
      const conditions = [
        { userId: escaped },
        { displayName: escaped },
        { 'ipLocation.city': escaped },
        { 'ipLocation.country': escaped },
      ];
      const normalizedIp = privateData.normalizeIp(search);
      if (normalizedIp && config.trackingConfigured) {
        conditions.push({ ipHash: privateData.hashIp(normalizedIp) });
      }
      filter.$or = conditions;
    }

    const [users, total] = await Promise.all([
      db.collection('users').find(filter, {
        projection: { ipHash: 0, gpsLocation: 0 },
      }).sort({ lastSeenAt: -1 }).skip((page - 1) * limit).limit(limit).toArray(),
      db.collection('users').countDocuments(filter),
    ]);
    const userIds = users.map((user) => user.userId);
    const connections = userIds.length
      ? await db.collection('strangers').find({
        $or: [{ userAId: { $in: userIds } }, { userBId: { $in: userIds } }],
      }).project({ userAId: 1, userBId: 1 }).toArray()
      : [];
    const peersByUser = new Map(userIds.map((userId) => [userId, new Set()]));
    for (const connection of connections) {
      if (peersByUser.has(connection.userAId) && connection.userBId !== connection.userAId) {
        peersByUser.get(connection.userAId).add(connection.userBId);
      }
      if (peersByUser.has(connection.userBId) && connection.userAId !== connection.userBId) {
        peersByUser.get(connection.userBId).add(connection.userAId);
      }
    }
    return {
      items: users.map((user) => ({
        ...user,
        ipAddress: tracking.decryptIp(user.encryptedIp),
        distinctStrangers: peersByUser.get(user.userId)?.size || 0,
        encryptedIp: undefined,
      })),
      page,
      limit,
      total,
      pages: Math.ceil(total / limit),
    };
  }

  async function listStrangers({ userId, from, to, page, limit }) {
    const db = await database();
    const filter = dateFilter(from, to, 'connectedAt');
    if (userId) {
      filter.$or = [{ userAId: userId }, { userBId: userId }];
    }
    const [connections, total] = await Promise.all([
      db.collection('strangers').find(filter).sort({ connectedAt: -1 })
        .skip((page - 1) * limit).limit(limit).toArray(),
      db.collection('strangers').countDocuments(filter),
    ]);
    const userIds = [...new Set(connections.flatMap((connection) => [
      connection.userAId,
      connection.userBId,
    ]))];
    const users = userIds.length
      ? await db.collection('users').find({ userId: { $in: userIds } })
        .project({ userId: 1, displayName: 1 }).toArray()
      : [];
    const userNames = new Map(users.map((user) => [user.userId, user.displayName || 'Anonymous guest']));
    return {
      items: connections.map((connection) => ({
        connectionId: connection.connectionId,
        type: connection.type,
        connectedAt: connection.connectedAt,
        endedAt: connection.endedAt || null,
        status: connection.status,
        durationMs: connection.durationMs ?? null,
        userA: {
          userId: connection.userAId,
          name: userNames.get(connection.userAId) || 'Anonymous guest',
          ipAddress: tracking.decryptIp(connection.userAIp),
          location: connection.userALocation || null,
        },
        userB: {
          userId: connection.userBId,
          name: userNames.get(connection.userBId) || 'Anonymous guest',
          ipAddress: tracking.decryptIp(connection.userBIp),
          location: connection.userBLocation || null,
        },
      })),
      page,
      limit,
      total,
      pages: Math.ceil(total / limit),
    };
  }

  async function listConversations({ from, to, page, limit }) {
    const db = await database();
    const filter = dateFilter(from, to);
    const [items, total] = await Promise.all([
      db.collection('conversations').find(filter).sort({ startedAt: -1 })
        .skip((page - 1) * limit).limit(limit).toArray(),
      db.collection('conversations').countDocuments(filter),
    ]);
    const participantsByConversation = await getConversationParticipants(db, items.map((item) => item._id));
    return {
      items: items.map((conversation) => ({
        ...conversation,
        participants: participantsByConversation.get(conversation._id) || [],
      })),
      page,
      limit,
      total,
      pages: Math.ceil(total / limit),
    };
  }

  async function getConversation(id) {
    const db = await database();
    const conversation = await db.collection('conversations').findOne({ _id: id });
    if (!conversation) throw new HttpError(404, 'Conversation was not found.', 'CONVERSATION_NOT_FOUND');
    const [participantsByConversation, events] = await Promise.all([
      getConversationParticipants(db, [id]),
      db.collection('activity_logs').find({ conversationId: id }).sort({ timestamp: 1 }).limit(500).toArray(),
    ]);
    return {
      ...conversation,
      participants: participantsByConversation.get(id) || [],
      events,
    };
  }

  async function listActivity(userId, { page, limit }) {
    const db = await database();
    const filter = { userId };
    const [items, total] = await Promise.all([
      db.collection('activity_logs').find(filter).sort({ timestamp: -1 })
        .skip((page - 1) * limit).limit(limit).toArray(),
      db.collection('activity_logs').countDocuments(filter),
    ]);
    return { items, page, limit, total, pages: Math.ceil(total / limit) };
  }

  async function getUser(userId) {
    const db = await database();
    const user = await db.collection('users').findOne({ userId }, { projection: { ipHash: 0, gpsLocation: 0 } });
    if (!user) throw new HttpError(404, 'User record was not found.', 'USER_NOT_FOUND');
    const sessions = await db.collection('user_sessions').find({ userId })
      .sort({ connectedAt: -1 }).limit(20).toArray();
    const connections = await db.collection('strangers').find({
      $or: [{ userAId: userId }, { userBId: userId }],
    }).project({ userAId: 1, userBId: 1 }).toArray();
    const distinctStrangers = new Set(connections.map((connection) => (
      connection.userAId === userId ? connection.userBId : connection.userAId
    )));
    return {
      ...user,
      ipAddress: tracking.decryptIp(user.encryptedIp),
      encryptedIp: undefined,
      distinctStrangers: distinctStrangers.size,
      sessions: sessions.map((session) => ({
        ...session,
        ipAddress: tracking.decryptIp(session.encryptedIp),
        encryptedIp: undefined,
      })),
    };
  }

  async function listLocations({ page, limit, userId }) {
    const db = await database();
    const filter = {
      source: 'ip-approximate',
      coordinates: { $type: 'object' },
      expiresAt: { $gt: new Date() },
    };
    if (userId) filter.userId = userId;
    const [locations, total] = await Promise.all([
      db.collection('user_locations').find(filter).sort({ updatedAt: -1 })
        .skip((page - 1) * limit).limit(limit).toArray(),
      db.collection('user_locations').countDocuments(filter),
    ]);
    const userIds = [...new Set(locations.map((location) => location.userId))];
    const users = await db.collection('users').find({ userId: { $in: userIds } })
      .project({
        userId: 1,
        displayName: 1,
        encryptedIp: 1,
        totalConversations: 1,
        totalConversationDurationMs: 1,
        lastSeenAt: 1,
      }).toArray();
    const userMap = new Map(users.map((user) => [user.userId, user]));
    return {
      items: locations.map((location) => {
        const user = userMap.get(location.userId) || {};
        return {
          ...location,
          userId: location.userId,
          userName: user.displayName || 'Anonymous guest',
          ipAddress: tracking.decryptIp(user.encryptedIp),
          totalConversations: user.totalConversations || 0,
          totalConversationDurationMs: user.totalConversationDurationMs || 0,
          lastSeenAt: user.lastSeenAt || location.updatedAt,
        };
      }),
      page,
      limit,
      total,
      pages: Math.ceil(total / limit),
    };
  }

  async function getAnalytics({ from, to }) {
    const db = await database();
    const conversations = await db.collection('conversations').aggregate([
      { $match: { ...dateFilter(from, to), status: 'completed' } },
      {
        $group: {
          _id: {
            day: { $dateToString: { date: '$startedAt', format: '%Y-%m-%d' } },
            type: '$type',
          },
          count: { $sum: 1 },
          durationMs: { $sum: '$durationMs' },
          averageDurationMs: { $avg: '$durationMs' },
        },
      },
      { $sort: { '_id.day': 1 } },
    ]).toArray();
    const users = await db.collection('activity_logs').aggregate([
      { $match: { ...dateFilter(from, to, 'timestamp'), eventType: 'user:connected' } },
      { $group: { _id: { day: { $dateToString: { date: '$timestamp', format: '%Y-%m-%d' } }, userId: '$userId' } } },
      { $group: { _id: '$_id.day', activeUsers: { $sum: 1 } } },
      { $sort: { _id: 1 } },
    ]).toArray();
    return {
      activity: users.map((item) => ({ date: item._id, users: item.activeUsers })),
      conversations: conversations.map((item) => ({
        date: item._id.day,
        type: item._id.type,
        count: item.count,
        durationMs: item.durationMs,
        averageDurationMs: Math.round(item.averageDurationMs || 0),
      })),
    };
  }

  async function getSettings() {
    return {
      trackingEnabled: tracking.configured,
      adminAuthEnabled: config.adminAuthConfigured && databaseService.configured,
      geoIpEnabled: Boolean(config.geoIpDbPath),
      identifiableRetentionDays: IDENTIFIABLE_RETENTION_MS / DAY_MS,
      conversationRetentionDays: 90,
      messageContentStored: false,
      audioVideoStored: false,
      browserGpsRequiresExplicitAction: true,
    };
  }

  return {
    getDashboard,
    listUsers,
    listStrangers,
    listConversations,
    getConversation,
    listActivity,
    getUser,
    listLocations,
    getAnalytics,
    getSettings,
  };
}

const IDENTIFIABLE_RETENTION_MS = 30 * DAY_MS;

module.exports = { createAdminDataService };
