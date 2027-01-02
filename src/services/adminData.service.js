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

  async function latestSecurityIpByUser(db, userIds) {
    if (!userIds.length) return new Map();
    const records = await db.collection('security_ip_history')
      .find({ userId: { $in: userIds }, expiresAt: { $gt: new Date() } })
      .sort({ lastSeenAt: -1 })
      .toArray();
    const latestByUser = new Map();
    for (const record of records) {
      if (!latestByUser.has(record.userId)) latestByUser.set(record.userId, record);
    }
    return latestByUser;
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
    const securityIpByUser = await latestSecurityIpByUser(db, userIds);
    const participantsByConversation = new Map();
    for (const participant of participantRecords) {
      const user = userMap.get(participant.userId);
      const details = participantsByConversation.get(participant.conversationId) || [];
      details.push({
        userId: participant.userId,
        name: user?.displayName || 'Anonymous guest',
        ipAddress: tracking.decryptIp(securityIpByUser.get(participant.userId)?.encryptedIp)
          || tracking.decryptIp(participant.encryptedIp),
        location: securityIpByUser.get(participant.userId)?.ipLocation || user?.ipLocation || null,
      });
      participantsByConversation.set(participant.conversationId, details);
    }
    return participantsByConversation;
  }

  async function getDashboard({ from, to }) {
    const db = await database();
    const range = dateFilter(from, to);
    const activeRange = dateFilter(from, to, 'lastSeenAt');
    const liveStats = tracking.getLiveStats();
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
      Promise.resolve(liveStats.currentlyActiveUsers),
      conversationCollection.countDocuments({ ...range, type: 'video' }),
      conversationCollection.countDocuments({ ...range, type: 'text' }),
      conversationCollection.countDocuments({ ...range, type: 'video', status: 'completed' }),
      db.collection('strangers').countDocuments({ ...dateFilter(from, to, 'connectedAt') }),
      conversationCollection.aggregate([
        { $match: { ...range, type: 'video', status: 'completed' } },
        { $group: { _id: null, durationMs: { $sum: '$durationMs' }, averageMs: { $avg: '$durationMs' } } },
      ]).toArray(),
      db.collection('security_ip_history').aggregate([
        { $match: { 'encryptedIp.hash': { $type: 'string' }, expiresAt: { $gt: new Date() } } },
        { $group: { _id: '$encryptedIp.hash' } },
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
      if (normalizedIp && config.securityIpLoggingConfigured) {
        const ipUsers = await db.collection('security_ip_history')
          .find({
            'encryptedIp.hash': privateData.hashIp(normalizedIp),
            expiresAt: { $gt: new Date() },
          })
          .project({ userId: 1 }).toArray();
        if (ipUsers.length) conditions.push({ userId: { $in: [...new Set(ipUsers.map((item) => item.userId))] } });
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
    const securityIpByUser = await latestSecurityIpByUser(db, userIds);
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
        ipAddress: tracking.decryptIp(securityIpByUser.get(user.userId)?.encryptedIp)
          || tracking.decryptIp(user.encryptedIp),
        ipLocation: securityIpByUser.get(user.userId)?.ipLocation || user.ipLocation || null,
        ipVersion: securityIpByUser.get(user.userId)?.ipVersion || user.ipVersion || null,
        distinctStrangers: peersByUser.get(user.userId)?.size || 0,
        connectionStatus: user.lastHeartbeatAt
          && Date.now() - new Date(user.lastHeartbeatAt).getTime() <= 60_000 ? 'active' : 'inactive',
        encryptedIp: undefined,
      })),
      page,
      limit,
      total,
      pages: Math.ceil(total / limit),
    };
  }

  async function getRealtimeDashboard() {
    const db = await database();
    const now = new Date();
    const startOfDay = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const liveStats = tracking.getLiveStats();
    const [
      totalConnectionsToday,
      totalConnections,
      totalUniqueVisitors,
      newVisitorsToday,
      returningVisitors,
    ] = await Promise.all([
      db.collection('strangers').countDocuments({ connectedAt: { $gte: startOfDay } }),
      db.collection('strangers').countDocuments({}),
      db.collection('users').countDocuments({}),
      db.collection('users').countDocuments({ firstSeenAt: { $gte: startOfDay } }),
      db.collection('users').countDocuments({ totalSessions: { $gt: 1 } }),
    ]);
    return {
      currentlyActiveUsers: liveStats.currentlyActiveUsers,
      totalOnlineStrangers: liveStats.totalOnlineStrangers,
      totalConnectionsToday,
      totalConnections,
      activeVideoChats: liveStats.activeVideoChats,
      totalUniqueVisitors,
      newVisitorsToday,
      returningVisitors,
    };
  }

  async function getActiveUsers() {
    return tracking.getActiveUsers();
  }

  async function listActiveUsers({ page, limit }) {
    const items = await getActiveUsers();
    return {
      items: items.slice((page - 1) * limit, page * limit),
      page,
      limit,
      total: items.length,
      pages: Math.ceil(items.length / limit),
    };
  }

  async function listStrangers({
    userId, from, to, page, limit, search, country, city, status, minConnections, sort,
  }) {
    const db = await database();
    if (!userId) {
      const userFilter = dateFilter(from, to, 'firstSeenAt');
      const conditions = [];
      if (search) {
        const escaped = new RegExp(escapeRegex(search), 'i');
        conditions.push(
          { userId: escaped },
          { 'ipLocation.city': escaped },
          { 'ipLocation.country': escaped },
        );
        const normalizedIp = privateData.normalizeIp(search);
        if (normalizedIp && config.trackingConfigured) {
          conditions.push({ ipHash: privateData.hashIp(normalizedIp) });
        }
        if (normalizedIp && config.securityIpLoggingConfigured) {
          const ipUsers = await db.collection('security_ip_history')
            .find({
              'encryptedIp.hash': privateData.hashIp(normalizedIp),
              expiresAt: { $gt: new Date() },
            })
            .project({ userId: 1 }).toArray();
          if (ipUsers.length) conditions.push({ userId: { $in: [...new Set(ipUsers.map((item) => item.userId))] } });
        }
      }
      if (country) conditions.push({ 'ipLocation.country': new RegExp(`^${escapeRegex(country)}$`, 'i') });
      if (city) conditions.push({ 'ipLocation.city': new RegExp(`^${escapeRegex(city)}$`, 'i') });
      if (typeof minConnections === 'number') {
        conditions.push({ totalConversations: { $gte: minConnections } });
      }
      if (status === 'active') {
        conditions.push({ lastHeartbeatAt: { $gte: new Date(Date.now() - 60_000) } });
      }
      if (status === 'inactive') {
        conditions.push({
          $or: [
            { lastHeartbeatAt: { $lt: new Date(Date.now() - 60_000) } },
            { lastHeartbeatAt: { $exists: false } },
          ],
        });
      }
      if (conditions.length) userFilter.$and = conditions;

      const sortBy = sort === 'connections' ? { totalConversations: -1, lastSeenAt: -1 }
        : sort === 'firstSeen' ? { firstSeenAt: -1 }
          : { lastSeenAt: -1 };
      const [users, total] = await Promise.all([
        db.collection('users').find(userFilter, {
          projection: { ipHash: 0, gpsLocation: 0 },
        }).sort(sortBy).skip((page - 1) * limit).limit(limit).toArray(),
        db.collection('users').countDocuments(userFilter),
      ]);
      const userIds = users.map((user) => user.userId);
      const securityIpByUser = await latestSecurityIpByUser(db, userIds);
      const connections = userIds.length
        ? await db.collection('strangers').find({
          $or: [{ userAId: { $in: userIds } }, { userBId: { $in: userIds } }],
        }).project({ userAId: 1, userBId: 1 }).toArray()
        : [];
      const peersByUser = new Map(userIds.map((id) => [id, new Set()]));
      for (const connection of connections) {
        if (peersByUser.has(connection.userAId)) peersByUser.get(connection.userAId).add(connection.userBId);
        if (peersByUser.has(connection.userBId)) peersByUser.get(connection.userBId).add(connection.userAId);
      }
      return {
        items: users.map((user) => ({
          ...user,
          ipAddress: tracking.decryptIp(securityIpByUser.get(user.userId)?.encryptedIp)
            || tracking.decryptIp(user.encryptedIp),
          ipLocation: securityIpByUser.get(user.userId)?.ipLocation || user.ipLocation || null,
          ipVersion: securityIpByUser.get(user.userId)?.ipVersion || user.ipVersion || null,
          totalConnections: user.totalConversations || 0,
          distinctStrangers: peersByUser.get(user.userId)?.size || 0,
          connectionStatus: user.lastHeartbeatAt
            && Date.now() - new Date(user.lastHeartbeatAt).getTime() <= 60_000 ? 'active' : 'inactive',
          encryptedIp: undefined,
        })),
        page,
        limit,
        total,
        pages: Math.ceil(total / limit),
      };
    }

    const filter = dateFilter(from, to, 'connectedAt');
    filter.$or = [{ userAId: userId }, { userBId: userId }];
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
        .project({ userId: 1, displayName: 1, encryptedIp: 1, ipLocation: 1 }).toArray()
      : [];
    const userInfoById = new Map(users.map((user) => [user.userId, user]));
    const securityIpByUser = await latestSecurityIpByUser(db, userIds);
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
          name: userInfoById.get(connection.userAId)?.displayName || 'Anonymous guest',
          ipAddress: tracking.decryptIp(securityIpByUser.get(connection.userAId)?.encryptedIp)
            || tracking.decryptIp(userInfoById.get(connection.userAId)?.encryptedIp)
            || tracking.decryptIp(connection.userAIp),
          location: securityIpByUser.get(connection.userAId)?.ipLocation
            || userInfoById.get(connection.userAId)?.ipLocation || connection.userALocation || null,
        },
        userB: {
          userId: connection.userBId,
          name: userInfoById.get(connection.userBId)?.displayName || 'Anonymous guest',
          ipAddress: tracking.decryptIp(securityIpByUser.get(connection.userBId)?.encryptedIp)
            || tracking.decryptIp(userInfoById.get(connection.userBId)?.encryptedIp)
            || tracking.decryptIp(connection.userBIp),
          location: securityIpByUser.get(connection.userBId)?.ipLocation
            || userInfoById.get(connection.userBId)?.ipLocation || connection.userBLocation || null,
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
    const activeUser = (await tracking.getActiveUsers()).find((entry) => entry.userId === userId) || null;
    const user = await db.collection('users').findOne({ userId }, { projection: { ipHash: 0, gpsLocation: 0 } });
    const [securitySessions, securitySessionCount, firstSecuritySession] = await Promise.all([
      db.collection('security_ip_history').find({
        userId,
        expiresAt: { $gt: new Date() },
      }).sort({ connectedAt: -1 }).limit(20).toArray(),
      db.collection('security_ip_history').countDocuments({ userId, expiresAt: { $gt: new Date() } }),
      db.collection('security_ip_history').find({
        userId,
        expiresAt: { $gt: new Date() },
      }).sort({ connectedAt: 1 }).limit(1).toArray(),
    ]);
    const latestSecuritySession = securitySessions[0] || null;
    if (!user) {
      if (!activeUser && !securitySessions.length) {
        throw new HttpError(404, 'User record was not found.', 'USER_NOT_FOUND');
      }
      return {
        ...activeUser,
        userId,
        displayName: null,
        ipAddress: tracking.decryptIp(latestSecuritySession?.encryptedIp) || activeUser?.ipAddress || null,
        ipVersion: latestSecuritySession?.ipVersion || activeUser?.ipVersion || null,
        ipLocation: latestSecuritySession?.ipLocation || activeUser?.ipLocation || null,
        firstSeenAt: firstSecuritySession[0]?.connectedAt || activeUser?.connectedAt || null,
        lastSeenAt: latestSecuritySession?.lastSeenAt || activeUser?.lastActivityAt || null,
        totalSessions: Math.max(securitySessionCount, activeUser ? 1 : 0),
        totalConversations: 0,
        totalVideoCalls: 0,
        totalTextChats: 0,
        totalConversationDurationMs: 0,
        totalOnlineDurationMs: activeUser?.connectionDurationMs || 0,
        distinctStrangers: 0,
        sessions: securitySessions.map((session) => ({
          ...session,
          ipAddress: tracking.decryptIp(session.encryptedIp),
          onlineDurationMs: Math.max(
            0,
            new Date(session.disconnectedAt || session.lastSeenAt).getTime()
              - new Date(session.connectedAt).getTime(),
          ),
          encryptedIp: undefined,
        })),
        connections: [],
      };
    }
    const sessions = await db.collection('user_sessions').find({ userId })
      .sort({ connectedAt: -1 }).limit(20).toArray();
    const securityBySession = new Map(securitySessions.map((session) => [session.sessionId, session]));
    const combinedSessions = new Map();
    for (const session of sessions) {
      const securitySession = securityBySession.get(session.sessionId);
      combinedSessions.set(session.sessionId, {
        ...session,
        ...(securitySession || {}),
        ipAddress: tracking.decryptIp(securitySession?.encryptedIp)
          || tracking.decryptIp(session.encryptedIp),
      });
    }
    for (const session of securitySessions) {
      if (!combinedSessions.has(session.sessionId)) {
        combinedSessions.set(session.sessionId, {
          ...session,
          ipAddress: tracking.decryptIp(session.encryptedIp),
        });
      }
    }
    const connectionFilter = {
      $or: [{ userAId: userId }, { userBId: userId }],
    };
    const [allConnections, connections] = await Promise.all([
      db.collection('strangers').find(connectionFilter)
        .project({ userAId: 1, userBId: 1 }).toArray(),
      db.collection('strangers').find(connectionFilter).sort({ connectedAt: -1 }).limit(100).toArray(),
    ]);
    const distinctStrangers = new Set(allConnections.map((connection) => (
      connection.userAId === userId ? connection.userBId : connection.userAId
    )));
    const recentPeerIds = [...new Set(connections.map((connection) => (
      connection.userAId === userId ? connection.userBId : connection.userAId
    )))];
    const peers = recentPeerIds.length
      ? await db.collection('users').find({ userId: { $in: recentPeerIds } })
        .project({ userId: 1, displayName: 1 }).toArray()
      : [];
    const peerNames = new Map(peers.map((peer) => [peer.userId, peer.displayName || 'Anonymous guest']));
    const now = Date.now();
    const sessionsWithDuration = [...combinedSessions.values()].map((session) => {
      const isActive = !session.disconnectedAt
        && session.lastSeenAt
        && now - new Date(session.lastSeenAt).getTime() <= 60_000;
      return {
        ...session,
        onlineDurationMs: session.onlineDurationMs
          ?? (isActive ? Math.max(0, now - new Date(session.connectedAt).getTime()) : 0),
      };
    });
    const currentSessionDurationMs = sessionsWithDuration.reduce((total, session) => (
      total + (!session.disconnectedAt ? session.onlineDurationMs : 0)
    ), 0);
    return {
      ...user,
      ipAddress: tracking.decryptIp(latestSecuritySession?.encryptedIp)
        || tracking.decryptIp(user.encryptedIp),
      ipVersion: latestSecuritySession?.ipVersion || user.ipVersion || null,
      ipLocation: latestSecuritySession?.ipLocation || user.ipLocation || null,
      encryptedIp: undefined,
      totalSessions: Math.max(user.totalSessions || 0, securitySessionCount),
      distinctStrangers: distinctStrangers.size,
      connectionStatus: user.lastHeartbeatAt
        && now - new Date(user.lastHeartbeatAt).getTime() <= 60_000 ? 'active' : 'inactive',
      totalOnlineDurationMs: (user.totalOnlineDurationMs || 0) + currentSessionDurationMs,
      activeChat: activeUser?.activeChat || null,
      connections: connections.map((connection) => {
        const strangerId = connection.userAId === userId ? connection.userBId : connection.userAId;
        return {
          connectionId: connection.connectionId,
          strangerId,
          strangerName: peerNames.get(strangerId) || 'Anonymous guest',
          type: connection.type,
          connectedAt: connection.connectedAt,
          endedAt: connection.endedAt || null,
          durationMs: connection.durationMs ?? null,
          status: connection.status,
        };
      }),
      sessions: sessionsWithDuration.map((session) => ({
        ...session,
        ipAddress: tracking.decryptIp(session.encryptedIp),
        encryptedIp: undefined,
      })),
    };
  }

  async function listLocations({ page, limit, userId, ip }) {
    const db = await database();
    if (ip) {
      const normalizedIp = privateData.normalizeIp(ip);
      if (!normalizedIp) throw new HttpError(400, 'The IP address is invalid.', 'INVALID_IP_ADDRESS');
      if (!config.securityIpLoggingConfigured) {
        throw new HttpError(503, 'IP history is unavailable because security IP storage is not configured.', 'IP_LOOKUP_UNAVAILABLE');
      }
      const ipHash = privateData.hashIp(normalizedIp);
      const [currentIpUsers, ipSessions, securitySessions] = await Promise.all([
        db.collection('users').find({ ipHash }).project({ userId: 1 }).toArray(),
        db.collection('user_sessions').find({ 'encryptedIp.hash': ipHash })
          .sort({ connectedAt: -1 }).toArray(),
        db.collection('security_ip_history').find({
          'encryptedIp.hash': ipHash,
          expiresAt: { $gt: new Date() },
        }).sort({ lastSeenAt: -1 }).toArray(),
      ]);
      const currentUserIds = [...new Set([
        ...currentIpUsers.map((user) => user.userId),
        ...securitySessions.map((session) => session.userId),
      ])];
      const sessionByUser = new Map();
      for (const session of securitySessions) {
        if (!sessionByUser.has(session.userId)) sessionByUser.set(session.userId, session);
      }
      for (const session of ipSessions) {
        if (!sessionByUser.has(session.userId)) sessionByUser.set(session.userId, session);
      }
      const userIds = [...new Set([...sessionByUser.keys(), ...currentUserIds])];
      const currentUserIdSet = new Set(currentUserIds);
      const [users, currentLocations] = await Promise.all([
        db.collection('users').find({ userId: { $in: userIds } })
          .project({
            userId: 1,
            displayName: 1,
            encryptedIp: 1,
            totalConversations: 1,
            totalConversationDurationMs: 1,
          }).toArray(),
        currentUserIds.length
          ? db.collection('user_locations').find({
            userId: { $in: currentUserIds },
            source: 'ip-approximate',
            expiresAt: { $gt: new Date() },
          }).toArray()
          : Promise.resolve([]),
      ]);
      const userMap = new Map(users.map((user) => [user.userId, user]));
      const currentLocationMap = new Map(currentLocations.map((item) => [item.userId, item]));
      const items = userIds.flatMap((id) => {
        const session = sessionByUser.get(id);
        const location = session?.ipLocation || currentLocationMap.get(id);
        const coordinates = location
          && Number.isFinite(location.latitude)
          && Number.isFinite(location.longitude)
          ? { type: 'Point', coordinates: [location.longitude, location.latitude] }
          : location?.coordinates;
        if (!coordinates?.coordinates) return [];
        const user = userMap.get(id) || {};
        return [{
          ...location,
          coordinates,
          source: 'ip-approximate',
          userId: id,
          userName: user.displayName || 'Anonymous guest',
          ipAddress: tracking.decryptIp(session?.encryptedIp) || tracking.decryptIp(user.encryptedIp),
          ipVersion: session?.ipVersion || (currentUserIdSet.has(id)
            ? (normalizedIp.includes(':') ? 6 : 4) : null),
          isp: location.isp || null,
          timeZone: location.timeZone || null,
          ipConnectionCount: securitySessions.length,
          totalConversations: user.totalConversations || 0,
          totalConversationDurationMs: user.totalConversationDurationMs || 0,
          lastSeenAt: session?.lastSeenAt || session?.disconnectedAt || session?.connectedAt || location.updatedAt,
        }];
      });
      return {
        items: items.slice((page - 1) * limit, page * limit),
        page,
        limit,
        total: items.length,
        pages: Math.ceil(items.length / limit),
      };
    }

    const now = new Date();
    const securityFilter = { expiresAt: { $gt: now } };
    if (userId) securityFilter.userId = userId;
    const securitySessions = await db.collection('security_ip_history')
      .find(securityFilter).sort({ lastSeenAt: -1 }).toArray();
    const latestByUser = new Map();
    for (const session of securitySessions) {
      const location = session.ipLocation;
      if (!latestByUser.has(session.userId)
        && Number.isFinite(location?.latitude)
        && Number.isFinite(location?.longitude)) {
        latestByUser.set(session.userId, session);
      }
    }

    const locationFilter = {
      source: 'ip-approximate',
      coordinates: { $type: 'object' },
      expiresAt: { $gt: now },
    };
    if (userId) locationFilter.userId = userId;
    const legacyLocations = await db.collection('user_locations').find(locationFilter)
      .sort({ updatedAt: -1 }).toArray();
    for (const location of legacyLocations) {
      if (!latestByUser.has(location.userId)) latestByUser.set(location.userId, location);
    }

    const locationRecords = [...latestByUser.values()];
    const userIds = [...new Set(locationRecords.map((record) => record.userId))];
    const users = userIds.length
      ? await db.collection('users').find({ userId: { $in: userIds } })
        .project({
          userId: 1,
          displayName: 1,
          encryptedIp: 1,
          ipVersion: 1,
          totalConversations: 1,
          totalConversationDurationMs: 1,
          lastSeenAt: 1,
        }).toArray()
      : [];
    const userMap = new Map(users.map((user) => [user.userId, user]));
    const sessionsByIp = new Map();
    for (const session of securitySessions) {
      const hash = session.encryptedIp?.hash;
      if (hash) sessionsByIp.set(hash, (sessionsByIp.get(hash) || 0) + 1);
    }
    const items = locationRecords.map((record) => {
      const user = userMap.get(record.userId) || {};
      const isSecuritySession = Boolean(record.sessionId);
      const location = isSecuritySession ? record.ipLocation : record;
      const coordinates = isSecuritySession && Number.isFinite(location?.latitude)
        && Number.isFinite(location?.longitude)
        ? { type: 'Point', coordinates: [location.longitude, location.latitude] }
        : location?.coordinates;
      const ipHash = isSecuritySession ? record.encryptedIp?.hash : null;
      return {
        ...location,
        coordinates,
        source: 'ip-approximate',
        userId: record.userId,
        userName: user.displayName || 'Anonymous guest',
        ipAddress: tracking.decryptIp(isSecuritySession ? record.encryptedIp : user.encryptedIp),
        ipVersion: record.ipVersion || user.ipVersion || null,
        isp: location?.isp || null,
        timeZone: location?.timeZone || null,
        ipConnectionCount: ipHash ? sessionsByIp.get(ipHash) || 0 : null,
        totalConversations: user.totalConversations || 0,
        totalConversationDurationMs: user.totalConversationDurationMs || 0,
        lastSeenAt: record.lastSeenAt || record.disconnectedAt || record.connectedAt
          || user.lastSeenAt || record.updatedAt,
      };
    }).sort((left, right) => new Date(right.lastSeenAt || 0) - new Date(left.lastSeenAt || 0));
    return {
      items: items.slice((page - 1) * limit, page * limit),
      page,
      limit,
      total: items.length,
      pages: Math.ceil(items.length / limit),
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
      identifiableRetentionDays: config.identifiableRetentionDays || IDENTIFIABLE_RETENTION_MS / DAY_MS,
      conversationRetentionDays: config.conversationRetentionDays || 90,
      messageContentStored: false,
      audioVideoStored: false,
      browserGpsRequiresExplicitAction: true,
    };
  }

  return {
    getDashboard,
    getRealtimeDashboard,
    getActiveUsers,
    listActiveUsers,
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
