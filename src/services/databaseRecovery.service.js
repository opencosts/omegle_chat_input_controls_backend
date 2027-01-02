const IDENTIFIABLE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const CONVERSATION_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;

async function recoverPersistentData(database, recoveredAt = new Date(), {
  identifiableRetentionDays = 30,
  conversationRetentionDays = 90,
  securityIpRetentionDays = 90,
} = {}) {
  const identifiableRetentionMs = identifiableRetentionDays * 24 * 60 * 60 * 1000;
  const conversationRetentionMs = conversationRetentionDays * 24 * 60 * 60 * 1000;
  const securityIpRetentionMs = securityIpRetentionDays * 24 * 60 * 60 * 1000;
  const securityIpRecords = await database.collection('security_ip_history')
    .find({ disconnectedAt: { $exists: false } }).toArray();
  await Promise.all(securityIpRecords.map((record) => {
    const lastSeenAt = record.lastSeenAt || record.connectedAt || recoveredAt;
    return database.collection('security_ip_history').updateOne(
      { sessionId: record.sessionId, disconnectedAt: { $exists: false } },
      {
        $set: {
          disconnectedAt: recoveredAt,
          expiresAt: new Date(lastSeenAt.getTime() + securityIpRetentionMs),
        },
      },
    );
  }));
  const sessions = await database.collection('user_sessions')
    .find({ disconnectedAt: { $exists: false } }).toArray();
  const onlineDurationByUser = new Map();
  await Promise.all(sessions.map((session) => database.collection('user_sessions').updateOne(
    { sessionId: session.sessionId, disconnectedAt: { $exists: false } },
    {
      $set: {
        disconnectedAt: recoveredAt,
        disconnectReason: 'server-restart',
        onlineDurationMs: Math.max(0, session.lastSeenAt.getTime() - session.connectedAt.getTime()),
        expiresAt: new Date(session.lastSeenAt.getTime() + identifiableRetentionMs),
      },
    },
  ).then(() => {
    const durationMs = Math.max(0, session.lastSeenAt.getTime() - session.connectedAt.getTime());
    onlineDurationByUser.set(session.userId, (onlineDurationByUser.get(session.userId) || 0) + durationMs);
  })));
  await Promise.all([...onlineDurationByUser].map(([userId, durationMs]) => database.collection('users').updateOne(
    { userId },
    { $inc: { totalOnlineDurationMs: durationMs } },
  )));

  const onlineUsers = await database.collection('users')
    .find({ activeConnections: { $gt: 0 } }).toArray();
  await Promise.all(onlineUsers.map((user) => database.collection('users').updateOne(
    { userId: user.userId },
    {
      $set: {
        activeConnections: 0,
        isOnline: false,
        expiresAt: new Date(user.lastSeenAt.getTime() + identifiableRetentionMs),
      },
    },
  )));

  const openConversations = await database.collection('conversations')
    .find({ status: 'active' }).toArray();
  if (!openConversations.length) return;

  const expiresAt = new Date(recoveredAt.getTime() + conversationRetentionMs);
  const participantExpiresAt = new Date(recoveredAt.getTime() + identifiableRetentionMs);
  const durationsByUser = new Map();
  const conversationIds = openConversations.map((conversation) => conversation._id);
  const strangerExpiresAt = new Date(recoveredAt.getTime() + identifiableRetentionMs);

  for (const conversation of openConversations) {
    const durationMs = Math.max(0, recoveredAt.getTime() - conversation.startedAt.getTime());
    await database.collection('conversations').updateOne(
      { _id: conversation._id, status: 'active' },
      {
        $set: {
          endedAt: recoveredAt,
          status: 'interrupted',
          endReason: 'server-restart',
          durationMs,
          expiresAt,
        },
      },
    );
    await database.collection('strangers').updateOne(
      { connectionId: conversation._id, status: 'active' },
      {
        $set: {
          endedAt: recoveredAt,
          status: 'interrupted',
          endReason: 'server-restart',
          durationMs,
          expiresAt: strangerExpiresAt,
        },
      },
    );
  }

  await database.collection('conversation_participants').updateMany(
    { conversationId: { $in: conversationIds } },
    { $set: { expiresAt: participantExpiresAt } },
  );
  const participants = await database.collection('conversation_participants')
    .find({ conversationId: { $in: conversationIds } }).toArray();
  const conversationById = new Map(openConversations.map((conversation) => [conversation._id, conversation]));
  for (const participant of participants) {
    const conversation = conversationById.get(participant.conversationId);
    if (!conversation) continue;
    const durationMs = Math.max(0, recoveredAt.getTime() - conversation.startedAt.getTime());
    durationsByUser.set(
      participant.userId,
      (durationsByUser.get(participant.userId) || 0) + durationMs,
    );
  }
  await Promise.all([...durationsByUser].map(([userId, durationMs]) => database.collection('users').updateOne(
    { userId },
    { $inc: { totalConversationDurationMs: durationMs } },
  )));
}

module.exports = { recoverPersistentData };
