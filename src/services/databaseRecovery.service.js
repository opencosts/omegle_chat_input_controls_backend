const IDENTIFIABLE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const CONVERSATION_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;

async function recoverPersistentData(database, recoveredAt = new Date()) {
  const sessions = await database.collection('user_sessions')
    .find({ disconnectedAt: { $exists: false } }).toArray();
  await Promise.all(sessions.map((session) => database.collection('user_sessions').updateOne(
    { sessionId: session.sessionId, disconnectedAt: { $exists: false } },
    {
      $set: {
        disconnectedAt: recoveredAt,
        disconnectReason: 'server-restart',
        expiresAt: new Date(session.lastSeenAt.getTime() + IDENTIFIABLE_RETENTION_MS),
      },
    },
  )));

  const onlineUsers = await database.collection('users')
    .find({ activeConnections: { $gt: 0 } }).toArray();
  await Promise.all(onlineUsers.map((user) => database.collection('users').updateOne(
    { userId: user.userId },
    {
      $set: {
        activeConnections: 0,
        isOnline: false,
        expiresAt: new Date(user.lastSeenAt.getTime() + IDENTIFIABLE_RETENTION_MS),
      },
    },
  )));

  const openConversations = await database.collection('conversations')
    .find({ status: 'active' }).toArray();
  if (!openConversations.length) return;

  const expiresAt = new Date(recoveredAt.getTime() + CONVERSATION_RETENTION_MS);
  const participantExpiresAt = new Date(recoveredAt.getTime() + IDENTIFIABLE_RETENTION_MS);
  const durationsByUser = new Map();
  const conversationIds = openConversations.map((conversation) => conversation._id);
  const strangerExpiresAt = new Date(recoveredAt.getTime() + IDENTIFIABLE_RETENTION_MS);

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
