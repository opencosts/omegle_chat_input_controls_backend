const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  createMySqlDatabase,
  ensureSecurityIpHistorySchema,
  compileFilter,
  matchesFilter,
} = require('../src/services/mysql.service');

class MemoryMySqlPool {
  constructor() {
    this.tables = new Map();
    this.queries = [];
  }

  table(name) {
    if (!this.tables.has(name)) this.tables.set(name, new Map());
    return this.tables.get(name);
  }

  async execute(sql, parameters = []) {
    this.queries.push(sql);
    const tableName = sql.match(/`(chat_[a-z_]+)`/)[1];
    const rows = this.table(tableName);

    if (sql.startsWith('SELECT document_id, document_json')) {
      if (sql.includes('WHERE document_id = ?')) {
        const row = rows.get(parameters[0]);
        return [[...(row ? [row] : [])]];
      }
      return [[...rows.values()]];
    }
    if (sql.startsWith('SELECT COUNT(*)')) return [[{ count: rows.size }]];
    if (sql.startsWith('INSERT INTO')) {
      const [id, document, expiresAt] = parameters;
      if (rows.has(id)) {
        const error = new Error('Duplicate key');
        error.code = 'ER_DUP_ENTRY';
        throw error;
      }
      rows.set(id, {
        document_id: id,
        document_json: document,
        expires_at: expiresAt,
        ...(sql.includes('user_id, session_id, ip_hash')
          ? {
            user_id: parameters[3],
            session_id: parameters[4],
            ip_hash: parameters[5],
            connected_at: parameters[6],
            last_seen_at: parameters[7],
          }
          : {}),
      });
      return [{ affectedRows: 1 }];
    }
    if (sql.startsWith('UPDATE')) {
      const securityIpUpdate = sql.includes('session_id = ?');
      const [document, expiresAt] = parameters;
      const id = securityIpUpdate ? parameters[7] : parameters[2];
      if (rows.has(id)) {
        rows.set(id, {
          document_id: id,
          document_json: document,
          expires_at: expiresAt,
          ...(securityIpUpdate
            ? {
              user_id: parameters[2],
              session_id: parameters[3],
              ip_hash: parameters[4],
              connected_at: parameters[5],
              last_seen_at: parameters[6],
            }
            : {}),
        });
      }
      return [{ affectedRows: Number(rows.has(id)) }];
    }
    if (sql.startsWith('DELETE') && sql.includes('document_id = ?')) {
      return [{ affectedRows: Number(rows.delete(parameters[0])) }];
    }
    if (sql.startsWith('DELETE') && sql.includes('document_id IN')) {
      const deleted = parameters.filter((id) => rows.delete(id)).length;
      return [{ affectedRows: deleted }];
    }
    throw new Error(`Unexpected query in test: ${sql}`);
  }

  query(sql, parameters) {
    return this.execute(sql, parameters);
  }

  async getConnection() {
    return {
      execute: this.execute.bind(this),
      query: this.query.bind(this),
      beginTransaction: async () => {},
      commit: async () => {},
      rollback: async () => {},
      release: () => {},
    };
  }
}

test('MySQL adapter supports Mongo-style upserts, projections, pipeline updates, and aggregation', async () => {
  const database = createMySqlDatabase(new MemoryMySqlPool());
  const users = database.collection('users');
  const now = new Date('2026-12-30T00:00:00.000Z');

  await users.updateOne(
    { userId: 'guest-one' },
    {
      $set: { lastSeenAt: now, activeConnections: 1, browser: 'Chrome' },
      $setOnInsert: { userId: 'guest-one', totalSessions: 0 },
      $inc: { totalSessions: 1 },
    },
    { upsert: true },
  );

  const inserted = await users.findOne({ userId: 'guest-one' }, { projection: { browser: 1 } });
  assert.equal(inserted.browser, 'Chrome');
  assert.equal(inserted.totalSessions, undefined);
  assert.ok(inserted._id);

  await users.updateOne({ userId: 'guest-one' }, [{
    $set: {
      activeConnections: { $max: [0, { $subtract: [{ $ifNull: ['$activeConnections', 0] }, 1] }] },
      isOnline: { $gt: [{ $max: [0, { $subtract: [{ $ifNull: ['$activeConnections', 0] }, 1] }] }, 0] },
    },
  }]);
  const updated = await users.findOne({ userId: 'guest-one' });
  assert.equal(updated.activeConnections, 0);
  assert.equal(updated.isOnline, false);
  assert.ok(updated.lastSeenAt instanceof Date);

  await users.updateOne({ userId: 'guest-one' }, {
    $set: { lastHeartbeatAt: now },
  });
  const heartbeatingUser = await users.findOne({
    lastHeartbeatAt: { $gte: now },
  });
  assert.ok(heartbeatingUser.lastHeartbeatAt instanceof Date);

  const grouped = await users.aggregate([
    { $match: { activeConnections: 0 } },
    { $group: { _id: '$browser', users: { $sum: 1 } } },
  ]).toArray();
  assert.deepEqual(grouped, [{ _id: 'Chrome', users: 1 }]);
  assert.equal(await users.countDocuments({}), 1);
  assert.equal((await users.deleteOne({ userId: 'guest-one' })).deletedCount, 1);
  assert.equal(await users.findOne({ userId: 'guest-one' }), null);
});

test('MySQL filter translation and JavaScript matching cover date, nested, and consent filters', () => {
  const since = new Date('2026-12-01T00:00:00.000Z');
  const filter = {
    expiresAt: { $gt: since },
    'ipLocation.country': { $type: 'string' },
    userId: { $in: ['guest-one', 'guest-two'] },
  };
  const compiled = compileFilter(filter);
  assert.ok(compiled.sql.includes('JSON_EXTRACT'));
  assert.ok(compiled.sql.includes('JSON_TYPE'));
  assert.ok(compiled.params.includes(since.toISOString()));

  assert.equal(matchesFilter({
    expiresAt: new Date('2027-01-01T00:00:00.000Z'),
    ipLocation: { country: 'US' },
    userId: 'guest-one',
  }, filter), true);
  assert.equal(matchesFilter({
    expiresAt: new Date('2026-11-01T00:00:00.000Z'),
    ipLocation: { country: 'US' },
    userId: 'guest-one',
  }, filter), false);
});

test('MySQL startup migrates existing security IP tables before indexed lookups', async () => {
  const columns = new Set(['document_id', 'document_json', 'expires_at']);
  const indexes = new Set(['PRIMARY', 'expires_at_idx']);
  const statements = [];
  const pool = {
    async execute(sql) {
      statements.push(sql);
      if (sql.includes('INFORMATION_SCHEMA.COLUMNS')) {
        return [[...columns].map((COLUMN_NAME) => ({ COLUMN_NAME }))];
      }
      if (sql.includes('INFORMATION_SCHEMA.STATISTICS')) {
        return [[...indexes].map((INDEX_NAME) => ({ INDEX_NAME }))];
      }
      const column = sql.match(/ADD COLUMN `([^`]+)`/);
      if (column) {
        columns.add(column[1]);
        return [{ affectedRows: 0 }];
      }
      const index = sql.match(/ADD INDEX `([^`]+)`/);
      if (index) {
        indexes.add(index[1]);
        return [{ affectedRows: 0 }];
      }
      if (sql.startsWith('UPDATE `chat_security_ip_history`')) {
        return [{ affectedRows: 0 }];
      }
      throw new Error(`Unexpected migration query: ${sql}`);
    },
  };

  await ensureSecurityIpHistorySchema(pool);
  assert.deepEqual(
    [...columns].filter((column) => ['user_id', 'session_id', 'ip_hash', 'connected_at', 'last_seen_at'].includes(column)).sort(),
    ['connected_at', 'ip_hash', 'last_seen_at', 'session_id', 'user_id'],
  );
  assert.ok(indexes.has('security_ip_user_date_idx'));
  assert.ok(indexes.has('security_ip_hash_date_idx'));
  assert.ok(statements.some((sql) => sql.includes("JSON_EXTRACT(document_json, '$.encryptedIp.hash')")));

  const migrationCount = statements.filter((sql) => sql.startsWith('ALTER TABLE') || sql.startsWith('UPDATE')).length;
  await ensureSecurityIpHistorySchema(pool);
  assert.equal(
    statements.filter((sql) => sql.startsWith('ALTER TABLE') || sql.startsWith('UPDATE')).length,
    migrationCount,
  );
});

test('MySQL adapter stores admin accounts and stranger records in separate collections', async () => {
  const pool = new MemoryMySqlPool();
  const database = createMySqlDatabase(pool);
  await database.collection('admin_users').insertOne({
    username: 'admin',
    passwordHash: '$2b$12$hashed',
    isActive: true,
  });

  test('MySQL adapter persists encrypted security IP history with indexed fields and updates last seen', async () => {
    const pool = new MemoryMySqlPool();
    const database = createMySqlDatabase(pool);
    const history = database.collection('security_ip_history');
    const connectedAt = new Date('2027-01-02T10:00:00.000Z');
    const lastSeenAt = new Date('2027-01-02T10:01:00.000Z');

    await history.insertOne({
      sessionId: 'socket-session',
      userId: 'guest-session',
      encryptedIp: { iv: 'iv', value: 'ciphertext', tag: 'tag', hash: 'ip-hash' },
      ipVersion: 4,
      connectedAt,
      lastSeenAt: connectedAt,
      expiresAt: new Date('2027-04-02T10:00:00.000Z'),
    });
    await history.updateOne(
      { sessionId: 'socket-session', userId: 'guest-session' },
      { $set: { lastSeenAt, expiresAt: new Date('2027-04-02T10:01:00.000Z') } },
    );

    const stored = await history.findOne({ sessionId: 'socket-session' });
    await history.find({
      'encryptedIp.hash': 'ip-hash',
      expiresAt: { $gt: new Date('2027-01-02T09:00:00.000Z') },
    }).toArray();
    assert.equal(stored.userId, 'guest-session');
    assert.equal(stored.encryptedIp.value, 'ciphertext');
    assert.equal(stored.lastSeenAt.toISOString(), lastSeenAt.toISOString());
    assert.equal(pool.table('chat_security_ip_history').get('socket-session').ip_hash, 'ip-hash');
    assert.match(pool.table('chat_security_ip_history').get('socket-session').document_json, /ciphertext/);
    assert.equal(pool.table('chat_security_ip_history').get('socket-session').document_json.includes('8.8.8.8'), false);
    assert.ok(pool.queries.some((query) => (
      query.includes('ip_hash = ?') && query.includes('expires_at > ?')
    )));
  });
  await database.collection('strangers').insertOne({
    _id: 'room-one',
    connectionId: 'room-one',
    userAId: 'guest-a',
    userBId: 'guest-b',
    connectedAt: new Date('2026-12-30T00:00:00.000Z'),
  });

  const admin = await database.collection('admin_users').findOne({ username: 'admin' });
  const connection = await database.collection('strangers').findOne({ connectionId: 'room-one' });
  assert.equal(admin.username, 'admin');
  assert.equal(connection.userAId, 'guest-a');
  assert.equal(connection.connectedAt instanceof Date, true);
  assert.deepEqual([...pool.tables.keys()].sort(), ['chat_admin_users', 'chat_strangers']);
});
