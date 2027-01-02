const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createMySqlDatabase, compileFilter, matchesFilter } = require('../src/services/mysql.service');

class MemoryMySqlPool {
  constructor() {
    this.tables = new Map();
  }

  table(name) {
    if (!this.tables.has(name)) this.tables.set(name, new Map());
    return this.tables.get(name);
  }

  async execute(sql, parameters = []) {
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
      rows.set(id, { document_id: id, document_json: document, expires_at: expiresAt });
      return [{ affectedRows: 1 }];
    }
    if (sql.startsWith('UPDATE')) {
      const [document, expiresAt, id] = parameters;
      if (rows.has(id)) rows.set(id, { document_id: id, document_json: document, expires_at: expiresAt });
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

test('MySQL adapter stores admin accounts and stranger records in separate collections', async () => {
  const pool = new MemoryMySqlPool();
  const database = createMySqlDatabase(pool);
  await database.collection('admin_users').insertOne({
    username: 'admin',
    passwordHash: '$2b$12$hashed',
    isActive: true,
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
