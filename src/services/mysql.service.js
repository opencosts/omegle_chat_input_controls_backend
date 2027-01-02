const { createHash, randomUUID } = require('node:crypto');
const mysql = require('mysql2/promise');
const { recoverPersistentData } = require('./databaseRecovery.service');

const COLLECTIONS = [
  'users',
  'user_sessions',
  'security_ip_history',
  'conversations',
  'conversation_participants',
  'activity_logs',
  'user_locations',
  'tracking_consents',
  'admin_audit_logs',
  'admin_users',
  'strangers',
];
const DATE_FIELDS = new Set([
  'connectedAt',
  'disconnectedAt',
  'endedAt',
  'expiresAt',
  'firstSeenAt',
  'grantedAt',
  'joinedAt',
  'lastHeartbeatAt',
  'lastLoginAt',
  'lastSeenAt',
  'revokedAt',
  'startedAt',
  'timestamp',
  'updatedAt',
]);

function tableName(collectionName) {
  if (!COLLECTIONS.includes(collectionName)) {
    throw new Error(`Unsupported database collection: ${collectionName}`);
  }
  return `chat_${collectionName}`;
}

function makePoolOptions(connectionUrl) {
  const url = new URL(connectionUrl);
  if (url.protocol !== 'mysql:') throw new Error('MYSQL_URL must use the mysql:// scheme.');
  const database = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  if (!url.hostname || !database) throw new Error('MYSQL_URL must include a host and database name.');

  const options = {
    host: url.hostname,
    port: url.port ? Number(url.port) : 3306,
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    database,
    waitForConnections: true,
    connectionLimit: 10,
    timezone: 'Z',
  };
  const sslMode = (url.searchParams.get('ssl-mode') || url.searchParams.get('sslmode') || '').toLowerCase();
  if (url.searchParams.get('ssl') === 'true' || ['required', 'verify_ca', 'verify_identity'].includes(sslMode)) {
    options.ssl = {};
  }
  return options;
}

function encodeDocument(document) {
  return JSON.stringify(document);
}

function decodeDocument(value) {
  const parsed = typeof value === 'string' || Buffer.isBuffer(value)
    ? JSON.parse(value.toString())
    : value;
  return reviveDates(parsed);
}

function reviveDates(value, key = '') {
  if (Array.isArray(value)) return value.map((entry) => reviveDates(entry));
  if (!value || typeof value !== 'object') {
    if (DATE_FIELDS.has(key) && typeof value === 'string'
      && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) {
      const date = new Date(value);
      if (!Number.isNaN(date.getTime())) return date;
    }
    return value;
  }
  return Object.fromEntries(Object.entries(value).map(([childKey, childValue]) => [
    childKey,
    reviveDates(childValue, childKey),
  ]));
}

function digestIdentity(parts) {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

function documentId(collectionName, document) {
  switch (collectionName) {
    case 'users':
      return document.userId;
    case 'user_sessions':
    case 'security_ip_history':
      return document.sessionId;
    case 'conversations':
      return document._id;
    case 'conversation_participants':
      return document.conversationId && document.userId
        ? digestIdentity([document.conversationId, document.userId])
        : null;
    case 'activity_logs':
      return document.eventId;
    case 'user_locations':
      return document.userId && document.source
        ? digestIdentity([document.userId, document.source])
        : null;
    case 'tracking_consents':
      return document.userId;
    case 'admin_audit_logs':
      return document._id;
    case 'admin_users':
      return document.username;
    case 'strangers':
      return document.connectionId;
    default:
      return null;
  }
}

function indexedSecurityIpValues(document) {
  return [
    document.userId || null,
    document.sessionId || null,
    document.encryptedIp?.hash || null,
    document.connectedAt instanceof Date ? document.connectedAt : null,
    document.lastSeenAt instanceof Date ? document.lastSeenAt : null,
  ];
}

function identityFromFilter(collectionName, filter) {
  switch (collectionName) {
    case 'users':
    case 'tracking_consents':
      return typeof filter.userId === 'string' ? filter.userId : null;
    case 'user_sessions':
    case 'security_ip_history':
      return typeof filter.sessionId === 'string' ? filter.sessionId : null;
    case 'conversations':
      return typeof filter._id === 'string' ? filter._id : null;
    case 'activity_logs':
      return typeof filter.eventId === 'string' ? filter.eventId : null;
    case 'conversation_participants':
      return typeof filter.conversationId === 'string' && typeof filter.userId === 'string'
        ? digestIdentity([filter.conversationId, filter.userId])
        : null;
    case 'user_locations':
      return typeof filter.userId === 'string' && typeof filter.source === 'string'
        ? digestIdentity([filter.userId, filter.source])
        : null;
    case 'admin_audit_logs':
      return typeof filter._id === 'string' ? filter._id : null;
    case 'admin_users':
      return typeof filter.username === 'string' ? filter.username : null;
    case 'strangers':
      return typeof filter.connectionId === 'string' ? filter.connectionId : null;
    default:
      return null;
  }
}

function pathParts(path) {
  if (typeof path !== 'string' || !path.split('.').every((part) => /^[\w$-]+$/.test(part))) return null;
  return path.split('.');
}

function jsonPath(path) {
  const parts = pathParts(path);
  return parts ? `$${parts.map((part) => `."${part}"`).join('')}` : null;
}

function sqlScalarComparison(path, operator, value) {
  const jsonExpression = 'JSON_EXTRACT(document_json, ?)';
  const scalarExpression = `JSON_UNQUOTE(${jsonExpression})`;
  const encodedValue = value instanceof Date ? value.toISOString() : value;
  if (encodedValue === null || typeof encodedValue === 'object') return null;
  if (typeof encodedValue === 'number') {
    const numericExpression = `CAST(${scalarExpression} AS DECIMAL(65, 20))`;
    return {
      sql: `${numericExpression} ${operator} ?`,
      params: [path, encodedValue],
    };
  }
  if (typeof encodedValue === 'boolean') {
    return {
      sql: `JSON_TYPE(${jsonExpression}) = 'BOOLEAN' AND ${scalarExpression} ${operator} ?`,
      params: [path, path, String(encodedValue)],
    };
  }
  return {
    sql: `JSON_TYPE(${jsonExpression}) = 'STRING' AND ${scalarExpression} ${operator} ?`,
    params: [path, path, encodedValue],
  };
}

function compileCondition(path, expected) {
  const safePath = jsonPath(path);
  if (!safePath) return null;
  const jsonExpression = 'JSON_EXTRACT(document_json, ?)';

  if (expected instanceof RegExp) return null;
  if (!expected || typeof expected !== 'object' || expected instanceof Date || Array.isArray(expected)) {
    if (expected === null) {
      return { sql: `JSON_TYPE(${jsonExpression}) = 'NULL'`, params: [safePath] };
    }
    const comparison = sqlScalarComparison(safePath, '=', expected);
    return comparison;
  }

  const entries = Object.entries(expected);
  if (!entries.length || entries.some(([operator]) => !operator.startsWith('$'))) return null;
  const conditions = [];
  const params = [];

  for (const [operator, value] of entries) {
    if (operator === '$exists') {
      conditions.push(`JSON_CONTAINS_PATH(document_json, 'one', ?) = ?`);
      params.push(safePath, value ? 1 : 0);
      continue;
    }
    if (operator === '$type') {
      const types = {
        string: ['STRING'],
        object: ['OBJECT'],
        array: ['ARRAY'],
        bool: ['BOOLEAN'],
        number: ['INTEGER', 'DOUBLE', 'DECIMAL'],
      }[value];
      if (!types) return null;
      conditions.push(`JSON_TYPE(${jsonExpression}) IN (${types.map(() => '?').join(', ')})`);
      params.push(safePath, ...types);
      continue;
    }
    if (operator === '$in' || operator === '$nin') {
      if (!Array.isArray(value)) return null;
      const comparisons = value.map((item) => sqlScalarComparison(safePath, '=', item));
      if (comparisons.some((comparison) => !comparison)) return null;
      if (comparisons.length) {
        const inner = comparisons.map((comparison) => `(${comparison.sql})`);
        conditions.push(operator === '$in'
          ? `(${inner.join(' OR ')})`
          : `COALESCE(NOT (${inner.join(' OR ')}), TRUE)`);
        comparisons.forEach((comparison) => params.push(...comparison.params));
      } else {
        conditions.push(operator === '$in' ? 'FALSE' : 'TRUE');
      }
      continue;
    }
    if (operator === '$gt' || operator === '$gte' || operator === '$lt' || operator === '$lte' || operator === '$ne') {
      const sqlOperator = {
        $gt: '>',
        $gte: '>=',
        $lt: '<',
        $lte: '<=',
        $ne: '!=',
      }[operator];
      const comparison = sqlScalarComparison(safePath, sqlOperator, value);
      if (!comparison) return null;
      conditions.push(operator === '$ne'
        ? `COALESCE((${comparison.sql}), TRUE)`
        : comparison.sql);
      params.push(...comparison.params);
      continue;
    }
    return null;
  }
  return { sql: conditions.join(' AND '), params };
}

function compileFilter(filter = {}) {
  const conditions = [];
  const params = [];
  for (const [key, expected] of Object.entries(filter)) {
    if (key === '$or' || key === '$and') {
      if (!Array.isArray(expected)) return null;
      if (!expected.length) {
        conditions.push(key === '$or' ? 'FALSE' : 'TRUE');
        continue;
      }
      const branches = expected.map((branch) => compileFilter(branch));
      if (branches.some((branch) => !branch)) return null;
      conditions.push(`(${branches.map((branch) => `(${branch.sql || 'TRUE'})`).join(key === '$or' ? ' OR ' : ' AND ')})`);
      branches.forEach((branch) => params.push(...branch.params));
      continue;
    }
    if (key.startsWith('$')) return null;
    const condition = compileCondition(key, expected);
    if (!condition) return null;
    conditions.push(`(${condition.sql})`);
    params.push(...condition.params);
  }
  return { sql: conditions.join(' AND '), params };
}

function compileSecurityIpFilter(filter = {}) {
  const conditions = [];
  const params = [];
  for (const [field, column] of [
    ['userId', 'user_id'],
    ['sessionId', 'session_id'],
    ['encryptedIp.hash', 'ip_hash'],
  ]) {
    const expected = filter[field];
    if (typeof expected === 'string') {
      conditions.push(`${column} = ?`);
      params.push(expected);
    } else if (Array.isArray(expected?.$in)) {
      if (!expected.$in.length) {
        conditions.push('FALSE');
      } else {
        conditions.push(`${column} IN (${expected.$in.map(() => '?').join(', ')})`);
        params.push(...expected.$in);
      }
    }
  }
  const expiration = filter.expiresAt;
  if (expiration && typeof expiration === 'object') {
    for (const [operator, sqlOperator] of [
      ['$gt', '>'],
      ['$gte', '>='],
      ['$lt', '<'],
      ['$lte', '<='],
    ]) {
      if (expiration[operator] instanceof Date) {
        conditions.push(`expires_at ${sqlOperator} ?`);
        params.push(expiration[operator]);
      }
    }
  }
  return conditions.length ? { sql: conditions.join(' AND '), params } : null;
}

function getPath(document, path) {
  return path.split('.').reduce((value, part) => value == null ? undefined : value[part], document);
}

function valuesEqual(left, right) {
  if (left instanceof Date && right instanceof Date) return left.getTime() === right.getTime();
  if (left instanceof Date && typeof right === 'string') return left.toISOString() === right;
  if (right instanceof Date && typeof left === 'string') return right.toISOString() === left;
  if (left && right && typeof left === 'object' && typeof right === 'object') {
    return JSON.stringify(left) === JSON.stringify(right);
  }
  return left === right;
}

function matchesCondition(actual, expected, exists) {
  if (expected instanceof RegExp) return typeof actual === 'string' && expected.test(actual);
  if (!expected || typeof expected !== 'object' || expected instanceof Date || Array.isArray(expected)) {
    return valuesEqual(actual, expected);
  }
  return Object.entries(expected).every(([operator, value]) => {
    switch (operator) {
      case '$exists':
        return exists === Boolean(value);
      case '$in':
        return Array.isArray(value) && value.some((item) => matchesCondition(actual, item, exists));
      case '$nin':
        return Array.isArray(value) && !value.some((item) => matchesCondition(actual, item, exists));
      case '$gt':
        return actual != null && actual > value;
      case '$gte':
        return actual != null && actual >= value;
      case '$lt':
        return actual != null && actual < value;
      case '$lte':
        return actual != null && actual <= value;
      case '$ne':
        return !valuesEqual(actual, value);
      case '$type':
        if (value === 'string') return typeof actual === 'string';
        if (value === 'number') return typeof actual === 'number';
        if (value === 'bool') return typeof actual === 'boolean';
        if (value === 'object') return Boolean(actual) && typeof actual === 'object' && !Array.isArray(actual);
        if (value === 'array') return Array.isArray(actual);
        return false;
      default:
        return false;
    }
  });
}

function matchesFilter(document, filter = {}) {
  return Object.entries(filter).every(([key, expected]) => {
    if (key === '$or') return Array.isArray(expected) && expected.some((branch) => matchesFilter(document, branch));
    if (key === '$and') return Array.isArray(expected) && expected.every((branch) => matchesFilter(document, branch));
    const exists = getPath(document, key) !== undefined;
    return matchesCondition(getPath(document, key), expected, exists);
  });
}

function setPath(document, path, value) {
  const parts = path.split('.');
  let target = document;
  for (const part of parts.slice(0, -1)) {
    if (!target[part] || typeof target[part] !== 'object') target[part] = {};
    target = target[part];
  }
  target[parts[parts.length - 1]] = value;
}

function deletePath(document, path) {
  const parts = path.split('.');
  let target = document;
  for (const part of parts.slice(0, -1)) {
    target = target?.[part];
    if (!target || typeof target !== 'object') return;
  }
  delete target[parts[parts.length - 1]];
}

function applyUpdate(document, update, inserting = false) {
  if (Array.isArray(update)) {
    for (const stage of update) {
      if (!stage.$set) throw new Error('MySQL document updates only support $set pipeline stages.');
      const values = Object.fromEntries(Object.entries(stage.$set).map(([path, expression]) => [
        path,
        evaluateUpdateExpression(document, expression),
      ]));
      for (const [path, value] of Object.entries(values)) setPath(document, path, value);
    }
    return document;
  }
  for (const [path, value] of Object.entries(update.$setOnInsert || {})) {
    if (inserting) setPath(document, path, value);
  }
  for (const [path, value] of Object.entries(update.$set || {})) setPath(document, path, value);
  for (const [path, amount] of Object.entries(update.$inc || {})) {
    const current = getPath(document, path);
    setPath(document, path, (current || 0) + amount);
  }
  for (const path of Object.keys(update.$unset || {})) deletePath(document, path);
  return document;
}

function filterSeed(filter) {
  const document = {};
  for (const [path, value] of Object.entries(filter)) {
    if (path.startsWith('$') || (value && typeof value === 'object' && !(value instanceof Date))) continue;
    setPath(document, path, value);
  }
  return document;
}

function evaluateUpdateExpression(document, expression) {
  if (typeof expression === 'string' && expression.startsWith('$')) {
    return getPath(document, expression.slice(1));
  }
  if (Array.isArray(expression)) {
    return expression.map((value) => evaluateUpdateExpression(document, value));
  }
  if (!expression || typeof expression !== 'object' || expression instanceof Date) return expression;
  if (Object.hasOwn(expression, '$ifNull')) {
    const [value, fallback] = expression.$ifNull.map((item) => evaluateUpdateExpression(document, item));
    return value == null ? fallback : value;
  }
  if (Object.hasOwn(expression, '$subtract')) {
    const [left, right] = expression.$subtract.map((item) => evaluateUpdateExpression(document, item));
    if (left instanceof Date) return left.getTime() - right.getTime();
    return left - right;
  }
  if (Object.hasOwn(expression, '$max')) {
    return Math.max(...evaluateUpdateExpression(document, expression.$max));
  }
  if (Object.hasOwn(expression, '$gt')) {
    const [left, right] = expression.$gt.map((item) => evaluateUpdateExpression(document, item));
    return left > right;
  }
  return Object.fromEntries(Object.entries(expression).map(([key, value]) => [
    key,
    evaluateUpdateExpression(document, value),
  ]));
}

function projectDocument(document, projection) {
  if (!projection || !Object.keys(projection).length) return document;
  const includePaths = Object.entries(projection).filter(([, include]) => include === 1).map(([path]) => path);
  if (includePaths.length) {
    const projected = {};
    for (const path of includePaths) {
      const value = getPath(document, path);
      if (value !== undefined) setPath(projected, path, value);
    }
    if (projection._id !== 0 && document._id !== undefined) projected._id = document._id;
    return projected;
  }
  const projected = { ...document };
  for (const [path, exclude] of Object.entries(projection)) {
    if (exclude === 0) deletePath(projected, path);
  }
  return projected;
}

function compareValues(left, right) {
  const first = left instanceof Date ? left.getTime() : left;
  const second = right instanceof Date ? right.getTime() : right;
  if (first == null && second == null) return 0;
  if (first == null) return -1;
  if (second == null) return 1;
  if (first < second) return -1;
  if (first > second) return 1;
  return 0;
}

function evaluateExpression(document, expression) {
  if (typeof expression === 'string' && expression.startsWith('$')) {
    return getPath(document, expression.slice(1));
  }
  if (Array.isArray(expression)) return expression.map((item) => evaluateExpression(document, item));
  if (!expression || typeof expression !== 'object' || expression instanceof Date) return expression;
  if (Object.hasOwn(expression, '$dateToString')) {
    const { date, format } = expression.$dateToString;
    const value = evaluateExpression(document, date);
    if (!(value instanceof Date) || format !== '%Y-%m-%d') return null;
    return value.toISOString().slice(0, 10);
  }
  return Object.fromEntries(Object.entries(expression).map(([key, value]) => [
    key,
    evaluateExpression(document, value),
  ]));
}

function aggregateDocuments(documents, pipeline) {
  let result = documents;
  for (const stage of pipeline) {
    if (stage.$match) {
      result = result.filter((document) => matchesFilter(document, stage.$match));
    } else if (stage.$group) {
      const groups = new Map();
      for (const document of result) {
        const id = evaluateExpression(document, stage.$group._id);
        const key = JSON.stringify(id);
        if (!groups.has(key)) {
          const entry = { _id: id };
          for (const [name, accumulator] of Object.entries(stage.$group)) {
            if (name === '_id') continue;
            if (Object.hasOwn(accumulator, '$sum')) entry[name] = 0;
            else if (Object.hasOwn(accumulator, '$avg')) entry[name] = { total: 0, count: 0 };
            else throw new Error(`Unsupported MySQL aggregation accumulator: ${name}`);
          }
          groups.set(key, entry);
        }
        const entry = groups.get(key);
        for (const [name, accumulator] of Object.entries(stage.$group)) {
          if (name === '_id') continue;
          if (Object.hasOwn(accumulator, '$sum')) {
            const value = evaluateExpression(document, accumulator.$sum);
            entry[name] += typeof value === 'number' ? value : 0;
          } else {
            const value = evaluateExpression(document, accumulator.$avg);
            if (typeof value === 'number') {
              entry[name].total += value;
              entry[name].count += 1;
            }
          }
        }
      }
      result = [...groups.values()].map((entry) => {
        for (const [name, accumulator] of Object.entries(stage.$group)) {
          if (name !== '_id' && Object.hasOwn(accumulator, '$avg')) {
            entry[name] = entry[name].count ? entry[name].total / entry[name].count : null;
          }
        }
        return entry;
      });
    } else if (stage.$sort) {
      const sortEntries = Object.entries(stage.$sort);
      result = [...result].sort((left, right) => {
        for (const [path, direction] of sortEntries) {
          const compared = compareValues(getPath(left, path), getPath(right, path));
          if (compared) return compared * direction;
        }
        return 0;
      });
    } else if (stage.$limit != null) {
      result = result.slice(0, stage.$limit);
    } else if (stage.$skip != null) {
      result = result.slice(stage.$skip);
    } else if (stage.$count) {
      result = result.length ? [{ [stage.$count]: result.length }] : [];
    } else {
      throw new Error(`Unsupported MySQL aggregation stage: ${Object.keys(stage)[0]}`);
    }
  }
  return result;
}

function duplicateKeyError(error) {
  if (error.code !== 'ER_DUP_ENTRY') return error;
  const duplicate = new Error('Duplicate key');
  duplicate.code = 11000;
  duplicate.cause = error;
  return duplicate;
}

function createMySqlDatabase(pool) {
  const collections = new Map();

  function createCollection(collectionName) {
    const table = tableName(collectionName);

    async function selectRows(connection, filter = {}, forUpdate = false) {
      const identity = identityFromFilter(collectionName, filter);
      if (identity) {
        const lock = forUpdate ? ' FOR UPDATE' : '';
        const [rows] = await connection.execute(
          `SELECT document_id, document_json FROM \`${table}\` WHERE document_id = ?${lock}`,
          [String(identity)],
        );
        return rows.map((row) => ({
          id: row.document_id,
          document: decodeDocument(row.document_json),
        })).filter((row) => matchesFilter(row.document, filter));
      }
      const compiled = collectionName === 'security_ip_history'
        ? compileSecurityIpFilter(filter) || compileFilter(filter)
        : compileFilter(filter);
      const where = compiled?.sql ? ` WHERE ${compiled.sql}` : '';
      const lock = forUpdate ? ' FOR UPDATE' : '';
      const [rows] = await connection.execute(
        `SELECT document_id, document_json FROM \`${table}\`${where}${lock}`,
        compiled?.params || [],
      );
      return rows.map((row) => ({
        id: row.document_id,
        document: decodeDocument(row.document_json),
      })).filter((row) => matchesFilter(row.document, filter));
    }

    async function saveDocument(connection, id, document) {
      const serialized = encodeDocument(document);
      const expiresAt = document.expiresAt instanceof Date ? document.expiresAt : null;
      if (collectionName === 'security_ip_history') {
        await connection.execute(
          `UPDATE \`${table}\` SET document_json = ?, expires_at = ?, user_id = ?, session_id = ?, ip_hash = ?, connected_at = ?, last_seen_at = ? WHERE document_id = ?`,
          [serialized, expiresAt, ...indexedSecurityIpValues(document), id],
        );
        return;
      }
      await connection.execute(
        `UPDATE \`${table}\` SET document_json = ?, expires_at = ? WHERE document_id = ?`,
        [serialized, expiresAt, id],
      );
    }

    async function insertDocument(connection, id, document) {
      const serialized = encodeDocument(document);
      const expiresAt = document.expiresAt instanceof Date ? document.expiresAt : null;
      if (collectionName === 'security_ip_history') {
        await connection.execute(
          `INSERT INTO \`${table}\` (document_id, document_json, expires_at, user_id, session_id, ip_hash, connected_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [String(id), serialized, expiresAt, ...indexedSecurityIpValues(document)],
        );
        return;
      }
      await connection.execute(
        `INSERT INTO \`${table}\` (document_id, document_json, expires_at) VALUES (?, ?, ?)`,
        [String(id), serialized, expiresAt],
      );
    }

    async function withTransaction(operation) {
      const connection = await pool.getConnection();
      try {
        await connection.beginTransaction();
        const result = await operation(connection);
        await connection.commit();
        return result;
      } catch (error) {
        try {
          await connection.rollback();
        } catch (rollbackError) {
          throw new AggregateError(
            [error, rollbackError],
            'The MySQL operation failed and its transaction could not be rolled back.',
            { cause: error },
          );
        }
        throw duplicateKeyError(error);
      } finally {
        connection.release();
      }
    }

    async function updateOne(filter, update, options = {}, returnDocument = false) {
      return withTransaction(async (connection) => {
        const rows = await selectRows(connection, filter, true);
        const current = rows[0];
        if (current) {
          const before = decodeDocument(encodeDocument(current.document));
          const updated = applyUpdate(decodeDocument(encodeDocument(current.document)), update);
          const nextId = documentId(collectionName, updated) || current.id;
          if (nextId !== current.id) {
            await connection.execute(
              `DELETE FROM \`${table}\` WHERE document_id = ?`,
              [current.id],
            );
            await insertDocument(connection, nextId, updated);
          } else {
            await saveDocument(connection, current.id, updated);
          }
          const changed = encodeDocument(before) !== encodeDocument(updated);
          return returnDocument
            ? { value: options.returnDocument === 'after' ? updated : before, modifiedCount: Number(changed) }
            : { matchedCount: 1, modifiedCount: Number(changed), upsertedCount: 0 };
        }

        if (!options.upsert) {
          return returnDocument
            ? { value: null, modifiedCount: 0 }
            : { matchedCount: 0, modifiedCount: 0, upsertedCount: 0 };
        }

        const inserted = applyUpdate(filterSeed(filter), update, true);
        inserted._id = inserted._id || randomUUID();
        const id = documentId(collectionName, inserted);
        if (!id) throw new Error(`Cannot identify an upserted ${collectionName} document.`);
        await insertDocument(connection, id, inserted);
        return returnDocument
          ? { value: null, modifiedCount: 0 }
          : { matchedCount: 0, modifiedCount: 0, upsertedCount: 1, upsertedId: id };
      });
    }

    return {
      async findOne(filter = {}, options = {}) {
        const rows = await selectRows(pool, filter);
        return rows.length ? projectDocument(rows[0].document, options.projection) : null;
      },
      find(filter = {}) {
        let projection;
        let sortOptions;
        let skipCount = 0;
        let limitCount = Infinity;
        const cursor = {
          project(value) {
            projection = value;
            return cursor;
          },
          sort(value) {
            sortOptions = value;
            return cursor;
          },
          skip(value) {
            skipCount = value;
            return cursor;
          },
          limit(value) {
            limitCount = value;
            return cursor;
          },
          async toArray() {
            let documents = (await selectRows(pool, filter)).map((row) => row.document);
            if (sortOptions) {
              const sortEntries = Object.entries(sortOptions);
              documents.sort((left, right) => {
                for (const [path, direction] of sortEntries) {
                  const compared = compareValues(getPath(left, path), getPath(right, path));
                  if (compared) return compared * direction;
                }
                return 0;
              });
            }
            return documents.slice(skipCount, skipCount + limitCount)
              .map((document) => projectDocument(document, projection));
          },
        };
        return cursor;
      },
      async countDocuments(filter = {}) {
        const compiled = collectionName === 'security_ip_history'
          ? compileSecurityIpFilter(filter) || compileFilter(filter)
          : compileFilter(filter);
        if (!compiled) return (await selectRows(pool, filter)).length;
        const where = compiled.sql ? ` WHERE ${compiled.sql}` : '';
        const [rows] = await pool.execute(
          `SELECT COUNT(*) AS count FROM \`${table}\`${where}`,
          compiled.params,
        );
        return Number(rows[0].count);
      },
      async insertOne(document) {
        const inserted = { ...document, _id: document._id || randomUUID() };
        const id = documentId(collectionName, inserted);
        if (!id) throw new Error(`Cannot identify an inserted ${collectionName} document.`);
        try {
          await insertDocument(pool, id, inserted);
        } catch (error) {
          throw duplicateKeyError(error);
        }
        return { acknowledged: true, insertedId: inserted._id };
      },
      updateOne(filter, update, options) {
        return updateOne(filter, update, options);
      },
      updateMany(filter, update) {
        return withTransaction(async (connection) => {
          const rows = await selectRows(connection, filter, true);
          for (const row of rows) {
            const updated = applyUpdate(decodeDocument(encodeDocument(row.document)), update);
            await saveDocument(connection, row.id, updated);
          }
          return { matchedCount: rows.length, modifiedCount: rows.length };
        });
      },
      async findOneAndUpdate(filter, update, options = {}) {
        const result = await updateOne(filter, update, options, true);
        return result.value;
      },
      async deleteOne(filter) {
        return withTransaction(async (connection) => {
          const rows = await selectRows(connection, filter, true);
          if (!rows.length) return { acknowledged: true, deletedCount: 0 };
          await connection.execute(`DELETE FROM \`${table}\` WHERE document_id = ?`, [rows[0].id]);
          return { acknowledged: true, deletedCount: 1 };
        });
      },
      async deleteMany(filter) {
        return withTransaction(async (connection) => {
          const rows = await selectRows(connection, filter, true);
          if (!rows.length) return { acknowledged: true, deletedCount: 0 };
          const ids = rows.map((row) => row.id);
          await connection.query(
            `DELETE FROM \`${table}\` WHERE document_id IN (${ids.map(() => '?').join(', ')})`,
            ids,
          );
          return { acknowledged: true, deletedCount: rows.length };
        });
      },
      aggregate(pipeline) {
        return {
          async toArray() {
            const documents = (await selectRows(pool)).map((row) => row.document);
            return aggregateDocuments(documents, pipeline);
          },
        };
      },
      async bulkWrite(operations) {
        let modifiedCount = 0;
        let upsertedCount = 0;
        for (const operation of operations) {
          if (operation.updateOne) {
            const result = await updateOne(
              operation.updateOne.filter,
              operation.updateOne.update,
              { upsert: operation.updateOne.upsert },
            );
            modifiedCount += result.modifiedCount;
            upsertedCount += result.upsertedCount;
          } else {
            throw new Error(`Unsupported MySQL bulk operation: ${Object.keys(operation)[0]}`);
          }
        }
        return { acknowledged: true, modifiedCount, upsertedCount };
      },
    };
  }

  return {
    collection(name) {
      if (!collections.has(name)) collections.set(name, createCollection(name));
      return collections.get(name);
    },
  };
}

async function ensureSecurityIpHistorySchema(pool) {
  const table = tableName('security_ip_history');
  const [columnRows] = await pool.execute(
    'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
    [table],
  );
  const columns = new Set(columnRows.map((row) => row.COLUMN_NAME || row.column_name));
  const requiredColumns = [
    ['user_id', 'VARCHAR(191) NULL'],
    ['session_id', 'VARCHAR(191) NULL'],
    ['ip_hash', 'CHAR(64) NULL'],
    ['connected_at', 'DATETIME(3) NULL'],
    ['last_seen_at', 'DATETIME(3) NULL'],
  ];
  const missingColumns = requiredColumns.filter(([name]) => !columns.has(name));
  for (const [name, definition] of missingColumns) {
    try {
      await pool.execute(`ALTER TABLE \`${table}\` ADD COLUMN \`${name}\` ${definition}`);
    } catch (error) {
      if (error.code !== 'ER_DUP_FIELDNAME') throw error;
    }
  }

  const [indexRows] = await pool.execute(
    'SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
    [table],
  );
  const indexes = new Set(indexRows.map((row) => row.INDEX_NAME || row.index_name));
  const requiredIndexes = [
    ['security_ip_user_date_idx', 'user_id, connected_at'],
    ['security_ip_hash_date_idx', 'ip_hash, last_seen_at'],
  ];
  for (const [name, fields] of requiredIndexes) {
    if (indexes.has(name)) continue;
    try {
      await pool.execute(`ALTER TABLE \`${table}\` ADD INDEX \`${name}\` (${fields})`);
    } catch (error) {
      if (error.code !== 'ER_DUP_KEYNAME') throw error;
    }
  }

  if (missingColumns.length) {
    await pool.execute(
      `UPDATE \`${table}\` SET
        user_id = COALESCE(user_id, NULLIF(JSON_UNQUOTE(JSON_EXTRACT(document_json, '$.userId')), 'null')),
        session_id = COALESCE(session_id, NULLIF(JSON_UNQUOTE(JSON_EXTRACT(document_json, '$.sessionId')), 'null')),
        ip_hash = COALESCE(ip_hash, NULLIF(JSON_UNQUOTE(JSON_EXTRACT(document_json, '$.encryptedIp.hash')), 'null')),
        connected_at = COALESCE(connected_at, CAST(REPLACE(REPLACE(JSON_UNQUOTE(JSON_EXTRACT(document_json, '$.connectedAt')), 'T', ' '), 'Z', '') AS DATETIME(3))),
        last_seen_at = COALESCE(last_seen_at, CAST(REPLACE(REPLACE(JSON_UNQUOTE(JSON_EXTRACT(document_json, '$.lastSeenAt')), 'T', ' '), 'Z', '') AS DATETIME(3)))
      WHERE user_id IS NULL OR session_id IS NULL OR ip_hash IS NULL
        OR connected_at IS NULL OR last_seen_at IS NULL`,
    );
  }
}

function createMysqlService(config, logger) {
  let pool;
  let databasePromise;
  let cleanupTimer;

  async function cleanupExpiredDocuments() {
    for (const collection of COLLECTIONS) {
      await pool.execute(
        `DELETE FROM \`${tableName(collection)}\` WHERE expires_at IS NOT NULL AND expires_at <= UTC_TIMESTAMP(3)`,
      );
    }
  }

  async function getDatabase() {
    if (!config.mysqlUrl) return null;
    if (!databasePromise) {
      pool = mysql.createPool(makePoolOptions(config.mysqlUrl));
      databasePromise = (async () => {
        for (const collection of COLLECTIONS) {
          const securityIpColumns = collection === 'security_ip_history'
            ? `,
              user_id VARCHAR(191) NULL,
              session_id VARCHAR(191) NULL,
              ip_hash CHAR(64) NULL,
              connected_at DATETIME(3) NULL,
              last_seen_at DATETIME(3) NULL,
              INDEX security_ip_user_date_idx (user_id, connected_at),
              INDEX security_ip_hash_date_idx (ip_hash, last_seen_at)`
            : '';
          await pool.execute(
            `CREATE TABLE IF NOT EXISTS \`${tableName(collection)}\` (
              document_id VARCHAR(191) NOT NULL PRIMARY KEY,
              document_json JSON NOT NULL,
              expires_at DATETIME(3) NULL,
              INDEX expires_at_idx (expires_at)${securityIpColumns}
            ) ENGINE=InnoDB`,
          );
        }
        await ensureSecurityIpHistorySchema(pool);
        await cleanupExpiredDocuments();
        const database = createMySqlDatabase(pool);
        await recoverPersistentData(database, new Date(), {
          identifiableRetentionDays: config.identifiableRetentionDays,
          conversationRetentionDays: config.conversationRetentionDays,
          securityIpRetentionDays: config.securityIpRetentionDays,
        });
        cleanupTimer = setInterval(() => {
          cleanupExpiredDocuments().catch((error) => {
            if (logger?.error) logger.error({ err: error }, 'MySQL document retention cleanup failed');
            else console.error('MySQL document retention cleanup failed:', error);
          });
        }, 60 * 60 * 1000);
        cleanupTimer.unref();
        return database;
      })().catch(async (error) => {
        databasePromise = null;
        const failedPool = pool;
        pool = null;
        await failedPool?.end();
        throw error;
      });
    }
    return databasePromise;
  }

  async function close() {
    clearInterval(cleanupTimer);
    cleanupTimer = null;
    databasePromise = null;
    const currentPool = pool;
    pool = null;
    if (currentPool) await currentPool.end();
  }

  return {
    configured: Boolean(config.mysqlUrl),
    getDatabase,
    close,
  };
}

module.exports = {
  createMysqlService,
  createMySqlDatabase,
  ensureSecurityIpHistorySchema,
  compileFilter,
  matchesFilter,
};
