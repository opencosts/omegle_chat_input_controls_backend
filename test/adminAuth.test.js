const { test } = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcryptjs');
const { loadConfig } = require('../src/config/env');
const { createAdminAuthService } = require('../src/services/adminAuth.service');

test('admin authentication fails closed when database storage is not configured', () => {
  const config = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
  });
  const adminAuth = createAdminAuthService(config, { configured: false });
  assert.equal(adminAuth.isConfigured(), false);
  assert.equal(adminAuth.verifySession({ get: () => '' }), null);

  let error;
  adminAuth.requireAdmin({}, {}, (nextError) => { error = nextError; });
  assert.equal(error.statusCode, 503);
  assert.equal(error.code, 'ADMIN_AUTH_UNAVAILABLE');
});

test('admin username/password login creates a signed cookie session', async () => {
  const config = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    MYSQL_URL: 'mysql://user:password@localhost:3306/stranger_chat',
    IP_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  });
  const password = 'test-admin-password';
  const admin = {
    username: 'admin',
    passwordHash: await bcrypt.hash(password, 4),
    isActive: true,
  };
  const audits = [];
  const database = {
    configured: true,
    async getDatabase() {
      return {
        collection(name) {
          if (name === 'admin_users') {
            return {
              async findOne() { return admin; },
              async updateOne(_filter, update) { Object.assign(admin, update.$set); },
            };
          }
          return { async insertOne(entry) { audits.push(entry); } };
        },
      };
    },
  };
  const adminAuth = createAdminAuthService(config, database);
  const headers = [];
  const response = {
    append(name, value) { headers.push([name, value]); },
    set() {},
  };

  await assert.rejects(
    adminAuth.login({ username: 'admin', password: 'incorrect' }, response),
    { statusCode: 401, code: 'ADMIN_CREDENTIALS_INVALID' },
  );
  const session = await adminAuth.login({ username: 'admin', password }, response);
  assert.deepEqual(session, { username: 'admin' });
  assert.equal(admin.lastLoginAt instanceof Date, true);
  assert.equal(audits[0].action, 'admin:login');

  const cookie = headers.find(([, value]) => value.includes('admin_session='));
  assert.ok(cookie);
  assert.match(cookie[1], /SameSite=Lax/);
  assert.doesNotMatch(cookie[1], /; Secure(?:;|$)/);
  assert.doesNotMatch(cookie[1], /; Partitioned(?:;|$)/);

  const productionConfig = loadConfig({
    NODE_ENV: 'production',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    MYSQL_URL: 'mysql://user:password@localhost:3306/stranger_chat',
    IP_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  });
  const productionAuth = createAdminAuthService(productionConfig, database);
  const productionHeaders = [];
  await productionAuth.login({ username: 'admin', password }, {
    append(name, value) { productionHeaders.push([name, value]); },
    set() {},
  });
  const productionCookie = productionHeaders.find(([, value]) => value.includes('admin_session='));
  assert.ok(productionCookie);
  assert.match(productionCookie[1], /SameSite=None/);
  assert.match(productionCookie[1], /; Secure/);
  assert.match(productionCookie[1], /; Partitioned/);

  const token = decodeURIComponent(cookie[1].match(/admin_session=([^;]+)/)[1]);
  const request = { get: () => `admin_session=${token}` };
  assert.deepEqual(adminAuth.verifySession(request), { subject: 'admin', username: 'admin' });
  const socketToken = adminAuth.createSocketToken(request);
  const socketSession = adminAuth.verifySocketToken(socketToken);
  assert.equal(socketSession.subject, 'admin');
  assert.equal(socketSession.username, 'admin');
  assert.ok(socketSession.expiresAt > Date.now());
  assert.equal(adminAuth.verifySocketToken(token), null);
});
