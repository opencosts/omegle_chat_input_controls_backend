const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../src/config/env');
const { createAdminAuthService } = require('../src/services/adminAuth.service');

test('admin authentication fails closed until MongoDB and OIDC are configured', () => {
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
