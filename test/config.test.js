const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../src/config/env');
const { createIceConfigService } = require('../src/services/iceConfig.service');
const { isAllowedOrigin } = require('../src/utils/allowedOrigin');

test('environment config applies safe defaults and ignores legacy Redis settings', () => {
  const config = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
  });
  assert.equal(config.port, 3001);
  assert.equal(config.trackingConfigured, false);
  assert.equal(config.adminAuthConfigured, false);
  assert.throws(() => loadConfig({ NODE_ENV: 'test' }), /JWT_SECRET/);
  const configWithLegacySetting = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    REDIS_URL: 'redis://127.0.0.1:6379',
  });
  assert.equal(configWithLegacySetting.port, 3001);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    TURN_URLS: 'turn:turn.example:3478',
  }), /configured together/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    OIDC_ISSUER_URL: 'https://identity.example',
  }), /configured together/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'production',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    OIDC_ISSUER_URL: 'http://identity.example',
    OIDC_CLIENT_ID: 'admin-console',
    OIDC_CLIENT_SECRET: 'test-secret',
    OIDC_REDIRECT_URI: 'http://localhost:3001/api/v1/admin/auth/callback',
    OIDC_ADMIN_CLAIM: 'groups',
    OIDC_ADMIN_VALUE: 'chat-admin',
  }), /HTTPS/);
});

test('TURN credentials are short-lived and signed per guest', () => {
  const service = createIceConfigService({
    turnUrls: ['turn:turn.example:3478'],
    turnSharedSecret: 'turn-test-secret',
  });

  test('development allows the Vite origin on private LAN addresses only', () => {
    const developmentConfig = {
      nodeEnv: 'development',
      clientOrigins: ['http://localhost:5173'],
    };
    assert.equal(
      isAllowedOrigin('http://192.168.1.24:5173', developmentConfig),
      true,
    );
    assert.equal(
      isAllowedOrigin('http://10.0.0.12:5173', developmentConfig),
      true,
    );
    assert.equal(
      isAllowedOrigin('http://192.168.1.24:3001', developmentConfig),
      false,
    );
    assert.equal(
      isAllowedOrigin('https://192.168.1.24:5173', developmentConfig),
      false,
    );
    assert.equal(
      isAllowedOrigin('https://untrusted.example', developmentConfig),
      false,
    );
    assert.equal(
      isAllowedOrigin('http://192.168.1.24:5173', {
        ...developmentConfig,
        nodeEnv: 'production',
      }),
      false,
    );
  });
  const servers = service.getIceServers('guest-123', 1_700_000_000_000);
  assert.equal(servers.length, 2);
  assert.equal(servers[1].username, '1700003600:guest-123');
  assert.equal(servers[1].urls[0], 'turn:turn.example:3478');
  assert.notEqual(
    servers[1].credential,
    service.getIceServers('guest-456', 1_700_000_000_000)[1].credential,
  );
});
