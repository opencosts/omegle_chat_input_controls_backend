const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../src/config/env');
const { createIceConfigService } = require('../src/services/iceConfig.service');
const { isAllowedOrigin } = require('../src/utils/allowedOrigin');
const { createDatabaseService } = require('../src/services/database.service');

test('environment config applies safe defaults and ignores legacy Redis settings', () => {
  const config = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
  });
  assert.equal(config.port, 3001);
  assert.equal(config.databaseType, 'mysql');
  assert.equal(config.databaseConfigured, false);
  assert.equal(config.trackingConfigured, false);
  assert.equal(config.adminAuthConfigured, false);
  assert.equal(config.identifiableRetentionDays, 30);
  assert.equal(config.conversationRetentionDays, 90);
  assert.equal(config.securityIpRetentionDays, 90);
  assert.deepEqual(config.trustedProxyIps, ['127.0.0.1', '::1']);
  assert.equal(config.trustedProxyHops, 0);
  assert.throws(() => loadConfig({ NODE_ENV: 'test' }), /JWT_SECRET/);
  const configWithLegacySetting = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    REDIS_URL: 'redis://127.0.0.1:6379',
  });
  assert.equal(configWithLegacySetting.port, 3001);
  const mysqlConfig = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    MYSQL_URL: 'mysql://user:password@localhost:3306/stranger_chat',
    IP_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  });
  assert.equal(mysqlConfig.databaseConfigured, true);
  assert.equal(mysqlConfig.trackingConfigured, true);
  assert.equal(mysqlConfig.securityIpLoggingConfigured, true);
  assert.equal(mysqlConfig.adminAuthConfigured, true);
  const customRetentionConfig = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    IDENTIFIABLE_RETENTION_DAYS: '14',
    CONVERSATION_RETENTION_DAYS: '180',
    SECURITY_IP_RETENTION_DAYS: '90',
  });
  assert.equal(customRetentionConfig.identifiableRetentionDays, 14);
  assert.equal(customRetentionConfig.conversationRetentionDays, 180);
  assert.equal(customRetentionConfig.securityIpRetentionDays, 90);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    IDENTIFIABLE_RETENTION_DAYS: '0',
  }), /IDENTIFIABLE_RETENTION_DAYS/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    SECURITY_IP_RETENTION_DAYS: '91',
  }), /SECURITY_IP_RETENTION_DAYS/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    TRUSTED_PROXY_IPS: 'not-an-ip',
  }), /TRUSTED_PROXY_IPS/);
  assert.equal(loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    TRUSTED_PROXY_HOPS: '1',
  }).trustedProxyHops, 1);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    TRUSTED_PROXY_HOPS: '2',
  }), /TRUSTED_PROXY_HOPS/);
  const mysqlService = createDatabaseService(mysqlConfig);
  assert.equal(mysqlService.configured, true);
  assert.equal(createDatabaseService(config).configured, false);
  const mongoConfig = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    DATABASE_TYPE: 'mongodb',
    MONGODB_URI: 'mongodb://localhost:27017',
    IP_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  });
  assert.equal(mongoConfig.databaseType, 'mongodb');
  assert.equal(mongoConfig.databaseConfigured, true);
  assert.equal(createDatabaseService(mongoConfig).configured, true);
  const mongoAliasConfig = loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    DATABASE_TYPE: 'mongo',
    MONGODB_URI: 'mongodb://localhost:27017',
    IP_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  });
  assert.equal(mongoAliasConfig.databaseType, 'mongodb');
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    MYSQL_URL: 'https://example.com/database',
  }), /MYSQL_URL/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    MYSQL_URL: 'mysql://user:password@localhost:3306/stranger_chat',
  }), /IP_ENCRYPTION_KEY is required/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    DATABASE_TYPE: 'postgres',
  }), /DATABASE_TYPE/);
  assert.throws(() => loadConfig({
    NODE_ENV: 'test',
    JWT_SECRET: 'a-valid-test-secret-with-at-least-32-characters',
    TURN_URLS: 'turn:turn.example:3478',
  }), /configured together/);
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
