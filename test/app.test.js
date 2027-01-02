const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createGuestTokenService } = require('../src/services/guestToken.service');
const { createIceConfigService } = require('../src/services/iceConfig.service');

const config = {
  clientOrigins: ['http://localhost:5173'],
  jwtSecret: 'a-test-only-secret-with-at-least-thirty-two-characters',
  jwtIssuer: 'stranger-chat-api',
  jwtAudience: 'stranger-chat-client',
  nodeEnv: 'test',
  guestTokenTtl: '1h',
  turnUrls: [],
  turnSharedSecret: '',
  rateLimitWindowMs: 60_000,
  guestSessionRateLimit: 20,
};
const logger = { info() {}, error() {} };
const tokenService = createGuestTokenService(config);
const iceConfigService = createIceConfigService(config);
const app = createApp({ config, tokenService, iceConfigService, logger });

test('health endpoints report liveness and readiness', async () => {
  await request(app).get('/api/health').expect(200);
  await request(app).get('/api/health/live').expect(200);
  await request(app).get('/api/health/ready').expect(200);
});

test('guest session issues a token and config requires it', async () => {
  const guestResponse = await request(app)
    .post('/api/v1/sessions/guest')
    .expect(201);
  const { guestId, token } = guestResponse.body.data;
  assert.equal(typeof guestId, 'string');
  assert.equal(typeof token, 'string');

  await request(app).get('/api/v1/config').expect(401);
  const configResponse = await request(app)
    .get('/api/v1/config')
    .set('Authorization', `Bearer ${token}`)
    .expect(200);
  assert.deepEqual(configResponse.body.data.iceServers, [
    { urls: ['stun:stun.l.google.com:19302'] },
  ]);
});

test('privacy disclosure reports configured retention periods', async () => {
  const privacyApp = createApp({
    config: {
      ...config,
      identifiableRetentionDays: 14,
      conversationRetentionDays: 180,
      securityIpRetentionDays: 90,
      securityIpLoggingConfigured: true,
    },
    tokenService,
    iceConfigService,
    logger,
    tracking: { configured: true },
  });
  const response = await request(privacyApp).get('/api/v1/privacy/config').expect(200);
  assert.equal(response.body.data.identifiableRetentionDays, 14);
  assert.equal(response.body.data.conversationRetentionDays, 180);
  assert.equal(response.body.data.securityIpLoggingAvailable, true);
  assert.equal(response.body.data.securityIpRetentionDays, 90);
});

test('CORS rejects unconfigured origins and unknown routes return JSON 404s', async () => {
  await request(app)
    .get('/api/health')
    .set('Origin', 'https://untrusted.example')
    .expect(403);
  const response = await request(app).get('/unknown').expect(404);
  assert.equal(response.body.error.code, 'NOT_FOUND');
});
