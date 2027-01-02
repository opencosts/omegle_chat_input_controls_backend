const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const { createAdminRouter } = require('../src/routes/admin.routes');

test('IP map lookups accept IPs in a protected POST body, not the URL query', async () => {
  const lookups = [];
  const auditLogs = [];
  const app = express();
  app.use(express.json());
  app.use('/api/v1/admin', createAdminRouter({
    database: {
      getDatabase: async () => ({
        collection: () => ({
          insertOne: async (entry) => auditLogs.push(entry),
        }),
      }),
    },
    adminAuth: {
      requireAdmin(request, _response, next) {
        request.admin = { subject: 'admin-test' };
        next();
      },
    },
    adminData: {
      listActiveUsers: async (filters) => ({
        items: [{ userId: 'guest-active', connectionStatus: 'active' }],
        page: filters.page,
        limit: filters.limit,
        total: 1,
        pages: 1,
      }),
      listLocations: async (filters) => {
        lookups.push(filters);
        return { items: [], page: filters.page, limit: filters.limit, total: 0, pages: 0 };
      },
    },
  }));
  app.use((error, _request, response, _next) => {
    response.status(error.statusCode || 500).json({ error: { code: error.code } });
  });

  await request(app)
    .post('/api/v1/admin/locations/lookup')
    .send({ ip: '127.0.0.1', limit: 100, source: 'ip-approximate' })
    .expect(200);
  assert.deepEqual(lookups, [{
    page: 1,
    limit: 100,
    source: 'ip-approximate',
    ip: '127.0.0.1',
  }]);
  assert.equal(auditLogs[0].action, 'POST /locations/lookup');

  const emptyUserIdResponse = await request(app)
    .post('/api/v1/admin/locations/lookup')
    .send({ ip: '127.0.0.1', userId: '' })
    .expect(400);
  assert.equal(emptyUserIdResponse.body.error.code, 'INVALID_REQUEST_BODY');

  await request(app)
    .get('/api/v1/admin/locations?page=1&limit=100&source=ip-approximate')
    .expect(200);
  assert.deepEqual(lookups[1], {
    page: 1,
    limit: 100,
    source: 'ip-approximate',
  });

  const activeUsersResponse = await request(app)
    .get('/api/v1/admin/active-users?page=1&limit=50')
    .expect(200);
  assert.equal(activeUsersResponse.body.data.items[0].userId, 'guest-active');

  const legacyQueryResponse = await request(app)
    .get('/api/v1/admin/locations?ip=127.0.0.1')
    .expect(400);
  assert.equal(legacyQueryResponse.body.error.code, 'INVALID_QUERY');
});
