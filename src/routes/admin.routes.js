const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const { HttpError } = require('../utils/httpError');

const dateSchema = z.string().datetime({ offset: true }).optional();
const listQuerySchema = z.object({
  search: z.string().trim().max(200).optional(),
  from: dateSchema,
  to: dateSchema,
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
}).strict();
const strangerListQuerySchema = z.object({
  userId: z.string().trim().min(1).max(128).optional(),
  from: dateSchema,
  to: dateSchema,
  search: z.string().trim().max(200).optional(),
  country: z.string().trim().max(100).optional(),
  city: z.string().trim().max(100).optional(),
  status: z.enum(['active', 'inactive']).optional(),
  minConnections: z.coerce.number().int().min(0).max(1_000_000).optional(),
  sort: z.enum(['latest', 'connections', 'firstSeen']).default('latest'),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
}).strict();
const dateRangeSchema = z.object({ from: dateSchema, to: dateSchema }).strict();
const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(500).default(100),
}).strict();
const locationListQuerySchema = paginationSchema.extend({
  userId: z.string().trim().min(1).max(128).optional(),
  source: z.enum(['ip-approximate']).optional(),
});
const locationLookupBodySchema = paginationSchema.extend({
  userId: z.string().trim().min(1).max(128).optional(),
  source: z.enum(['ip-approximate']).optional(),
  ip: z.string().trim().min(1).max(45),
}).strict();

function parseQuery(schema, request) {
  const result = schema.safeParse(request.query);
  if (!result.success) throw new HttpError(400, 'The requested filter or pagination is invalid.', 'INVALID_QUERY');
  if (result.data.from && result.data.to && new Date(result.data.from) > new Date(result.data.to)) {
    throw new HttpError(400, 'The start date must be before the end date.', 'INVALID_DATE_RANGE');
  }
  return result.data;
}

function parseBody(schema, request) {
  const result = schema.safeParse(request.body);
  if (!result.success) throw new HttpError(400, 'The requested filter or pagination is invalid.', 'INVALID_REQUEST_BODY');
  return result.data;
}

function asyncRoute(handler) {
  return (request, response, next) => {
    Promise.resolve(handler(request, response)).catch(next);
  };
}

function createAdminRouter({ database, adminAuth, adminData }) {
  const router = express.Router();
  router.use(adminAuth.requireAdmin);
  router.use(rateLimit({
    windowMs: 60 * 1000,
    limit: 300,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
  }));
  router.use((request, _response, next) => {
    (async () => {
      const db = await database.getDatabase();
      if (!db) throw new HttpError(503, 'Admin data storage is not configured.', 'ADMIN_DATA_UNAVAILABLE');
      const now = new Date();
      const target = request.path.match(/^\/(?:users|conversations|strangers)\/([^/]+)/);
      await db.collection('admin_audit_logs').insertOne({
        adminId: request.admin.subject,
        action: `${request.method} ${request.path}`,
        targetId: target ? target[1] : null,
        timestamp: now,
        expiresAt: new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000),
      });
    })().then(() => next(), next);
  });

  router.get('/dashboard', asyncRoute(async (request, response) => {
    const query = parseQuery(dateRangeSchema, request);
    response.json({ success: true, data: await adminData.getDashboard(query), meta: {} });
  }));
  router.get('/dashboard/live', asyncRoute(async (_request, response) => {
    response.set('Cache-Control', 'no-store');
    response.json({ success: true, data: await adminData.getRealtimeDashboard(), meta: {} });
  }));
  router.get('/active-users', asyncRoute(async (request, response) => {
    const query = parseQuery(paginationSchema, request);
    response.set('Cache-Control', 'no-store');
    response.json({ success: true, data: await adminData.listActiveUsers(query), meta: {} });
  }));
  router.get('/dashboard/socket-token', (request, response) => {
    response.set('Cache-Control', 'no-store');
    response.json({
      success: true,
      data: { token: adminAuth.createSocketToken(request) },
      meta: {},
    });
  });
  router.get('/users', asyncRoute(async (request, response) => {
    const query = parseQuery(listQuerySchema, request);
    response.json({ success: true, data: await adminData.listUsers(query), meta: {} });
  }));
  router.get('/users/:id/activity', asyncRoute(async (request, response) => {
    if (request.params.id.length > 128) throw new HttpError(400, 'The user ID is invalid.', 'INVALID_USER_ID');
    const query = parseQuery(paginationSchema, request);
    response.json({ success: true, data: await adminData.listActivity(request.params.id, query), meta: {} });
  }));
  router.get('/users/:id', asyncRoute(async (request, response) => {
    if (request.params.id.length > 128) throw new HttpError(400, 'The user ID is invalid.', 'INVALID_USER_ID');
    response.json({ success: true, data: await adminData.getUser(request.params.id), meta: {} });
  }));
  router.get('/strangers', asyncRoute(async (request, response) => {
    const query = parseQuery(strangerListQuerySchema, request);
    response.json({ success: true, data: await adminData.listStrangers(query), meta: {} });
  }));
  router.get('/conversations', asyncRoute(async (request, response) => {
    const query = parseQuery(listQuerySchema, request);
    response.json({ success: true, data: await adminData.listConversations(query), meta: {} });
  }));
  router.get('/conversations/:id', asyncRoute(async (request, response) => {
    if (request.params.id.length > 128) throw new HttpError(400, 'The conversation ID is invalid.', 'INVALID_CONVERSATION_ID');
    response.json({ success: true, data: await adminData.getConversation(request.params.id), meta: {} });
  }));
  router.get('/locations', asyncRoute(async (request, response) => {
    const query = parseQuery(locationListQuerySchema, request);
    response.json({ success: true, data: await adminData.listLocations(query), meta: {} });
  }));
  router.post('/locations/lookup', asyncRoute(async (request, response) => {
    const body = parseBody(locationLookupBodySchema, request);
    response.set('Cache-Control', 'no-store');
    response.json({ success: true, data: await adminData.listLocations(body), meta: {} });
  }));
  router.get('/analytics', asyncRoute(async (request, response) => {
    const query = parseQuery(dateRangeSchema, request);
    response.json({ success: true, data: await adminData.getAnalytics(query), meta: {} });
  }));
  router.get('/settings', asyncRoute(async (_request, response) => {
    response.json({ success: true, data: await adminData.getSettings(), meta: {} });
  }));
  return router;
}

module.exports = { createAdminRouter };
