const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const { HttpError } = require('../utils/httpError');

const credentialsSchema = z.object({
  username: z.string().trim().min(1).max(128),
  password: z.string().min(1).max(200),
}).strict();

function asyncRoute(handler) {
  return (request, response, next) => {
    Promise.resolve(handler(request, response)).catch(next);
  };
}

function requireSameOrigin(config) {
  return function sameOrigin(request, _response, next) {
    const origin = request.get('origin');
    if (!origin || !config.clientOrigins.includes(origin)) {
      next(new HttpError(403, 'The request origin is not allowed.', 'ORIGIN_NOT_ALLOWED'));
      return;
    }
    next();
  };
}

function createAdminAuthRouter({ config, adminAuth }) {
  const router = express.Router();
  const loginRateLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { success: false, message: 'Too many sign-in attempts. Please try again later.' },
  });
  router.get('/status', (request, response) => {
    const admin = adminAuth.verifySession(request);
    response.set('Cache-Control', 'no-store');
    response.json({
      success: true,
      data: {
        configured: adminAuth.isConfigured(),
        authenticated: Boolean(admin),
        admin,
      },
      meta: {},
    });
  });
  router.post('/login', requireSameOrigin(config), loginRateLimit, asyncRoute(async (request, response) => {
    const parsed = credentialsSchema.safeParse(request.body);
    if (!parsed.success) {
      throw new HttpError(400, 'Enter a valid username and password.', 'INVALID_ADMIN_CREDENTIALS');
    }
    response.json({ success: true, data: await adminAuth.login(parsed.data, response), meta: {} });
  }));
  router.post('/logout', requireSameOrigin(config), adminAuth.requireAdmin, asyncRoute(async (request, response) => {
    adminAuth.logout(request, response);
    await adminAuth.recordAudit(request.admin.subject, 'admin:logout');
    response.status(204).end();
  }));
  return router;
}

module.exports = { createAdminAuthRouter };
