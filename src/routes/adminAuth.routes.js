const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { HttpError } = require('../utils/httpError');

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
  router.get('/login', loginRateLimit, (request, response, next) => {
    adminAuth.beginLogin(request, response).catch(next);
  });
  router.get('/callback', (request, response, next) => {
    adminAuth.completeLogin(request, response).catch(next);
  });
  router.post('/logout', requireSameOrigin(config), adminAuth.requireAdmin, (request, response, next) => {
    adminAuth.recordAudit(request.admin.subject, 'admin:logout')
      .then(() => adminAuth.logout(request, response))
      .catch(next);
  });
  return router;
}

module.exports = { createAdminAuthRouter };
