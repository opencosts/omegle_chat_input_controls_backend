const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { createGuestAuthMiddleware } = require('./middlewares/auth.middleware');
const { createSessionController } = require('./controllers/session.controller');
const { createConfigController } = require('./controllers/config.controller');
const { HttpError } = require('./utils/httpError');
const { isAllowedOrigin } = require('./utils/allowedOrigin');

function createApp({
  config,
  tokenService,
  iceConfigService,
  logger,
  database,
  tracking,
  adminAuth,
  adminData,
}) {
  const app = express();
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(cors({
    origin(origin, callback) {
      if (isAllowedOrigin(origin, config)) return callback(null, true);
      return callback(new HttpError(403, 'Origin is not allowed.', 'ORIGIN_NOT_ALLOWED'));
    },
    methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: true,
  }));
  app.use(express.json({ limit: '16kb' }));
  app.use((request, response, next) => {
    const startedAt = Date.now();
    response.on('finish', () => {
      logger.info({
        method: request.method,
        path: request.path,
        statusCode: response.statusCode,
        durationMs: Date.now() - startedAt,
      }, 'HTTP request');
    });
    next();
  });

  app.get('/api/health', (_request, response) => {
    response.json({
      success: true,
      message: 'Service is running.',
      data: { status: 'ok' },
      meta: {},
    });
  });

  app.get('/api/health/live', (_request, response) => {
    response.json({ success: true, data: { status: 'ok' }, meta: {} });
  });

  app.get('/api/health/ready', (_request, response) => {
    response.json({ success: true, data: { status: 'ready' }, meta: {} });
  });

  const sessionController = createSessionController(tokenService);
  const configController = createConfigController(iceConfigService);
  const sessionRateLimit = rateLimit({
    windowMs: config.rateLimitWindowMs,
    limit: config.guestSessionRateLimit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: {
      success: false,
      message: 'Too many guest sessions requested. Please try again later.',
      error: { code: 'RATE_LIMITED' },
    },
  });
  const requireGuestSession = createGuestAuthMiddleware(tokenService);

  app.post('/api/v1/sessions/guest', sessionRateLimit, sessionController.createGuestSession);
  app.get('/api/v1/config', requireGuestSession, configController.getClientConfig);
  if (tracking) {
    const { createPrivacyRouter } = require('./routes/privacy.routes');
    app.use('/api/v1/privacy', createPrivacyRouter({ tokenService, tracking, config }));
  }
  if (adminAuth) {
    const { createAdminAuthRouter } = require('./routes/adminAuth.routes');
    app.use('/api/v1/admin/auth', createAdminAuthRouter({ config, adminAuth }));
  }
  if (database && adminAuth && adminData) {
    const { createAdminRouter } = require('./routes/admin.routes');
    app.use('/api/v1/admin', createAdminRouter({ database, adminAuth, adminData }));
  }

  app.use((_request, _response, next) => {
    next(new HttpError(404, 'Route not found.', 'NOT_FOUND'));
  });

  app.use((error, _request, response, _next) => {
    if (error instanceof SyntaxError && 'body' in error) {
      response.status(400).json({
        success: false,
        message: 'Request body must contain valid JSON.',
        error: { code: 'INVALID_JSON' },
      });
      return;
    }

    const statusCode = Number.isInteger(error.statusCode) ? error.statusCode : 500;
    if (statusCode >= 500) logger.error({ err: error }, 'HTTP request failed');
    response.status(statusCode).json({
      success: false,
      message: statusCode >= 500 ? 'An unexpected server error occurred.' : error.message,
      error: { code: error.code || 'INTERNAL_SERVER_ERROR' },
    });
  });

  return app;
}

module.exports = { createApp };
