const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const { createGuestAuthMiddleware } = require('../middlewares/auth.middleware');
const { HttpError } = require('../utils/httpError');

const consentSchema = z.object({ activityTracking: z.boolean() }).strict();

function createPrivacyRouter({ tokenService, tracking, config }) {
  const router = express.Router();
  const requireGuestSession = createGuestAuthMiddleware(tokenService);
  const privacyRateLimit = rateLimit({
    windowMs: 60 * 1000,
    limit: 30,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
  });

  router.get('/config', (_request, response) => {
    response.set('Cache-Control', 'no-store');
    response.json({
      success: true,
      data: {
        trackingAvailable: tracking.configured,
        securityIpLoggingAvailable: config.securityIpLoggingConfigured,
        securityIpRetentionDays: config.securityIpRetentionDays || 90,
        identifiableRetentionDays: config.identifiableRetentionDays || 30,
        conversationRetentionDays: config.conversationRetentionDays || 90,
        messageContentStored: false,
        audioVideoStored: false,
      },
      meta: {},
    });
  });

  router.get('/consent', requireGuestSession, privacyRateLimit, async (request, response, next) => {
    try {
      const consent = await tracking.getConsent(request.guest.sub);
      response.json({ success: true, data: consent, meta: {} });
    } catch (error) {
      next(error);
    }
  });

  router.post('/consent', requireGuestSession, privacyRateLimit, async (request, response, next) => {
    const parsed = consentSchema.safeParse(request.body);
    if (!parsed.success) {
      next(new HttpError(400, 'The tracking consent choice is invalid.', 'INVALID_CONSENT'));
      return;
    }
    try {
      const result = await tracking.updateConsent(request.guest.sub, parsed.data.activityTracking);
      response.json({ success: true, data: result, meta: {} });
    } catch (error) {
      next(error);
    }
  });

  return router;
}

module.exports = { createPrivacyRouter };
