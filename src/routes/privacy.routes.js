const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const { createGuestAuthMiddleware } = require('../middlewares/auth.middleware');
const { HttpError } = require('../utils/httpError');

const consentSchema = z.object({ activityTracking: z.boolean() }).strict();
const locationSchema = z.object({
  latitude: z.number().min(-90).max(90),
  longitude: z.number().min(-180).max(180),
  accuracy: z.number().finite().positive().max(50_000),
}).strict();

function createPrivacyRouter({ tokenService, tracking }) {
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
        identifiableRetentionDays: 30,
        conversationRetentionDays: 90,
        messageContentStored: false,
        audioVideoStored: false,
        gpsRequiresExplicitPermission: true,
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

  router.post('/location', requireGuestSession, privacyRateLimit, async (request, response, next) => {
    const parsed = locationSchema.safeParse(request.body);
    if (!parsed.success) {
      next(new HttpError(400, 'The shared location is invalid.', 'INVALID_LOCATION'));
      return;
    }
    try {
      await tracking.saveBrowserLocation(request.guest.sub, parsed.data);
      response.status(201).json({ success: true, data: { saved: true }, meta: {} });
    } catch (error) {
      next(error);
    }
  });

  router.delete('/location', requireGuestSession, privacyRateLimit, async (request, response, next) => {
    try {
      await tracking.removeBrowserLocation(request.guest.sub);
      response.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  return router;
}

module.exports = { createPrivacyRouter };
