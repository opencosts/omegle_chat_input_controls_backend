const { randomUUID } = require('node:crypto');
const jwt = require('jsonwebtoken');
const { HttpError } = require('../utils/httpError');

function createGuestTokenService(config) {
  function issueGuestToken() {
    const guestId = randomUUID();
    const token = jwt.sign(
      { type: 'guest' },
      config.jwtSecret,
      {
        subject: guestId,
        issuer: config.jwtIssuer,
        audience: config.jwtAudience,
        expiresIn: config.guestTokenTtl,
      },
    );

    return { guestId, token, expiresIn: config.guestTokenTtl };
  }

  function verifyGuestToken(token) {
    try {
      const payload = jwt.verify(token, config.jwtSecret, {
        issuer: config.jwtIssuer,
        audience: config.jwtAudience,
      });
      if (payload.type !== 'guest' || typeof payload.sub !== 'string') {
        throw new Error('Invalid guest token.');
      }
      return payload;
    } catch {
      throw new HttpError(401, 'A valid guest session is required.', 'INVALID_TOKEN');
    }
  }

  return { issueGuestToken, verifyGuestToken };
}

module.exports = { createGuestTokenService };
