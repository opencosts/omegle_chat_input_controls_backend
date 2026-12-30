const { HttpError } = require('../utils/httpError');

function createGuestAuthMiddleware(tokenService) {
  return function requireGuestSession(request, _response, next) {
    const authorization = request.get('authorization') || '';
    const [scheme, token] = authorization.split(' ');

    if (scheme !== 'Bearer' || !token) {
      return next(new HttpError(401, 'A guest session is required.', 'MISSING_TOKEN'));
    }

    try {
      request.guest = tokenService.verifyGuestToken(token);
      return next();
    } catch (error) {
      return next(error);
    }
  };
}

module.exports = { createGuestAuthMiddleware };
