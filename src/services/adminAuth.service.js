const jwt = require('jsonwebtoken');
const { randomBytes, timingSafeEqual } = require('node:crypto');
const { HttpError } = require('../utils/httpError');

const FLOW_COOKIE = 'admin_oidc_flow';
const SESSION_COOKIE = 'admin_session';
const FLOW_TTL_MS = 10 * 60 * 1000;
const ADMIN_SESSION_TTL_SECONDS = 8 * 60 * 60;

function createAdminAuthService(config, mongo) {
  const flows = new Map();
  let oidcModulePromise;
  let oidcConfigurationPromise;

  function isConfigured() {
    return config.adminAuthConfigured && Boolean(mongo?.configured);
  }

  async function recordAudit(subject, action) {
    const database = await mongo.getDatabase();
    if (!database) {
      throw new HttpError(503, 'Admin audit storage is unavailable.', 'ADMIN_AUDIT_UNAVAILABLE');
    }
    const now = new Date();
    await database.collection('admin_audit_logs').insertOne({
      adminId: subject,
      action,
      timestamp: now,
      expiresAt: new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000),
    });
  }

  async function getOidc() {
    if (!isConfigured()) {
      throw new HttpError(503, 'Admin sign-in is not configured.', 'ADMIN_AUTH_UNAVAILABLE');
    }
    if (!oidcModulePromise) oidcModulePromise = import('openid-client');
    if (!oidcConfigurationPromise) {
      oidcConfigurationPromise = oidcModulePromise.then((oidc) => oidc.discovery(
        new URL(config.oidcIssuerUrl),
        config.oidcClientId,
        config.oidcClientSecret,
      ));
      oidcConfigurationPromise.catch(() => {
        oidcConfigurationPromise = null;
      });
    }
    return { oidc: await oidcModulePromise, client: await oidcConfigurationPromise };
  }

  function cookieOptions(maxAge, secure) {
    return `Path=/api/v1/admin; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
  }

  function setCookie(response, name, value, maxAge, secure) {
    response.append('Set-Cookie', `${name}=${encodeURIComponent(value)}; ${cookieOptions(maxAge, secure)}`);
  }

  function clearCookie(response, name, secure) {
    response.append('Set-Cookie', `${name}=; ${cookieOptions(0, secure)}`);
  }

  function readCookie(request, name) {
    const header = request.get('cookie') || '';
    const cookie = header.split(';').map((part) => part.trim())
      .find((part) => part.startsWith(`${name}=`));
    if (!cookie) return '';
    try {
      return decodeURIComponent(cookie.slice(name.length + 1));
    } catch (error) {
      if (error instanceof URIError) return '';
      throw error;
    }
  }

  function matchesSecret(left, right) {
    const leftBuffer = Buffer.from(left);
    const rightBuffer = Buffer.from(right);
    return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
  }

  async function beginLogin(request, response) {
    const { oidc, client } = await getOidc();
    const now = Date.now();
    for (const [state, flow] of flows) {
      if (flow.expiresAt <= now) flows.delete(state);
    }
    if (flows.size >= 5_000) throw new HttpError(503, 'Admin sign-in is temporarily busy.', 'ADMIN_AUTH_BUSY');

    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const codeVerifier = oidc.randomPKCECodeVerifier();
    const codeChallenge = await oidc.calculatePKCECodeChallenge(codeVerifier);
    const browserId = randomBytes(32).toString('base64url');
    flows.set(state, { nonce, codeVerifier, browserId, expiresAt: now + FLOW_TTL_MS });
    setCookie(response, FLOW_COOKIE, browserId, FLOW_TTL_MS / 1000, config.nodeEnv === 'production');

    const authorizationUrl = oidc.buildAuthorizationUrl(client, {
      redirect_uri: config.oidcRedirectUri,
      response_type: 'code',
      scope: 'openid profile email',
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    response.redirect(302, authorizationUrl.href);
  }

  function getAdminClaim(claims) {
    return config.oidcAdminClaim.split('.').reduce(
      (value, part) => value && typeof value === 'object' ? value[part] : undefined,
      claims,
    );
  }

  async function completeLogin(request, response) {
    const state = typeof request.query.state === 'string' ? request.query.state : '';
    const flow = flows.get(state);
    flows.delete(state);
    const cookieBrowserId = readCookie(request, FLOW_COOKIE);
    if (!flow || flow.expiresAt <= Date.now() || !matchesSecret(flow.browserId, cookieBrowserId)) {
      clearCookie(response, FLOW_COOKIE, config.nodeEnv === 'production');
      throw new HttpError(401, 'Admin sign-in could not be verified. Please try again.', 'OIDC_STATE_INVALID');
    }

    try {
      const { oidc, client } = await getOidc();
      const callbackUrl = new URL(config.oidcRedirectUri);
      callbackUrl.search = new URL(request.originalUrl, 'http://localhost').search;
      const tokens = await oidc.authorizationCodeGrant(client, callbackUrl, {
        pkceCodeVerifier: flow.codeVerifier,
        expectedState: state,
        expectedNonce: flow.nonce,
      });
      const claims = tokens.claims();
      if (typeof claims?.sub !== 'string' || !claims.sub) {
        throw new HttpError(401, 'The identity provider returned no administrator identity.', 'OIDC_IDENTITY_INVALID');
      }
      const roleClaim = getAdminClaim(claims);
      const authorized = Array.isArray(roleClaim)
        ? roleClaim.includes(config.oidcAdminValue)
        : roleClaim === config.oidcAdminValue;
      if (!authorized) {
        throw new HttpError(403, 'This account is not authorized to access the admin panel.', 'ADMIN_ROLE_REQUIRED');
      }
      await recordAudit(claims.sub, 'admin:login');

      const sessionToken = jwt.sign({
        type: 'admin',
        role: 'admin',
        name: typeof claims.name === 'string' ? claims.name : null,
        email: typeof claims.email === 'string' ? claims.email : null,
      }, config.jwtSecret, {
        subject: claims.sub,
        issuer: config.jwtIssuer,
        audience: 'stranger-chat-admin',
        expiresIn: ADMIN_SESSION_TTL_SECONDS,
      });
      setCookie(
        response,
        SESSION_COOKIE,
        sessionToken,
        ADMIN_SESSION_TTL_SECONDS,
        config.nodeEnv === 'production',
      );
      clearCookie(response, FLOW_COOKIE, config.nodeEnv === 'production');
      response.redirect(302, new URL('/admin', config.clientOrigins[0]).href);
    } catch (error) {
      clearCookie(response, FLOW_COOKIE, config.nodeEnv === 'production');
      throw error;
    }
  }

  function verifySession(request) {
    if (!isConfigured()) return null;
    const token = readCookie(request, SESSION_COOKIE);
    if (!token) return null;
    try {
      const claims = jwt.verify(token, config.jwtSecret, {
        issuer: config.jwtIssuer,
        audience: 'stranger-chat-admin',
      });
      if (claims.type !== 'admin' || claims.role !== 'admin' || typeof claims.sub !== 'string') return null;
      return { subject: claims.sub, name: claims.name || null, email: claims.email || null };
    } catch {
      return null;
    }
  }

  function requireAdmin(request, _response, next) {
    if (!isConfigured()) {
      next(new HttpError(503, 'Admin sign-in is not configured.', 'ADMIN_AUTH_UNAVAILABLE'));
      return;
    }
    const admin = verifySession(request);
    if (!admin) {
      next(new HttpError(401, 'Admin authentication is required.', 'ADMIN_AUTH_REQUIRED'));
      return;
    }
    request.admin = admin;
    next();
  }

  function logout(_request, response) {
    clearCookie(response, SESSION_COOKIE, config.nodeEnv === 'production');
    response.status(204).end();
  }

  return {
    isConfigured,
    beginLogin,
    completeLogin,
    verifySession,
    requireAdmin,
    logout,
    recordAudit,
  };
}

module.exports = { createAdminAuthService };
