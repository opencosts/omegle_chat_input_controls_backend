const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { HttpError } = require('../utils/httpError');

const SESSION_COOKIE = 'admin_session';
const ADMIN_SESSION_TTL_SECONDS = 8 * 60 * 60;

function createAdminAuthService(config, database) {
  function isConfigured() {
    return Boolean(config.adminAuthConfigured && database?.configured);
  }

  async function recordAudit(subject, action) {
    const db = await database.getDatabase();
    if (!db) {
      throw new HttpError(503, 'Admin audit storage is unavailable.', 'ADMIN_AUDIT_UNAVAILABLE');
    }
    const now = new Date();
    await db.collection('admin_audit_logs').insertOne({
      adminId: subject,
      action,
      timestamp: now,
      expiresAt: new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000),
    });
  }

  function requireConfigured() {
    if (!isConfigured()) {
      throw new HttpError(503, 'Admin sign-in is unavailable because database storage is not configured.', 'ADMIN_AUTH_UNAVAILABLE');
    }
  }

  function cookieOptions(maxAge, secure) {
    const sameSite = secure ? 'None' : 'Lax';
    return `Path=/api/v1/admin; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAge}${secure ? '; Secure; Partitioned' : ''}`;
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

  async function login({ username, password }, response) {
    requireConfigured();
    const db = await database.getDatabase();
    if (!db) throw new HttpError(503, 'Admin account storage is unavailable.', 'ADMIN_AUTH_UNAVAILABLE');
    const admin = await db.collection('admin_users').findOne({ username });
    const validHash = typeof admin?.passwordHash === 'string'
      && /^\$2[aby]\$\d{2}\$/.test(admin.passwordHash);
    const passwordMatches = validHash && await bcrypt.compare(password, admin.passwordHash);
    if (!admin || admin.isActive === false || !passwordMatches) {
      throw new HttpError(401, 'The username or password is incorrect.', 'ADMIN_CREDENTIALS_INVALID');
    }

    const now = new Date();
    await db.collection('admin_users').updateOne({ username }, { $set: { lastLoginAt: now } });
    await recordAudit(username, 'admin:login');
    const sessionToken = jwt.sign({
      type: 'admin',
      role: 'admin',
      username,
    }, config.jwtSecret, {
      subject: username,
      issuer: config.jwtIssuer,
      audience: 'stranger-chat-admin',
      expiresIn: ADMIN_SESSION_TTL_SECONDS,
    });
    setCookie(response, SESSION_COOKIE, sessionToken, ADMIN_SESSION_TTL_SECONDS, config.nodeEnv === 'production');
    response.set('Cache-Control', 'no-store');
    return { username };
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
      if (claims.type !== 'admin' || claims.role !== 'admin'
        || typeof claims.sub !== 'string' || typeof claims.username !== 'string') return null;
      return { subject: claims.sub, username: claims.username };
    } catch {
      return null;
    }
  }

  function createSocketToken(request) {
    const admin = verifySession(request);
    if (!admin) throw new HttpError(401, 'Admin authentication is required.', 'ADMIN_AUTH_REQUIRED');
    return jwt.sign({
      type: 'admin',
      role: 'admin',
      username: admin.username,
    }, config.jwtSecret, {
      subject: admin.subject,
      issuer: config.jwtIssuer,
      audience: 'stranger-chat-admin-socket',
      expiresIn: 120,
    });
  }

  function verifySocketToken(token) {
    if (typeof token !== 'string' || !token) return null;
    try {
      const claims = jwt.verify(token, config.jwtSecret, {
        issuer: config.jwtIssuer,
        audience: 'stranger-chat-admin-socket',
      });
      if (claims.type !== 'admin' || claims.role !== 'admin'
        || typeof claims.sub !== 'string' || typeof claims.username !== 'string') return null;
      return {
        subject: claims.sub,
        username: claims.username,
        expiresAt: claims.exp * 1000,
      };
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
  }

  return {
    isConfigured,
    login,
    verifySession,
    createSocketToken,
    verifySocketToken,
    requireAdmin,
    logout,
    recordAudit,
  };
}

module.exports = { createAdminAuthService };
