const { z } = require('zod');

const environmentSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  CLIENT_ORIGINS: z.string().default('http://localhost:5173,http://127.0.0.1:5173'),
  JWT_SECRET: z.string().min(32),
  JWT_ISSUER: z.string().default('stranger-chat-api'),
  JWT_AUDIENCE: z.string().default('stranger-chat-client'),
  GUEST_TOKEN_TTL: z.string().default('12h'),
  TURN_URLS: z.string().default(''),
  TURN_SHARED_SECRET: z.string().default(''),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  GUEST_SESSION_RATE_LIMIT: z.coerce.number().int().positive().default(20),
  MONGODB_URI: z.string().default(''),
  MONGODB_DATABASE: z.string().default('stranger_chat'),
  IP_ENCRYPTION_KEY: z.string().default(''),
  GEOIP_DB_PATH: z.string().default(''),
  OIDC_ISSUER_URL: z.string().url().or(z.literal('')).default(''),
  OIDC_CLIENT_ID: z.string().default(''),
  OIDC_CLIENT_SECRET: z.string().default(''),
  OIDC_REDIRECT_URI: z.string().url().or(z.literal('')).default(''),
  OIDC_ADMIN_CLAIM: z.string().default(''),
  OIDC_ADMIN_VALUE: z.string().default(''),
});

function loadConfig(environment = process.env) {
  const parsed = environmentSchema.safeParse(environment);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
      .join('; ');
    throw new Error(`Invalid server configuration: ${details}`);
  }

  const config = parsed.data;
  const turnUrls = config.TURN_URLS
    .split(',')
    .map((url) => url.trim())
    .filter(Boolean);

  if (Boolean(turnUrls.length) !== Boolean(config.TURN_SHARED_SECRET)) {
    throw new Error('TURN_URLS and TURN_SHARED_SECRET must be configured together.');
  }

  if (config.IP_ENCRYPTION_KEY && Buffer.from(config.IP_ENCRYPTION_KEY, 'base64').length !== 32) {
    throw new Error('IP_ENCRYPTION_KEY must be a base64-encoded 32-byte key.');
  }

  const oidcValues = [
    config.OIDC_ISSUER_URL,
    config.OIDC_CLIENT_ID,
    config.OIDC_CLIENT_SECRET,
    config.OIDC_REDIRECT_URI,
    config.OIDC_ADMIN_CLAIM,
    config.OIDC_ADMIN_VALUE,
  ];
  if (oidcValues.some(Boolean) && oidcValues.some((value) => !value)) {
    throw new Error('OIDC issuer, client, redirect URI, admin claim, and admin value must be configured together.');
  }
  if (config.NODE_ENV === 'production' && oidcValues.every(Boolean)) {
    if (new URL(config.OIDC_ISSUER_URL).protocol !== 'https:'
      || new URL(config.OIDC_REDIRECT_URI).protocol !== 'https:') {
      throw new Error('OIDC issuer and redirect URI must use HTTPS in production.');
    }
  }

  return Object.freeze({
    nodeEnv: config.NODE_ENV,
    port: config.PORT,
    clientOrigins: config.CLIENT_ORIGINS.split(',').map((origin) => origin.trim()).filter(Boolean),
    jwtSecret: config.JWT_SECRET,
    jwtIssuer: config.JWT_ISSUER,
    jwtAudience: config.JWT_AUDIENCE,
    guestTokenTtl: config.GUEST_TOKEN_TTL,
    turnUrls,
    turnSharedSecret: config.TURN_SHARED_SECRET,
    rateLimitWindowMs: config.RATE_LIMIT_WINDOW_MS,
    guestSessionRateLimit: config.GUEST_SESSION_RATE_LIMIT,
    mongoUri: config.MONGODB_URI,
    mongoDatabase: config.MONGODB_DATABASE,
    ipEncryptionKey: config.IP_ENCRYPTION_KEY
      ? Buffer.from(config.IP_ENCRYPTION_KEY, 'base64')
      : null,
    geoIpDbPath: config.GEOIP_DB_PATH,
    oidcIssuerUrl: config.OIDC_ISSUER_URL,
    oidcClientId: config.OIDC_CLIENT_ID,
    oidcClientSecret: config.OIDC_CLIENT_SECRET,
    oidcRedirectUri: config.OIDC_REDIRECT_URI,
    oidcAdminClaim: config.OIDC_ADMIN_CLAIM,
    oidcAdminValue: config.OIDC_ADMIN_VALUE,
    trackingConfigured: Boolean(config.MONGODB_URI && config.IP_ENCRYPTION_KEY),
    adminAuthConfigured: oidcValues.every(Boolean),
  });
}

module.exports = { loadConfig };
