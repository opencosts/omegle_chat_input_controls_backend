const { z } = require('zod');
const net = require('node:net');

const environmentSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  CLIENT_ORIGINS: z.string().default('http://localhost:5173,http://127.0.0.1:5173'),
  DATABASE_TYPE: z.enum(['mysql', 'mongo', 'mongodb']).default('mysql'),
  MYSQL_URL: z.string().url()
    .refine((value) => value.startsWith('mysql://'), 'MYSQL_URL must use the mysql:// scheme.')
    .or(z.literal(''))
    .default(''),
  JWT_SECRET: z.string().min(32),
  JWT_ISSUER: z.string().default('stranger-chat-api'),
  JWT_AUDIENCE: z.string().default('stranger-chat-client'),
  GUEST_TOKEN_TTL: z.string().default('12h'),
  TURN_URLS: z.string().default(''),
  TURN_SHARED_SECRET: z.string().default(''),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  GUEST_SESSION_RATE_LIMIT: z.coerce.number().int().positive().default(20),
  IDENTIFIABLE_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).default(30),
  CONVERSATION_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).default(90),
  SECURITY_IP_RETENTION_DAYS: z.coerce.number().int().min(1).max(90).default(90),
  MONGODB_URI: z.string().default(''),
  MONGODB_DATABASE: z.string().default('stranger_chat'),
  IP_ENCRYPTION_KEY: z.string().default(''),
  GEOIP_DB_PATH: z.string().default(''),
  TRUSTED_PROXY_IPS: z.string().default('127.0.0.1,::1'),
  TRUSTED_PROXY_HOPS: z.coerce.number().int().min(0).max(1).default(0),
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
  const trustedProxyIps = config.TRUSTED_PROXY_IPS
    .split(',')
    .map((address) => address.trim())
    .filter(Boolean);
  if (trustedProxyIps.some((address) => net.isIP(address) === 0)) {
    throw new Error('TRUSTED_PROXY_IPS must contain comma-separated IPv4 or IPv6 addresses.');
  }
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

  const databaseType = config.DATABASE_TYPE === 'mongo' ? 'mongodb' : config.DATABASE_TYPE;
  const databaseConfigured = databaseType === 'mysql'
    ? Boolean(config.MYSQL_URL)
    : Boolean(config.MONGODB_URI);
  if (databaseConfigured && !config.IP_ENCRYPTION_KEY) {
    throw new Error('IP_ENCRYPTION_KEY is required when a database is configured for security IP history.');
  }

  return Object.freeze({
    nodeEnv: config.NODE_ENV,
    port: config.PORT,
    clientOrigins: config.CLIENT_ORIGINS.split(',').map((origin) => origin.trim()).filter(Boolean),
    databaseType,
    databaseConfigured,
    mysqlUrl: config.MYSQL_URL,
    jwtSecret: config.JWT_SECRET,
    jwtIssuer: config.JWT_ISSUER,
    jwtAudience: config.JWT_AUDIENCE,
    guestTokenTtl: config.GUEST_TOKEN_TTL,
    turnUrls,
    turnSharedSecret: config.TURN_SHARED_SECRET,
    rateLimitWindowMs: config.RATE_LIMIT_WINDOW_MS,
    guestSessionRateLimit: config.GUEST_SESSION_RATE_LIMIT,
    identifiableRetentionDays: config.IDENTIFIABLE_RETENTION_DAYS,
    conversationRetentionDays: config.CONVERSATION_RETENTION_DAYS,
    securityIpRetentionDays: config.SECURITY_IP_RETENTION_DAYS,
    mongoUri: config.MONGODB_URI,
    mongoDatabase: config.MONGODB_DATABASE,
    ipEncryptionKey: config.IP_ENCRYPTION_KEY
      ? Buffer.from(config.IP_ENCRYPTION_KEY, 'base64')
      : null,
    geoIpDbPath: config.GEOIP_DB_PATH,
    trustedProxyIps,
    trustedProxyHops: config.TRUSTED_PROXY_HOPS,
    trackingConfigured: Boolean(databaseConfigured && config.IP_ENCRYPTION_KEY),
    securityIpLoggingConfigured: Boolean(databaseConfigured && config.IP_ENCRYPTION_KEY),
    adminAuthConfigured: databaseConfigured,
  });
}

module.exports = { loadConfig };
