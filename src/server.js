require('dotenv').config();

const http = require('node:http');
const { loadConfig } = require('./config/env');
const { createLogger } = require('./config/logger');
const { createApp } = require('./app');
const { createGuestTokenService } = require('./services/guestToken.service');
const { createIceConfigService } = require('./services/iceConfig.service');
const { createMatchmakingService } = require('./services/matchmaking.service');
const { createDatabaseService } = require('./services/database.service');
const { createPrivateDataService } = require('./services/privateData.service');
const { createGeoIpService } = require('./services/geoIp.service');
const { createTrackingService } = require('./services/tracking.service');
const { createAdminAuthService } = require('./services/adminAuth.service');
const { createAdminDataService } = require('./services/adminData.service');
const { createSocketServer } = require('./realtime/socketServer');

async function startServer() {
  const config = loadConfig();
  const logger = createLogger(config.nodeEnv);
  const tokenService = createGuestTokenService(config);
  const iceConfigService = createIceConfigService(config);
  const matchmaking = createMatchmakingService();
  const database = createDatabaseService(config, logger);
  const privateData = createPrivateDataService(config.ipEncryptionKey);
  const geoIp = createGeoIpService(config);
  const tracking = createTrackingService({ config, database, privateData, geoIp, logger });
  const adminAuth = createAdminAuthService(config, database);
  const adminData = createAdminDataService({ database, privateData, tracking, config });

  if (database.configured) {
    try {
      await database.getDatabase();
      logger.info({ databaseType: config.databaseType }, 'Database is connected and ready');
    } catch (error) {
      logger.error({ err: error, databaseType: config.databaseType }, 'Database is unavailable; admin APIs will fail closed until storage recovers');
    }
  }
  if (config.geoIpDbPath) {
    try {
      await geoIp.initialize();
      logger.info('Local GeoIP database is ready');
    } catch (error) {
      logger.error({ err: error }, 'Local GeoIP database could not be opened');
    }
  }

  const app = createApp({
    config,
    tokenService,
    iceConfigService,
    logger,
    database,
    tracking,
    adminAuth,
    adminData,
  });
  const httpServer = http.createServer(app);
  const io = createSocketServer(httpServer, {
    config,
    matchmaking,
    tokenService,
    tracking,
    adminAuth,
    adminData,
    logger,
  });

  await new Promise((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(config.port, resolve);
  });
  logger.info({ port: config.port, environment: config.nodeEnv }, 'Stranger Chat API started');

  let shutdownStarted = false;
  async function shutdown(signal) {
    if (shutdownStarted) return;
    shutdownStarted = true;
    logger.info({ signal }, 'Shutting down');
    await new Promise((resolve) => io.close(resolve));
    await database.close();
  }

  process.once('SIGINT', () => {
    shutdown('SIGINT').catch((error) => {
      logger.error({ err: error }, 'Graceful shutdown failed');
      process.exitCode = 1;
    });
  });
  process.once('SIGTERM', () => {
    shutdown('SIGTERM').catch((error) => {
      logger.error({ err: error }, 'Graceful shutdown failed');
      process.exitCode = 1;
    });
  });
}

startServer().catch((error) => {
  console.error('Failed to start Stranger Chat API:', error.message);
  process.exitCode = 1;
});
