const { createMongoService } = require('./mongo.service');
const { createMysqlService } = require('./mysql.service');

function createDatabaseService(config, logger) {
  if (config.databaseType === 'mysql') return createMysqlService(config, logger);
  if (config.databaseType === 'mongodb') return createMongoService(config);
  throw new Error(`Unsupported database provider: ${config.databaseType}`);
}

module.exports = { createDatabaseService };
