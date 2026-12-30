const pino = require('pino');

function createLogger(environment = process.env.NODE_ENV) {
  return pino({
    level: environment === 'production' ? 'info' : 'debug',
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        'headers.authorization',
        'token',
        'password',
      ],
      censor: '[REDACTED]',
    },
  });
}

module.exports = { createLogger };
