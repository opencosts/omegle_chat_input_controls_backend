const { isIP } = require('node:net');

function isPrivateLanAddress(hostname) {
  const address = hostname.replace(/^\[|\]$/g, '');
  const version = isIP(address);

  if (version === 4) {
    const octets = address.split('.').map(Number);
    return octets[0] === 10
      || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31)
      || (octets[0] === 192 && octets[1] === 168);
  }

  if (version === 6) {
    const normalized = address.toLowerCase();
    return normalized === '::1'
      || normalized.startsWith('fc')
      || normalized.startsWith('fd')
      || normalized.startsWith('fe80:');
  }

  return false;
}

function isAllowedOrigin(origin, config) {
  if (!origin) return true;
  if (config.clientOrigins.includes(origin)) return true;
  if (config.nodeEnv !== 'development') return false;

  let parsedOrigin;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    return false;
  }

  const isLoopback = parsedOrigin.hostname === 'localhost'
    || parsedOrigin.hostname === '127.0.0.1'
    || parsedOrigin.hostname === '[::1]';
  const isLanOrigin = isPrivateLanAddress(parsedOrigin.hostname);

  return parsedOrigin.protocol === 'http:'
    && parsedOrigin.port === '5173'
    && (isLoopback || isLanOrigin);
}

module.exports = { isAllowedOrigin };
