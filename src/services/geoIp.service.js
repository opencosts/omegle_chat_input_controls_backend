const maxmind = require('maxmind');

function createGeoIpService(config) {
  let readerPromise;

  async function initialize() {
    if (!config.geoIpDbPath) return null;
    if (!readerPromise) readerPromise = maxmind.open(config.geoIpDbPath);
    return readerPromise;
  }

  async function lookup(ipAddress) {
    if (!config.geoIpDbPath || !ipAddress) return null;
    const reader = await initialize();
    const result = reader.get(ipAddress);
    if (!result) return null;
    const location = result.location || {};
    return {
      country: result.country?.names?.en || result.registered_country?.names?.en || null,
      region: result.subdivisions?.[0]?.names?.en || null,
      city: result.city?.names?.en || null,
      latitude: Number.isFinite(location.latitude) ? location.latitude : null,
      longitude: Number.isFinite(location.longitude) ? location.longitude : null,
      accuracyRadiusKm: Number.isFinite(location.accuracy_radius) ? location.accuracy_radius : null,
      isp: result.traits?.isp || result.traits?.organization || null,
      timeZone: location.time_zone || null,
      source: 'ip-approximate',
    };
  }

  return { initialize, lookup };
}

module.exports = { createGeoIpService };
