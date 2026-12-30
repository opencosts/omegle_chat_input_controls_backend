const { createHmac } = require('node:crypto');

function createIceConfigService(config) {
  function getIceServers(guestId, now = Date.now()) {
    const iceServers = [
      { urls: ['stun:stun.l.google.com:19302'] },
    ];

    if (config.turnUrls.length > 0) {
      const expiresAt = Math.floor(now / 1000) + 60 * 60;
      const username = `${expiresAt}:${guestId}`;
      const credential = createHmac('sha1', config.turnSharedSecret)
        .update(username)
        .digest('base64');

      iceServers.push({
        urls: config.turnUrls,
        username,
        credential,
      });
    }

    return iceServers;
  }

  return { getIceServers };
}

module.exports = { createIceConfigService };
