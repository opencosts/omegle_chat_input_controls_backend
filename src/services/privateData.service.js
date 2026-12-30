const { createCipheriv, createDecipheriv, createHmac, randomBytes } = require('node:crypto');
const net = require('node:net');

function createPrivateDataService(encryptionKey) {
  function hashIp(ipAddress) {
    if (!encryptionKey) return null;
    return createHmac('sha256', encryptionKey).update(ipAddress).digest('hex');
  }

  function encryptIp(ipAddress) {
    if (!encryptionKey) return null;
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
    const encrypted = Buffer.concat([cipher.update(ipAddress, 'utf8'), cipher.final()]);
    return {
      iv: iv.toString('base64'),
      value: encrypted.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      hash: hashIp(ipAddress),
    };
  }

  function decryptIp(encryptedIp) {
    if (!encryptionKey || !encryptedIp?.iv || !encryptedIp?.value || !encryptedIp?.tag) return null;
    const decipher = createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(encryptedIp.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(encryptedIp.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(encryptedIp.value, 'base64')),
      decipher.final(),
    ]).toString('utf8');
  }

  function normalizeIp(ipAddress) {
    if (typeof ipAddress !== 'string') return '';
    const normalized = ipAddress.startsWith('::ffff:') ? ipAddress.slice(7) : ipAddress;
    return net.isIP(normalized) ? normalized : '';
  }

  return { encryptIp, decryptIp, hashIp, normalizeIp };
}

module.exports = { createPrivateDataService };
