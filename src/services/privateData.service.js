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
    try {
      const decipher = createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(encryptedIp.iv, 'base64'));
      decipher.setAuthTag(Buffer.from(encryptedIp.tag, 'base64'));
      return Buffer.concat([
        decipher.update(Buffer.from(encryptedIp.value, 'base64')),
        decipher.final(),
      ]).toString('utf8');
    } catch {
      const error = new Error('Stored IP data could not be decrypted with the configured encryption key.');
      error.code = 'IP_DECRYPTION_FAILED';
      throw error;
    }
  }

  function normalizeIp(ipAddress) {
    if (typeof ipAddress !== 'string') return '';
    const normalized = ipAddress.toLowerCase().startsWith('::ffff:') ? ipAddress.slice(7) : ipAddress;
    return net.isIP(normalized) ? normalized : '';
  }

  function isPublicIp(ipAddress) {
    const normalized = normalizeIp(ipAddress);
    if (!normalized) return false;

    if (net.isIPv4(normalized)) {
      const [first, second, third] = normalized.split('.').map(Number);
      return first !== 0
        && first !== 10
        && first !== 127
        && first < 224
        && !(first === 100 && second >= 64 && second <= 127)
        && !(first === 169 && second === 254)
        && !(first === 172 && second >= 16 && second <= 31)
        && !(first === 192 && second === 168)
        && !(first === 192 && second === 0)
        && !(first === 192 && second === 88 && third === 99)
        && !(first === 198 && (second === 18 || second === 19))
        && !(first === 198 && second === 51 && third === 100)
        && !(first === 203 && second === 0 && third === 113);
    }

    const [firstHextet, secondHextet] = normalized.split(':')
      .map((hextet) => Number.parseInt(hextet || '0', 16));
    return firstHextet >= 0x2000
      && firstHextet <= 0x3fff
      && !normalized.toLowerCase().startsWith('2001:db8:')
      && !(firstHextet === 0x2001
        && (secondHextet <= 0x01ff || [0x0002, 0x0010, 0x0020].includes(secondHextet)));
  }

  return { encryptIp, decryptIp, hashIp, normalizeIp, isPublicIp };
}

module.exports = { createPrivateDataService };
