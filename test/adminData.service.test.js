const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createAdminDataService } = require('../src/services/adminData.service');
const { createPrivateDataService } = require('../src/services/privateData.service');

function cursor(items) {
  return {
    project() { return this; },
    sort() { return this; },
    skip() { return this; },
    limit() { return this; },
    async toArray() { return items; },
  };
}

test('IP map resolves encrypted session history and connection totals by exact IP hash', async () => {
  const encryptionKey = Buffer.alloc(32, 4);
  const privateData = createPrivateDataService(encryptionKey);
  const ipAddress = '2001:db8::7';
  const encryptedIp = privateData.encryptIp(ipAddress);
  const user = {
    userId: 'guest-map',
    displayName: null,
    encryptedIp,
    totalConversations: 4,
    totalConversationDurationMs: 35_000,
  };
  const session = {
    sessionId: 'session-map',
    userId: user.userId,
    encryptedIp,
    ipVersion: 6,
    connectedAt: new Date('2027-01-01T10:00:00.000Z'),
    lastSeenAt: new Date('2027-01-01T10:05:00.000Z'),
    ipLocation: {
      latitude: 37.5,
      longitude: -122.4,
      accuracyRadiusKm: 25,
      city: 'Example City',
      region: 'Example Region',
      country: 'Example Country',
      isp: 'Example ISP',
      timeZone: 'Etc/UTC',
    },
  };
  const database = {
    collection(name) {
      if (name === 'users') {
        return {
          find(filter) {
            return cursor(filter.ipHash ? [user] : [user]);
          },
        };
      }
      if (name === 'user_sessions') return { find: () => cursor([session]) };
      if (name === 'user_locations') return { find: () => cursor([]) };
      if (name === 'strangers') {
        return { countDocuments: async () => 6 };
      }
      throw new Error(`Unexpected collection: ${name}`);
    },
  };
  const adminData = createAdminDataService({
    database: { getDatabase: async () => database, configured: true },
    privateData,
    tracking: {
      configured: true,
      getLiveStats: () => ({
        currentlyActiveUsers: 0,
        totalOnlineStrangers: 0,
        activeVideoChats: 0,
      }),
      decryptIp: (value) => privateData.decryptIp(value),
    },
    config: { trackingConfigured: true, adminAuthConfigured: true },
  });

  const result = await adminData.listLocations({ ip: ipAddress, page: 1, limit: 20 });
  assert.equal(result.total, 1);
  assert.equal(result.items[0].ipAddress, ipAddress);
  assert.equal(result.items[0].ipVersion, 6);
  assert.equal(result.items[0].city, 'Example City');
  assert.equal(result.items[0].isp, 'Example ISP');
  assert.equal(result.items[0].ipConnectionCount, 6);
  assert.deepEqual(result.items[0].coordinates.coordinates, [-122.4, 37.5]);
});
