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
  const earlierSecuritySession = {
    ...session,
    sessionId: 'session-map-earlier',
    connectedAt: new Date('2027-01-01T09:00:00.000Z'),
    lastSeenAt: new Date('2027-01-01T09:05:00.000Z'),
  };
  const database = {
    collection(name) {
      if (name === 'users') {
        return {
          find(filter) {
            return cursor(filter.ipHash ? [] : [user]);
          },
        };
      }
      if (name === 'user_sessions') return { find: () => cursor([session]) };
      if (name === 'security_ip_history') return { find: () => cursor([session, earlierSecuritySession]) };
      if (name === 'user_locations') return { find: () => cursor([]) };
      throw new Error(`Unexpected collection: ${name}`);
    },
  };
  const adminData = createAdminDataService({
    database: { getDatabase: async () => database, configured: true },
    privateData,
    tracking: {
      configured: false,
      getLiveStats: () => ({
        currentlyActiveUsers: 0,
        totalOnlineStrangers: 0,
        activeVideoChats: 0,
      }),
      decryptIp: (value) => privateData.decryptIp(value),
    },
    config: {
      trackingConfigured: false,
      securityIpLoggingConfigured: true,
      adminAuthConfigured: true,
    },
  });

  const result = await adminData.listLocations({ ip: ipAddress, page: 1, limit: 20 });
  assert.equal(result.total, 1);
  assert.equal(result.items[0].ipAddress, ipAddress);
  assert.equal(result.items[0].ipVersion, 6);
  assert.equal(result.items[0].city, 'Example City');
  assert.equal(result.items[0].isp, 'Example ISP');
  assert.equal(result.items[0].ipConnectionCount, 2);
  assert.deepEqual(result.items[0].coordinates.coordinates, [-122.4, 37.5]);
});

test('location map includes security IP history without optional analytics consent', async () => {
  const encryptionKey = Buffer.alloc(32, 8);
  const privateData = createPrivateDataService(encryptionKey);
  const encryptedIp = privateData.encryptIp('8.8.8.8');
  const latestSeenAt = new Date(Date.now() - 1000);
  const securitySessions = [
    {
      sessionId: 'security-session-new',
      userId: 'guest-without-analytics',
      encryptedIp,
      ipVersion: 4,
      connectedAt: new Date(latestSeenAt.getTime() - 5 * 60 * 1000),
      lastSeenAt: latestSeenAt,
      expiresAt: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000),
      ipLocation: {
        latitude: 37.5,
        longitude: -122.4,
        accuracyRadiusKm: 25,
        city: 'Example City',
        country: 'Example Country',
      },
    },
    {
      sessionId: 'security-session-old',
      userId: 'guest-without-analytics',
      encryptedIp,
      ipVersion: 4,
      connectedAt: new Date(latestSeenAt.getTime() - 65 * 60 * 1000),
      lastSeenAt: new Date(latestSeenAt.getTime() - 60 * 60 * 1000),
      expiresAt: new Date(Date.now() + 89 * 24 * 60 * 60 * 1000),
      ipLocation: null,
    },
  ];
  const database = {
    collection(name) {
      if (name === 'security_ip_history') return { find: () => cursor(securitySessions) };
      if (name === 'user_locations') return { find: () => cursor([]) };
      if (name === 'users') return { find: () => cursor([]) };
      throw new Error(`Unexpected collection: ${name}`);
    },
  };
  const adminData = createAdminDataService({
    database: { getDatabase: async () => database, configured: true },
    privateData,
    tracking: {
      configured: false,
      getLiveStats: () => ({
        currentlyActiveUsers: 0,
        totalOnlineStrangers: 0,
        activeVideoChats: 0,
      }),
      decryptIp: (value) => privateData.decryptIp(value),
    },
    config: {
      trackingConfigured: false,
      securityIpLoggingConfigured: true,
      adminAuthConfigured: true,
    },
  });

  const result = await adminData.listLocations({ page: 1, limit: 20 });
  assert.equal(result.total, 1);
  assert.equal(result.items[0].ipAddress, '8.8.8.8');
  assert.equal(result.items[0].ipConnectionCount, 2);
  assert.equal(result.items[0].city, 'Example City');
  assert.equal(result.items[0].lastSeenAt, latestSeenAt);
  assert.deepEqual(result.items[0].coordinates.coordinates, [-122.4, 37.5]);
});
