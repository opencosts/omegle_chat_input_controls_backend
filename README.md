# Stranger Chat Backend

Node.js backend for anonymous random matching, live text chat, and WebRTC
signaling used by the Stranger Chat React application. All matchmaking,
presence, and socket rate-limit state is held in process memory; Redis is not
required.

## Requirements

- Node.js 20 or newer
- npm

## Run locally

1. Run `npm install`.
2. Copy `.env.example` to `.env` and replace `JWT_SECRET` with a private,
   randomly generated value of at least 32 characters.
3. Run `npm run dev`.
4. Start the React app with `npm run dev` from the frontend directory.

The API listens on `http://localhost:3001` by default. The frontend's
`.env.example` sets the HTTP API and Socket.IO URLs to this address.

## Database

The provider is selected with `DATABASE_TYPE` (`mysql` or `mongodb`; `mongo` is
also accepted); it defaults to `mysql`. Set `MYSQL_URL` to a connection URL such as
`mysql://user:password@localhost:3306/stranger_chat`. The database itself must
already exist. On startup, the backend creates its tables automatically.

The MySQL provider stores the existing records as JSON documents in separate
MySQL tables, preserving the current consent, tracking, and admin behavior.
Changing `DATABASE_TYPE` selects a provider; it does not copy data between
databases. To use MongoDB, set `DATABASE_TYPE=mongodb`, `MONGODB_URI`, and
`MONGODB_DATABASE`.

Development may run without a database; in production, guest sockets are
refused if security IP history cannot be persisted or the direct peer address
is not globally routable. A configured database requires `IP_ENCRYPTION_KEY`;
keep this stable across restarts so stored IPs remain decryptable. Set
`SECURITY_IP_RETENTION_DAYS` to a value from
1 to 90 (default 90). The backend stores only globally routable addresses. Forwarded headers are
ignored unless the direct peer matches an exact address in `TRUSTED_PROXY_IPS`
(default: loopback only). If the API is reachable only through Hostinger CDN,
set `TRUSTED_PROXY_HOPS=1`: the backend uses only the final `X-Forwarded-For`
address and requires it to match `X-Real-IP`, ignoring earlier forwarded hops.
Only enable this when direct origin access is blocked; otherwise clients may
forge forwarded headers. Admins sign in with a username and password stored in the
separate `admin_users` collection/table; passwords are bcrypt-hashed and admin
sessions use secure HTTP-only cookies. Production cookies are partitioned for
cross-site frontend/API deployments; for broader browser compatibility, serve
the API from the frontend's site or proxy API requests through the same origin.
IP geolocation uses a local MaxMind
GeoLite2-City database configured with `GEOIP_DB_PATH`; IPs are not sent to an
external geolocation provider.

### Stranger analytics and privacy

The `security_ip_history` collection/table stores one encrypted network-IP
record per guest socket session, with its guest ID, session ID, IP version,
connection/last-seen timestamps, approximate GeoIP metadata, and expiry. IPs
use AES-GCM encryption at rest and a keyed hash for exact lookup. MongoDB and
MySQL create session, visitor/date, IP-hash/date, and retention indexes during
startup. Optional profile/session tables remain controlled by Privacy Controls.
The MySQL provider adds and backfills missing columns and indexes in an
existing `chat_security_ip_history` table at startup. No manual migration is
required.

Security IP history is stored separately from optional analytics for
security, abuse prevention, and session management. Each encrypted IP record
is associated with its guest and socket session, includes connection and last
seen timestamps, and expires within the configured maximum of 90 days. Turning
optional tracking off does not delete security IP records. Optional profile,
conversation, and relationship analytics are recorded only after the guest
opts in through Privacy Controls; revoking consent deletes those analytics
records. Identifiable analytics defaults to 30 days and conversation metadata
to 90 days. Set `IDENTIFIABLE_RETENTION_DAYS` and
`CONVERSATION_RETENTION_DAYS` (1–3650 days) to change these periods. Messages,
audio, video, device fingerprints, and browser geolocation are not collected.

The chat client sends an authenticated Socket.IO heartbeat every 20 seconds.
Live presence expires after 60 seconds without a heartbeat and is maintained
in memory for all valid guest sessions; optional analytics heartbeat/profile
data are persisted only for opted-in guests, while security IP last-seen times
are updated separately. The `/admin` Socket.IO namespace requires a
two-minute admin-only token issued by `GET /api/v1/admin/dashboard/socket-token`;
`GET /api/v1/admin/dashboard/live` supplies initial live counts, and the Socket.IO
namespace pushes refreshed totals to authenticated admins every 10 seconds. Admin
HTTP reads and dashboard stream lifecycle events are audited.

The admin **Strangers list** is available at `/admin/strangers`. Its filters
cover ID/IP search, approximate country/city, activity status, date range,
minimum conversation count, sorting, and pagination. Selecting a stranger
shows both directions of their retained connection history. Clicking an IP
opens the IP-filtered approximate map, with city/region/country and network
provider where available. The IP is kept out of the page URL and sent to the
admin API in the body of `POST /api/v1/admin/locations/lookup`. Map location is
never an exact home or physical address. GeoIP fields require the local database
configured by `GEOIP_DB_PATH`.

## Open on a phone

1. Connect the phone and development computer to the same Wi-Fi network.
2. Start the backend with `npm run dev`.
3. Start the frontend with `npm run dev` from the React app directory. Vite
   listens on `0.0.0.0:5173` and proxies the API and Socket.IO to the backend.
4. On Windows, run `ipconfig` and find the computer's Wi-Fi IPv4 address.
   Open `http://<computer-ip>:5173` on the phone (for example,
   `http://192.168.1.24:5173`).
5. If prompted, allow Node.js through Windows Defender Firewall on private
   networks. The Vite frontend port 5173 must be reachable from the phone.

The page and text chat work over local Wi-Fi. Mobile browsers require a secure
HTTPS context before granting camera and microphone access; use HTTPS to test
video. To use separate HTTPS tunnels, set `VITE_DIRECT_API=true` and configure
`VITE_API_BASE_URL` and `VITE_SOCKET_URL` to the backend's reachable HTTPS
origin. The frontend adds `/api` to `VITE_API_BASE_URL` for HTTP requests. Set
`CLIENT_ORIGINS` on the backend deployment to include the exact frontend
origin (for example, `https://omeglefriends.com`), then redeploy the frontend
and restart the backend.

## HTTP API

- `GET /api/health` and `GET /api/health/live` report liveness.
- `GET /api/health/ready` reports whether the in-process service is ready.
- `POST /api/v1/sessions/guest` creates a short-lived anonymous JWT session.
- `GET /api/v1/config` returns STUN and configured TURN servers; requires
  `Authorization: Bearer <token>`.

Responses use `{ success, message, data, meta }` on success. Errors return
`{ success: false, message, error: { code } }`.

## Socket.IO events

Clients authenticate in the Socket.IO handshake with `auth: { token }`.

- Client → server: `match:start`, `match:next`, `match:cancel`
- Server → client: `match:waiting`, `match:found`, `match:ended`
- Server → client: `presence:count` with the live guest-session count
- Client → server: `chat:send` with `{ text }`
- Server → client: `chat:message` with `{ id, text, sentAt }`
- Client → server: `chat:typing` with `{ roomId, isTyping }`
- Server → matched peer: `chat:typing` with the same room-scoped state
- Client → server: `media:state` with `{ roomId, cameraEnabled }`
- Server → matched peer: `media:state` with the same room-scoped camera state
- Client/server relay: `webrtc:offer`, `webrtc:answer`,
  `webrtc:ice-candidate`
- Server → client: `server:error`

Matchmaking and guest presence are held in memory and work only inside one
backend process. Matches and waiting users are cleared when the server restarts;
multiple backend instances will not share users or matches. Messages and
signaling are relayed only to the currently matched peer; chat history is not
persisted. WebRTC media flows peer-to-peer. Production deployments should
configure `TURN_URLS` and `TURN_SHARED_SECRET` for clients behind restrictive
NATs.

## Tests

Run `npm test`. Tests use the same in-memory matchmaking implementation as the
server and require no external services.
