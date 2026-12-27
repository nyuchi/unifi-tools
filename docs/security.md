# Security and threat model

## Safe defaults

- Every service binds `127.0.0.1`. The MCP server and the dashboard **refuse to start** on any other address unless authentication is configured (the dashboard also accepts the explicit `DASHBOARD_LAN_ONLY=true`, which keeps its Host and private-peer guards).
- Read-only by default. A write runs only if: the caller's tier allows it (restart, power-cycle, guest access: write; firewall and intrusion prevention: admin), `UNIFI_WRITES_ENABLED=true`, the call has `confirm: true` (a `dry_run: true` preview needs neither), the per-caller write rate limit allows it, and the audit log accepts the entry.
- Firewall changes only touch policies named `bind: ...` (or `mon: ...` from `unifi-ops monitoring`); system-defined and derived policies are never changed. Zones are resolved through the network that owns an address, and two zones with one name stop the operation.
- The intrusion-prevention allow list takes one IPv4 address per change, never a range. The rest of its settings section is sent back unchanged and the result is read back. An address on it is no longer checked for any device, so treat an addition like opening a port.
- An allowed signature is always for one address, never for every device, and is changed and read back the same way. `firewall_zone_access_add` opens one internal zone to one private address: that device then reaches everything there, so keep it for a computer you administer from.
- The API key is a file (`UNIFI_API_KEY_FILE`, a container or systemd secret), re-read on every request, sent only as the `X-API-KEY` header, never logged or printed, and redirects are never followed. The file may hold several keys, one per line; each request carries only the key that sees the console asked for. Plain `http://` upstreams are refused except on loopback.

## Authentication modes (same tiers in each)

| Mode                 | Set                                                      | Notes                                                                                                                                                                                                                                                       |
| -------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Static bearer tokens | `MCP_BEARER_TOKENS_FILE`, `DASHBOARD_BEARER_TOKENS_FILE` | SHA-256 hashes with a tier each, constant-time compare. For LAN and home use. Use TLS if the link leaves your machine. The dashboard's browser login for this mode (secure cookie, CSRF, rate limit) is phase 2; today it takes the `Authorization` header. |
| Cloudflare Access    | `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`                       | RS256 JWT, issuer and audience bound, JWKS cached. Works with Claude custom connectors (OAuth).                                                                                                                                                             |
| Generic OIDC         | `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL`          | RS256 or ES256; `none` and HS* are refused. Same URL rules.                                                                                                                                                                                                 |

Tiers: everyone verified may read.

- **Cloudflare Access**: `UNIFI_WRITE_EMAILS` and `UNIFI_ADMIN_EMAILS` grant write and admin by the `email` claim (Access asserts it through your policy).
- **Generic OIDC (preferred mapping: subject)**: `UNIFI_WRITE_SUBS` and `UNIFI_ADMIN_SUBS` grant tiers by the stable `sub` of the configured issuer. An email grants a tier only when the token also says `email_verified: true`; a missing or false claim leaves the caller at read, because some providers let users set an unverified email or serve several tenants. Emails are trimmed and lower-cased; blank emails never match.
- **Bearer tokens**: the tier comes with the token in the token file. All issuer, JWKS and upstream URLs are parsed, not prefix-matched: https only (http only for an exact loopback host), no userinfo, query, fragment or trailing-dot host.

## Threat model

| Threat                                                                | Mitigation                                                                                                                                                                                                                          |
| --------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A panic on a malformed API answer                                     | no `panic = abort`; every handler runs under a catch-panic layer (a 500, not a crash); the poller runs each tick in its own task; parsers parse rather than slice, and `crates/unifi-ops/tests/hostile.rs` feeds them hostile input |
| An identity provider that lets users claim another person's email     | OIDC tiers need `email_verified: true` or a configured subject                                                                                                                                                                      |
| A tool or prompt injection tricks the model into changing the network | writes off by default; per-call `confirm`; tiers; audit log; the skills teach dry run first                                                                                                                                         |
| Key theft                                                             | key only in a secret file; never in output; read-only container root, no capabilities; rotate at unifi.ui.com if exposed                                                                                                            |
| Exposed port                                                          | loopback default; refuse to start off-loopback without auth                                                                                                                                                                         |
| DNS rebinding against the dashboard                                   | Host allowlist and private-peer check on every route                                                                                                                                                                                |
| Wrong firewall zone (duplicate names)                                 | zone from the owning network; duplicate names refuse                                                                                                                                                                                |
| Rate-limit exhaustion of the console (about 100 requests/min)         | per-console limiter at 90/min, caches, bounded pages                                                                                                                                                                                |

Out of scope: the security of the UniFi console itself, and a compromised host running the containers.

Report vulnerabilities privately: see [SECURITY.md](../SECURITY.md).

## Browser sign-in limits (bearer mode)

One design, final. Sign-in is `POST /login` with the token in the body.

1. **Client key.** The peer IP (IPv6 grouped by /64, since one subscriber owns a whole /64), or, only when `DASHBOARD_TRUSTED_PROXIES` and `DASHBOARD_CLIENT_IP_HEADER` are both set and the peer is a listed proxy, the strictly parsed address from that header (last `x-forwarded-for` entry). A header from any other peer is ignored.
2. **One in flight.** Each client has at most one sign-in running. Concurrent extras are refused with 429 before the token is looked at, so parallel guesses cannot beat the limits below.
3. **Per-client budget, counted before evaluation.** Every admitted attempt, right or wrong, is recorded in the client's 60 s sliding window: 20 per client. Past it the answer is the same 429 page (with `Retry-After: 60`) whatever the token is, and the token is never evaluated, so the limiter tells an attacker nothing. Only the client's own history can cause a refusal.
4. **Delay on failure, with a global budget that only adds delay.** A failed attempt is answered only after a delay that is never zero: `DASHBOARD_LOGIN_DELAY_MS` (default 500 ms) doubling with each consecutive failure, capped at 8 s, served while the client still holds its in-flight slot. A success clears the client's failure count. Failed attempts from all clients are also counted (300 per minute); past that, clients that are failing wait the maximum delay. The global budget never refuses anyone, and a client with a clean history is never touched by it.
5. **Bounded memory.** Each client record carries its last activity. Records idle for 15 minutes are dropped, failure counts included. At most 1024 clients are tracked; past that the least recently active idle record is evicted. A record with an attempt running is never evicted; if every slot is a running attempt, a new attempt runs untracked (nothing is allocated) and its failures take the maximum delay.
6. **Entropy.** `bundu_static_tokens::generate` makes 256-bit tokens (64 hex characters). `TokenStore` keeps only hashes, so it cannot inspect a token at load; instead `authenticate` never accepts a presented token shorter than 43 characters (under 32 bytes of entropy), even if its hash is in the store. At 256 bits, guessing is infeasible at any rate these limits allow.

Why nothing refuses on a global or table-full condition: a limiter that refuses clients because of other people's traffic is itself a lockout. Anyone with many addresses could trip a global ceiling and then refuse every real user who had mistyped once, or fill the client table and starve new users. So the only refusals are the two that depend on the client's own history (one in flight, 20 attempts per minute). Everything else, global failure volume and a full table alike, only makes failing attempts wait longer. Residual tradeoff, stated plainly: a spray from more than 1024 addresses can evict a failing client's record and reset its delay. That weakens the slowdown for that client but opens no lockout, and guessing a 256-bit token stays infeasible either way.

Why a valid token inside the budget always works: it is admitted whenever no other attempt from the same client is running and that client's own budget is not spent, it is evaluated normally, and success carries no delay. A normal user makes a handful of attempts a minute, far under 20.

Trade-offs, stated plainly. The budget is per client, so a shared address (a proxy without the trusted-header setting) shares one budget: set the trusted-proxy pair to key by real client. An attacker who controls many addresses can still make failing clients wait up to 8 s each; that costs the attacker nothing to cause and costs real users only if they are failing too. Sessions already issued keep working throughout. The in-memory state is per process.
