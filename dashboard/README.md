# Dashboard

An Axum server. **Phase 1 (this skeleton)**: configuration, the Host allowlist and private-peer guard (ported from the old Astro middleware), authentication (bearer tokens, Cloudflare Access or OIDC; loopback-only unless authentication is set), `/healthz`, the JSON API and an index page. **Phase 2** fills in the pages.

## JSON API (live)

| Route                                | Payload                                                                                                                                                                                                 |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/status`                    | `{ok, baseUrl, latencyMs, siteCount}` or `{ok:false, error}` (always 200)                                                                                                                               |
| `GET /api/overview`                  | sites, consoles, devices, clients, networks/WLANs/port forwards, live device stats, port profiles, firewall zones and policies, TCP probes; cached 8 s; extras are `null` when the console bridge fails |
| `GET /api/history?range=6h\|24h\|7d` | `{ok, range, bucketMin, count, buckets[], services[]}`; without `range`, `?ticks=N` raw ticks (max 2016)                                                                                                |
| `GET /api/threats`                   | the 14-day security-event summary (counts, per-day series in Asia/Singapore days, grouped rows, newest 25); cached 60 s                                                                                 |

Bucket fields (`unifi-history::Bucket`): `t, n, wan, lat, latMax, on, tot, cl, wifi, wired, rx, tx, cpu, dev{mac: fraction}`. The history store is `DATA_DIR/history-YYYY-MM-DD.jsonl[.gz]`, written by the poller.

## Pages (phase 2)

Server-rendered by the binary: no script, no external asset, no Node. Mzizi Roots components (`card`, `badge`, `alert`, `progress`, `chart`, `separator`) carry the structure; the stylesheet is generated from `mzizi-tokens` roles for light and dark (`/assets/dashboard.css`, content-hashed). Icons are round (a circle with round-capped strokes). Charts are inline SVG with a text summary, so the numbers are readable without the picture.

- `/` Overview — home network: connection and latency, devices online, clients, 24-hour threats, gateway load and internet rate, networks, watched hosts
- `/devices` Devices — status and load: every device of the console with state, firmware, uptime, processor and memory
- `/clients` Clients — wired and wireless: filter links for wireless and wired
- `/threats` Threats — last 14 days: counts, per-day bars, severity chips, grouped events (times in SGT)
- `/history` History — uptime and traffic: six charts for 6 hours, 24 hours or 7 days, and the watched services
- `/firewall` Firewall bindings — read-only view: `bind:` and `mon:` policies, zones, other policies; nothing can be changed here

Every page takes `?site=<site id>`: the switcher lists every site the key can see and each page, link and API call keeps the choice. An unknown or malformed id is shown as a message, never guessed.

### Sign-in in bearer-token mode

A browser without a session goes to `/login`. The form posts the token in the body (never in the address) with a double-submit CSRF cookie; the server checks the `Origin`, slows failed attempts (see below), and sets a random 256-bit session id in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` behind `X-Forwarded-Proto: https` or with `DASHBOARD_COOKIE_SECURE=true`). Only the SHA-256 of the session id is kept in memory; sessions last eight hours. Sign-in is rate limited as described in `docs/security.md` (one attempt in flight per client, a sliding-window budget counted before the token is evaluated, and a delay on failures that grows with each consecutive one; `DASHBOARD_LOGIN_DELAY_MS` sets the first delay). The client address is the peer address, unless `DASHBOARD_TRUSTED_PROXIES` (exact IPs) and `DASHBOARD_CLIENT_IP_HEADER` are both set: then the header (last `x-forwarded-for` entry, strictly parsed) is believed only from those peers. Sign-out is a POST with the session's CSRF token. Scripts keep sending `Authorization: Bearer`. The JSON API answers 401 without either. Access and OIDC modes need none of this: the identity provider signs the user in.

Nothing logs a token or a cookie; the login form struct has no `Debug`.

### Headers

Every response carries a Content-Security-Policy of `default-src 'none'` with styles from this origin (plus inline style attributes, which the Mzizi progress bar needs), `frame-ancestors 'none'`, `form-action 'self'`, `nosniff`, `no-referrer` and `no-store` (the stylesheet is cacheable).

### Bundu floor

Hit regions are 45 px on touch and under 64 rem, 24 px on a desktop (fine pointer, 64 rem and up, no coarse pointer anywhere); inset 14 px, control gap 9 px, label gap 7 px, item gap 14 px, 1.5 body leading; titles are `Page — qualifier` with no repeated word. `tests/ui.rs` holds these, plus an APCA check of every text and status pair in both themes. Screenshots from the mock-backed preview (`cargo run -p unifi-dashboard --example preview`) are in `docs/screenshots/`.

### Not here

The richer Mzizi components (`mzizi-brand`, `mzizi-ui`, `mzizi-shell`) need Dioxus and are not used; `mzizi-css` is unpublished. A rendered Mzizi reference page does not exist for these (the Roots components are unstyled), so the look was checked against the token and floor values, not a screenshot.
