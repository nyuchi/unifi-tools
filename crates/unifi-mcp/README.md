# UniFi MCP

A remote [MCP](https://modelcontextprotocol.io) server, in Rust, for UniFi consoles through the **cloud Site Manager API** (`https://api.ui.com`, one API key, many consoles and sites). Streamable HTTP, stateless JSON, built on the official `rmcp` SDK. It is a port of the TypeScript stdio server and the `bind.mjs` / `baseline-policies.mjs` scripts.

- Endpoint: `https://unifi-mcp.example.com/mcp` (also `/.well-known/oauth-protected-resource`, `/about`, `/healthz`).
- Authentication: **Cloudflare Access** (Managed OAuth). The origin verifies the Access JWT itself.
- Authorization: three cumulative tiers, `read < write < admin`, decided on the server from the token's `email`.
- Status: tested against a fake UniFi (two consoles with two sites each). **No live call has been made**; the current key is rejected (HTTP 401) and must be rotated first.

## Tools (2, or 3 with changes switched on)

| Tool               | Tier  | What                                                                                                                              |
| ------------------ | ----- | --------------------------------------------------------------------------------------------------------------------------------- |
| `unifi_execute`    | read  | run one read operation; it can change nothing                                                                                     |
| `unifi_show_panel` | read  | a visual panel: threats, devices or connected clients                                                                             |
| `unifi_change`     | write | run one of ten changes; listed only with `UNIFI_WRITES_ENABLED=true` (firewall and intrusion prevention need the admin tier) |

`unifi_execute` and `unifi_change` both take `{"operation": NAME, "arguments": {...}}`. They are two tools so that allowing the first in a client never allows a change.

| Operation of `unifi_execute` | What                                                                     |
| ---------------------------- | ------------------------------------------------------------------------ |
| `help`                       | every operation; with `{"operation": NAME}`, its arguments in full       |
| `status`                     | connectivity, key check, counts of consoles, sites, devices              |
| `hosts`, `sites`             | every console the key sees, and every site with its `host_id`            |
| `devices`                    | devices across all consoles (or `host_id`), paged                        |
| `clients`                    | connected clients of one site, paged                                     |
| `networks`                   | networks/VLANs, SSIDs (never passphrases), port forwards                 |
| `firewall_policies`          | policies with zones and order; `bindings_only`, paged                    |
| `firewall_zones`             | zones and their networks                                                 |
| `dhcp`                       | DHCP scopes and fixed-IP reservations                                    |
| `threats`                    | intrusion events: rule, severity, action, source, paged                  |
| `read_path`                  | any other path of the console's Network application, as UniFi answers it |

| Operation of `unifi_change` | Tier  | What                                      |
| --------------------------- | ----- | ----------------------------------------- |
| `restart_device`            | write | restart a device by MAC                   |
| `power_cycle_port`          | write | power-cycle one PoE port                  |
| `guest_access`              | write | authorize or revoke guest access          |
| `firewall_binding_add`      | admin | create one `bind: <label>` ALLOW policy   |
| `firewall_zone_access_add`  | admin | let one device reach everything in a zone |
| `firewall_binding_remove`   | admin | delete the `bind: <label>` policy         |
| `allow_list_add`            | admin | stop intrusion prevention for one address |
| `allow_list_remove`         | admin | check that address again                  |
| `signature_allow_add`       | admin | exempt one device from one signature      |
| `signature_allow_remove`    | admin | let that signature check it again         |

All tools declare `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, a title and an `outputSchema`; results are bounded (lists take `limit` up to 200 and `offset`; a result over 90 KB is refused). Field names are snake_case (`product_line`, `connected_at`). An argument an operation does not have is an error, never ignored.

The earlier tool names (`unifi_api_status`, `unifi_list_devices`, `unifi_restart_device`, ...) are no longer listed. A call to one still runs the operation that took its place, through the same gates, so a client that remembers the old list keeps working. The transcripts in `docs/inspector/` were recorded with those names.

### Any path: `read_path`

`{"path": "api/s/{site}/stat/health"}`. The server puts the site in; `help` with `{"operation": "read_path"}` lists useful paths. What it may ask is decided in `crates/unifi-client/src/raw.rs` and tested there:

- **One place.** Only the resolved console, only its Network application, and only three families: `integration/v1/...` (documented by Ubiquiti), and `api/s/{site}/...` and `v2/api/site/{site}/...`, which the console's own pages use and which can differ between versions. Users reported in November 2026 that `api.ui.com` answers 403 for the last two; with `UNIFI_LOCAL` the console itself is asked. No full URL, `..`, percent-encoding or other application. Redirects are not followed.
- **Read only.** The request is a `GET`; there is no way to name a method. Under `api/s/{site}` only `stat`, `rest`, `list`, `get`, `cnt` and `self` can be asked, never `cmd`. A body is accepted only for a fixed list of searches that UniFi takes as `POST` (traffic flows, the system log, `stat/report` and the like).
- **No secrets.** Values of fields whose name says key, password, passphrase, secret, token, community or voucher code, and every `x_` field, come back as `[hidden]`. So do values that look like one whatever the field is called: private keys and certificates, also as base64 or hex, tokens, password hashes, URLs with a password, and long random text outside ids, checksums and public keys (`crates/unifi-client/src/redact.rs`). In `read_path` this happens before `fields` and `find`, so a search cannot confirm one; every other operation and the panels get the same check. A short secret typed into a free-text note is not recognised.
- **Short.** `fields` keeps only the named fields (`port_table.poe_power` goes into lists), `find` keeps rows with a text, `limit` and `offset` page. An answer stops at about 40 KB and says how to go on.

### Panels (MCP Apps)

`unifi_show_panel` (`panel`: `threats`, `devices` or `clients`) is drawn inside the conversation by clients that support the [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview) extension. Every other client gets the same answer in words, with the summary as structured data.

- It stays a tool of its own, because a client draws a panel only for a tool that names its page. `unifi_execute` stays plain, so a lookup or a repeated check never puts a panel in the way.
- The markup is rendered here, in Rust, from Mzizi components and tokens (`src/panels/`), and travels in the result's `_meta`, which is not meant for the model. Names from the network are escaped by the renderer.
- The page, `ui://unifi/panel.html`, loads nothing from outside, stores nothing and holds no network data. Its only script, `src/panels/bridge.js`, is the MCP Apps handshake.
- Some hosts drop `_meta`. The page then asks the tool once more, and failing that shows the answer in words.
- To look at the panels with made-up data: `cargo run -p unifi-mcp --example panel_preview` (it writes to `target/panels`).

### Consoles and sites

Reads take optional `host_id` and `site_id`. With exactly one console (or one site on it) it is used; otherwise `UNIFI_DEFAULT_HOST_ID` / `UNIFI_DEFAULT_SITE_ID` apply if set and valid; otherwise the call fails with the list of choices. There is never a silent `data[0]`. **Changes require `host_id` and `site_id` in the call; no default applies**, and both must exist on the key.

### Write rules

A write runs only if all of these hold: the caller's tier (restart, power-cycle, guest: write; firewall and intrusion prevention: admin), `UNIFI_WRITES_ENABLED=true`, `confirm: true`, the per-caller write rate limit, and the audit log accepting the entry (when `UNIFI_AUDIT_FILE` is set, an unwritable file blocks the write). `dry_run: true` previews and changes nothing; it works with the writes switch off and does not need `confirm` (`unifi_change` is then not listed, but answers). Refusals name what is missing, for example `needs the unifi:write permission (your email must be in UNIFI_WRITE_EMAILS ...)`.

Firewall changes only ever touch policies whose name starts with `bind:`. `add` creates a one-way ALLOW with return traffic between two **private** addresses in different zones for 1 to 16 ports, resolving each zone through the network that owns the address (never by zone name; duplicate zone names are refused) and refusing a name that already exists. `remove` matches the exact name, only user-defined policies, and re-checks the prefix before deleting. A policy not named `bind: ...` cannot be edited or deleted by any operation.

`firewall_zone_access_add` is the wide form, for a computer you administer from: one private address may open connections to every address, port and protocol in one zone. The zone is named, in any case, and must be one of local networks: External and Gateway are refused. The zone gets no way back in beyond replies. The preview lists the networks in it. `firewall_binding_remove` takes it back. Give the device a fixed address first, or the rule follows whoever gets it next.

The allow list (`allow_list_add`, `allow_list_remove`) is the console's Security Detection Allow List: traffic to and from an address on it is not checked by intrusion prevention, for any device on the site.

- **One address at a time.** One IPv4 address of one host. No range or subnet, not `0.0.0.0`, and no loopback, link-local, multicast or broadcast address. Adding a private address is allowed, and the preview says that this device is then no longer watched.
- **Nothing else changes.** The console replaces its whole `ips_suppression` section on a write. So the section is read just before, one entry of the list is changed, and the other entries, the suppressed signatures and any field this version does not know go back as they came. A list in an unknown form is left alone.
- **Checked.** The section is read back. If anything but the one entry differs, the answer is an error that names it.
- **Undo.** The preview and the answer show the list before and after, and the call that takes the change back.

This path (`api/s/{site}/set/setting/ips_suppression`) is the console's own, not in Ubiquiti's documented API. An older console that keeps the list elsewhere is refused.

`signature_allow_add` and `signature_allow_remove` change the other half of that section, the allowed signatures ("Allow Signature" in the console), under the same rules. Use them before the allow list when one signature is wrong about one device: every other signature goes on checking it, and that one goes on checking everybody else.

- **What to pass.** `signature_id`, `signature` and `category` as the blocked flow shows them: `read_path` with `v2/api/site/{site}/traffic-flows`, fields `ips.signature_id`, `ips.signature` and `ips.category_name`. Flows are kept for a short time, so read them soon after the block.
- **One device.** `side` says which end of the traffic it is: `source` (the default), `destination` or `both`. A signature is never allowed for every device, and one that already is, is left alone. When its last address goes, the entry goes too.
- **Test it.** Ubiquiti says an allowed signature no longer triggers detection or prevention. Suricata's own `suppress` hides the alert and still drops the traffic, and this has not been checked on every console. So repeat what was blocked: an empty threats list alone proves nothing.

### Audit

Each write appends two JSON lines (`attempt`, then `ok` or `failed`) to the `audit` log target and to `UNIFI_AUDIT_FILE`: timestamp, the caller's email, tool, `host_id`, `site_id` and the arguments. No key, token or passphrase is ever included.

### Rate limits

Per caller: `RATE_LIMIT_USER_PER_MIN` (60) over all tools and `RATE_LIMIT_WRITE_PER_MIN` (6) for writes. Per console, toward UniFi: `UNIFI_CONSOLE_RPM` (90 of the cloud's 100 per minute); a call that would wait more than 8 seconds returns a rate-limit error with the seconds to wait. An upstream 429 with a short `Retry-After` is retried once; a longer one is reported with its `Retry-After`. The MAC-to-device map of each console and site is cached for 10 minutes, console and site lists for 1 to 5 minutes.

## The UniFi key

`UNIFI_API_KEY_FILE` names a file holding the key (systemd `LoadCredential` puts it at `$CREDENTIALS_DIRECTORY`). It is re-read on every request, so rotation needs only a file replace. It is sent only as the `X-API-KEY` header (marked sensitive), never logged, never in tool output, redirects are never followed, and plain `http://` upstreams are refused except on loopback (tests).

Without a key the server still starts and answers `tools/list`; each call then says `No UniFi API key is available (UNIFI_API_KEY_FILE ...)`. A rejected key gives `upstream key rejected: UniFi answered HTTP 401 ... rotate it at unifi.ui.com (Settings > API Keys)`.

## Configuration

Environment only; see `deploy/unifi-mcp.env.example`. Key variables: `LISTEN_ADDR` (default `127.0.0.1:4311`), `MCP_RESOURCE_URL`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `UNIFI_WRITE_EMAILS`, `UNIFI_ADMIN_EMAILS`, `UNIFI_WRITES_ENABLED`, `UNIFI_API_KEY_FILE`, `UNIFI_DEFAULT_HOST_ID`, `UNIFI_DEFAULT_SITE_ID`, `UNIFI_AUDIT_FILE`. `unifi-mcp --check [--probe]` prints what is configured (never a secret) and, with `--probe`, makes one read-only request to UniFi.

## Security model

- `/mcp` is guarded by Cloudflare Access: the origin accepts the Access JWT from `Cf-Access-Jwt-Assertion` or from `Authorization: Bearer` (the same Access-issued token). It checks RS256 only (`none` and HS* are refused), the signature against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` (cached an hour, refreshed on an unknown `kid` at most every 10 seconds), issuer, audience (`ACCESS_AUD`), `exp` and `nbf`. A request is never trusted because it came through the tunnel.
- Not configured means closed: without `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`, `/mcp` answers 503.
- A missing or invalid token gets `401` with `WWW-Authenticate: Bearer resource_metadata="https://unifi-mcp.example.com/.well-known/oauth-protected-resource"`. Access itself answers the OAuth discovery and 401 in front of the origin; the origin's answer is the same document, for direct requests.
- A token without an `email` (a service token) is read-only.
- Host header check (`MCP_RESOURCE_URL` host, localhost, `MCP_ALLOWED_HOSTS`), stateless sessions, no secrets in the repository.

## Develop

```sh
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo test                                  # incl. the 10 evaluation answers
cargo clippy --all-targets -- -D warnings
cargo deny check
cargo run --example dev_harness -- "$TMPDIR/rig" writes   # local rig for the Inspector
scripts/inspector.sh "$TMPDIR/rig" docs/inspector
```

- `tests/common/mock_unifi.rs`: the fake UniFi cloud (two consoles, two sites each, `Retry-After` support).
- `docs/inspector/`: saved MCP Inspector CLI transcripts (good key, no key, rejected key).
- `eval/unifi-mcp-eval.xml`: ten read-only questions with answers, proved by `tests/eval.rs`.
- `../../docs/deploy-systemd.md`, `../../compose.yaml` and `../../docs/clients.md`: deploy and connect.

Licence: Apache-2.0.
