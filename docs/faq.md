# FAQ and troubleshooting

**How do I create the key?** unifi.ui.com > Settings > API Keys (the console owner). One Site Manager key sees every console and site on that account. A key made on a console (Settings > Integrations) does not work against `api.ui.com`.

**`upstream key rejected` / HTTP 401 or 403.** The key is revoked, expired, copied partially, or was created for a different account. Create a new one at unifi.ui.com, replace the key file, and restart (or just replace the file: it is re-read on every request).

**HTTP 429 / `rate limit reached`.** A console allows about 100 requests a minute through the cloud connector. The server limits itself to 90 and waits up to 8 seconds; wait a minute, raise `POLL_SECONDS`, and avoid running several pollers on one key.

**`Several consoles are linked: pass host_id`.** The key sees more than one console or site. Pass `host_id` and `site_id`, or set `UNIFI_DEFAULT_HOST_ID` and `UNIFI_DEFAULT_SITE_ID` for reads. Writes always need explicit ids.

**The server will not start: `refusing to listen ... without authentication`.** You bound a non-loopback address with no auth. Configure a token file, Access or OIDC, or listen on `127.0.0.1`.

**The connector signs out every day.** The Cloudflare Access application's grant session is 24 hours. Give it a longer one ([deploy-lxc.md](deploy-lxc.md), step 3). If a request to `/mcp` gets 401 and the server's log shows nothing at that time, Access refused it and the server never saw it: updating the server does not help, sign in again.

**A write is refused.** The message names what is missing: the tier (`UNIFI_WRITE_EMAILS` / `UNIFI_ADMIN_EMAILS`, or a write/admin token), `UNIFI_WRITES_ENABLED=true`, `confirm: true`, or a writable `UNIFI_AUDIT_FILE`.

**Is anything sent to you?** No. See [privacy.md](privacy.md).

**Upgrade.** Pull the new image tag (`docker compose pull && docker compose up -d`) or replace the binary and restart. History files are append-only JSONL and read unchanged across versions.

**Roll back.** Start the previous image tag or binary; no migration runs. To stop writes at once: set `UNIFI_WRITES_ENABLED=false` and restart.

**Stdio transport?** Not implemented; the server is HTTP only.
