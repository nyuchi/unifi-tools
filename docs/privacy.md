# Privacy

UniFi (this project) has no telemetry, no analytics and no accounts. Nothing is sent to the project's author.

What leaves your machine, and where:

- The MCP server, poller, CLI and dashboard call the UniFi Site Manager API (`https://api.ui.com`) with your API key, to read (and, when you enable writes, change) your own UniFi consoles. UniFi's own terms and privacy policy apply to that traffic.
- The poller optionally checks the public URLs you list in `SERVICES`, probes the TCP ports you list in `PROBES`, and posts alerts to the webhook you set in `ALERT_WEBHOOK_URL`.
- With Cloudflare Access or an OIDC provider configured, the server fetches that provider's public signing keys (JWKS).

What is stored: the history files in `DATA_DIR` (device counts, client counts, WAN rates, service checks), the poller state, and the audit log of write actions if you set `UNIFI_AUDIT_FILE`. Keys are read from a file you provide and are never written to logs or output.
