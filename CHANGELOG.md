# Changelog

## 0.1.0 (unreleased)

- Rust workspace: `unifi-client`, `unifi-mcp`, `unifi-poller`, `unifi-history`, `unifi-monitoring`, `unifi-ops`, `bundu-access-jwt`, `bundu-static-tokens` and the `dashboard` skeleton.
- Replaces the TypeScript MCP server, the Astro dashboard and every Node script. No JavaScript or TypeScript remains.
- Merges the UniFi-specific part of the former `unifi-monitoring` toolkit (history preserved).
- Auth modes: Cloudflare Access, generic OIDC, static bearer tokens; loopback-only default.
- Dashboard pages (overview, devices, clients, threats, history, firewall bindings), a site switcher and a bearer-mode browser sign-in with cookie session and CSRF.
- `unifi_list_threats`: intrusion events from the console log (rule, severity, blocked or detected, source and destination), with `since_ms` for repeat checks. The rule comes from the traffic flows when the log does not name it, and matches the log has no entry for are listed too.
- `unifi_show_panel`: threats, devices or connected clients as a visual panel in clients that support MCP Apps, and in words everywhere else.
- Poller Prometheus endpoint; gzip history compaction; container image, compose file, Claude Code plugin and skills.
