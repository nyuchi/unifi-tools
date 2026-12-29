# Changelog

## Unreleased

- Direct consoles: `UNIFI_CONSOLES` names consoles reached directly, next to the main connection, each with its own address, certificate pin and key file. For a key made inside a console, which the cloud does not accept. `status` adds `connection_errors`; a console that is down no longer hides the others. (Refs #19)

- Named keys: a line in the key file may be `name: key`. `status` reports `key_names`, and errors name the key. `unifi-ops keys list|add|remove|rename` manages the file; `add` tests the key with UniFi before saving it and never prints it. (Refs #19)
- Several API keys: the key file may hold one per line (`#` comments allowed). Console, site and device lists are merged over all keys and each console is read and changed with a key that sees it. `status` adds `key_count` and `key_errors`; a rejected key is named by position and the others keep working. Needed for consoles in a UniFi Fabric, where one key does not see everything. (Refs #19)
- `unifi_change`: `signature_allow_add` and `signature_allow_remove` exempt one device from one intrusion-prevention signature and take that back; `firewall_zone_access_add` lets one private address reach everything in one internal zone (`firewall_binding_remove` takes it back). Admin tier, preview, read back. (Refs #23)

## 0.1.0 (unreleased)

- Rust workspace: `unifi-client`, `unifi-mcp`, `unifi-poller`, `unifi-history`, `unifi-monitoring`, `unifi-ops`, `bundu-access-jwt`, `bundu-static-tokens` and the `dashboard` skeleton.
- Replaces the TypeScript MCP server, the Astro dashboard and every Node script. No JavaScript or TypeScript remains.
- Merges the UniFi-specific part of the former `unifi-monitoring` toolkit (history preserved).
- Auth modes: Cloudflare Access, generic OIDC, static bearer tokens; loopback-only default.
- Dashboard pages (overview, devices, clients, threats, history, firewall bindings), a site switcher and a bearer-mode browser sign-in with cookie session and CSRF.
- `unifi_execute`: one tool in place of the ten list and status tools. Operations by name, and `read_path` for any other path of the console's Network application: read only, with keys and passwords hidden. The five write tools are now operations of `unifi_change`, listed only when changes are switched on. The earlier tool names still run but are no longer listed.
- Threats (operation `threats`): intrusion events from the console log (rule, severity, blocked or detected, source and destination), with `since_ms` for repeat checks. The rule comes from the traffic flows when the log does not name it, and matches the log has no entry for are listed too.
- `unifi_change`: `allow_list_add` and `allow_list_remove` put one address on the intrusion-prevention allow list or take it off (admin tier). Every other entry and setting is kept, and the result is read back.
- `unifi_show_panel`: threats, devices or connected clients as a visual panel in clients that support MCP Apps, and in words everywhere else.
- Poller Prometheus endpoint; gzip history compaction; container image, compose file, Claude Code plugin and skills.
