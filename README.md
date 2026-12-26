# UniFi

[![CI](https://github.com/nyuchi/unifi-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/nyuchi/unifi-tools/actions/workflows/ci.yml)
![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)
![Rust](https://img.shields.io/badge/rust-100%25-orange)

Tools for UniFi networks, all in Rust, all through the official **Site Manager cloud API** (`https://api.ui.com`, one API key, many consoles and sites):

- **MCP server** for AI clients: one tool, `unifi_execute`, that reads anything the console knows and can change nothing, and gated, audited changes in a tool of their own (restart a device, power-cycle a PoE port, guest access, firewall bindings) that is listed only when switched on. In clients that support MCP Apps, `unifi_show_panel` draws threats, devices or connected clients as a panel in the conversation.
- **Poller**: records latency, device up/down, clients, WAN rates, gateway load and service checks; alerts on transitions; serves Prometheus metrics.
- **Dashboard** (Axum; pages are phase 2): the JSON API is live, the pages come next.
- **`unifi-ops` CLI**: connection test, firewall bindings, VLAN baseline, monitoring checks and SNMPv3/IPFIX/syslog setup, history housekeeping.
- **Skills and a Claude Code plugin** that teach clients the safe way to use all of it.

Not affiliated with, endorsed by or sponsored by Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.

Everything is **read-only by default**. Writes need a write-tier identity, `UNIFI_WRITES_ENABLED=true` on the server, and a per-call `confirm: true` after a dry run. Services bind `127.0.0.1` and refuse to listen elsewhere without authentication.

## Quickstart (5 minutes, containers)

1. Create a Site Manager API key at [unifi.ui.com](https://unifi.ui.com) > Settings > API Keys (console owner). It sees every console on the account; it is shown once.
2. Put it in a file and make a client token:

   ```sh
   mkdir -p secrets && printf '%s' 'YOUR-API-KEY' > secrets/unifi_api_key && chmod 600 secrets/*
   docker run --rm ghcr.io/nyuchi/unifi-tools unifi-ops token new read me
   # copy the "line for the token file" into secrets/mcp_tokens and secrets/dashboard_tokens
   ```

3. `docker compose up -d` (or `podman compose up -d`). The MCP server is on `http://127.0.0.1:4311/mcp`, poller metrics on `127.0.0.1:9100/metrics`, the dashboard API on `127.0.0.1:4310`.
4. Connect a client: [docs/clients.md](docs/clients.md). With Claude Code:

   ```
   /plugin marketplace add nyuchi/unifi-tools
   /plugin install unifi --marketplace nyuchi/unifi-tools
   ```

Apple `container`: [docs/apple-container.md](docs/apple-container.md). Bare binaries under systemd: [docs/deploy-systemd.md](docs/deploy-systemd.md). Build from source: `cargo build --release` (Rust 1.88 or newer).

## Layout

| Path                                                                                        | What                                                                             |
| ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `crates/unifi-client`                                                                       | the one UniFi client (Site Manager and connector APIs, rate limiter, zone logic) |
| `crates/unifi-mcp`                                                                          | the MCP server (16 tools, three tiers)                                           |
| `crates/unifi-poller`                                                                       | the watchdog                                                                     |
| `crates/unifi-history`                                                                      | tick model, day-file store, buckets, probes, threat summary                      |
| `crates/unifi-monitoring`                                                                   | managed monitoring bindings, acceptance checks, SNMPv3/IPFIX/syslog              |
| `crates/unifi-ops`                                                                          | the CLI                                                                          |
| `crates/bundu-access-jwt`, `crates/bundu-static-tokens`                                     | self-contained auth crates (Access/OIDC JWT, hashed bearer tokens)               |
| `dashboard`                                                                                 | the Axum dashboard skeleton ([phase 2](dashboard/README.md))                     |
| `plugin/` (skills, manifest, `.mcp.json`), `.claude-plugin/marketplace.json`, `server.json` | agent skills, plugin, registry metadata                                          |

## Monitoring stacks

UniFi data and alerts live here. Infrastructure monitoring (Prometheus, Loki, Grafana, exporters) is separate: scrape the poller at `/metrics` (generic `unifi_*` Prometheus gauges). See [docs/overlap.md](docs/overlap.md).

## More

[Security and threat model](docs/security.md) · [FAQ and troubleshooting](docs/faq.md) · [Publishing checklist](docs/publish-checklist.md) · [Privacy](docs/privacy.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

Copyright 2026 Nyuchi Africa (PVT) Ltd. Developed by Bryan Fawcett.

Licence: Apache-2.0. Portions derive from an Apache-2.0 monitoring toolkit; see [NOTICE](NOTICE).
