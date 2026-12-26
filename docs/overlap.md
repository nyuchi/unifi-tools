# Overlap with other projects

This repository owns **UniFi**: the UniFi API client, the MCP server, the poller, the dashboard, firewall bindings through the API, and everything UniFi-specific from the former `unifi-monitoring` toolkit. It does **not** own infrastructure monitoring; that stays in its own repositories and this one feeds it (the poller serves generic Prometheus metrics).

## Where each former file went

| Former file (base commit `3515b00`)                                                                                                              | Now                                             | Action                                                                                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `scripts/test-connection.mjs`                                                                                                                    | `unifi-ops test-connection`                     | ported                                                                                                                                                                                           |
| `scripts/connapi.mjs`                                                                                                                            | `unifi-ops connapi`                             | ported                                                                                                                                                                                           |
| `scripts/poller.mjs`                                                                                                                             | `crates/unifi-poller`                           | ported; history files read unchanged, gzip compaction added                                                                                                                                      |
| `scripts/network/bind.mjs`, `zonemap.mjs`, `uapi.mjs`                                                                                            | `unifi-ops bind`, `unifi-client::zones`         | ported; one policy builder shared with the MCP server                                                                                                                                            |
| `scripts/network/baseline-policies.mjs`, `create-vlans.mjs`                                                                                      | `unifi-ops baseline-policies`, `create-vlans`   | ported; rules and VLANs come from a file (`examples/baseline.example.json`), nothing about a network is built in                                                                                 |
| `scripts/monitoring/mon-bind.mjs`, `unifi-checks.mjs`                                                                                            | `unifi-ops monitoring bind`, `monitoring check` | merged with `unifi-monitoring`'s equivalents (one implementation)                                                                                                                                |
| `mcp/` (TypeScript)                                                                                                                              | `crates/unifi-mcp`, `crates/unifi-client`       | replaced                                                                                                                                                                                         |
| `dashboard/` (Astro)                                                                                                                             | `dashboard/` (Axum)                             | skeleton and JSON API; pages are phase 2                                                                                                                                                         |
| `scripts/monitoring/gen-dashboards.mjs`, `gen-alerts.mjs`, `validate-*.mjs`, `check.sh`, `grafana-deploy.sh`, `netdata/*` and `docs/monitoring*` | removed from this tree                          | infrastructure monitoring; stays in its own repositories (below). The verified Rust ports of the generators are in this branch's history at commit `d1d15da` for those projects' own Rust ports. |
| `docs/NETWORK.md`, `deploy/` host runbooks, launchd plists                                                                                       | removed                                         | owner-specific runbooks; not public material                                                                                                                                                     |

| `unifi-monitoring` file                  | Now                                                                                                          |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `src/bindings.mjs`, `zonemap.mjs`        | `crates/unifi-monitoring/src/bindings.rs` on `unifi-client`                                                  |
| `src/checks.mjs`                         | `crates/unifi-monitoring/src/checks.rs`                                                                      |
| `src/settings.mjs`                       | `crates/unifi-monitoring/src/settings.rs`                                                                    |
| `src/prepare.mjs`, `config.mjs`, `bin/*` | `prepare.rs`, `config.rs`, `cli.rs` (`unifi-ops monitoring`)                                                 |
| `src/unifi-api.mjs`                      | replaced by `unifi-client`; `unifi.mode: local` is not supported yet                                         |
| `docs/*.md`, example config              | `docs/unifi-monitoring/`, `crates/unifi-monitoring/`                                                         |
| `test/*.mjs`                             | `crates/unifi-monitoring/tests/monitoring.rs` (the repository-scan test is `crates/unifi-ops/tests/scan.rs`) |

History of `unifi-monitoring` is preserved by a subtree merge (commit "Add 'legacy/unifi-monitoring/'"); the Node sources were removed after the port. Its Apache-2.0 licence and copyright notice are kept in `NOTICE`.

## Stays in its own repository (infrastructure monitoring)

Not ported, not copied: the stack installer (`nyuchi-monitoring`), the dashboards-and-alerts-as-code pack (`grafana-monitoring-pack`), the exporters (`coolify-exporter`, `cloudflare-edge-exporter`, `cloudflare-edge-tail`), generic monitoring plan docs, and Proxmox, Coolify and Cloudflare dashboards. Where those are still JavaScript they need their own Rust ports. The integration point is the poller's `/metrics` endpoint.

## Crates that other projects also need

| Crate                 | Status                                                                                                                   |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `bundu-access-jwt`    | self-contained (no workspace dependency); to be lifted into its own Bundu repository and consumed as a tagged dependency |
| `bundu-static-tokens` | self-contained; same                                                                                                     |
| `unifi-client`        | uses `bundu-access-jwt::safe_url` for URL validation; stays here                                                         |
