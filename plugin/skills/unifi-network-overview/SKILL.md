---
name: unifi-network-overview
description: Summarise a UniFi network read-only (consoles, sites, devices, networks, clients) using the UniFi MCP. Use when the user asks what is on their network, whether it is healthy, or for an inventory.
---

# UniFi network overview

Names in `code` below are operations of the `unifi_execute` tool: `{"operation": "devices", "arguments": {...}}`. Operation `help` explains them.

Read-only. Never call `unifi_change` from this skill.

## Procedure

1. Call `status`. If it reports a rejected key (HTTP 401) or a rate limit, stop and tell the user: rotate the key at unifi.ui.com (Settings > API Keys) or wait a minute. Do not retry in a loop.
2. Call `hosts`, then `sites`. If there is more than one console or site, follow the `unifi-multi-site` skill before reading anything else.
3. For the chosen console and site: `devices` (state, model, firmware), `networks` (VLANs, SSIDs, port forwards), `clients` (count by type and network).
4. For the health of the internet, LAN and Wi-Fi, use `read_path` with path `api/s/{site}/stat/health`.
5. Report: devices online versus total, any device not online, firmware status that is not up to date, networks with their VLAN and client counts, and the number of wired and wireless clients.

## Rules

- Use only ids and MACs returned by a tool in this conversation. Never guess an id.
- Results are paged (`limit`, `offset`). Say when a list was truncated (`has_more`).
- Never print an API key, token or Wi-Fi passphrase. The tools never return passphrases; if one appears anyway, do not repeat it.
- Offline devices the user already accepts are not an incident: ask before calling them a problem.
