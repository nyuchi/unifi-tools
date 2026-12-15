---
name: unifi-network-overview
description: Summarise a UniFi network read-only (consoles, sites, devices, networks, clients) using the UniFi MCP tools. Use when the user asks what is on their network, whether it is healthy, or for an inventory.
---

# UniFi network overview

Read-only. Never call a write tool from this skill.

## Procedure

1. Call `unifi_api_status`. If it reports a rejected key (HTTP 401) or a rate limit, stop and tell the user: rotate the key at unifi.ui.com (Settings > API Keys) or wait a minute. Do not retry in a loop.
2. Call `unifi_list_hosts`, then `unifi_list_sites`. If there is more than one console or site, follow the `unifi-multi-site` skill before reading anything else.
3. For the chosen console and site: `unifi_list_devices` (state, model, firmware), `unifi_list_networks` (VLANs, SSIDs, port forwards), `unifi_list_clients` (count by type and network).
4. Report: devices online versus total, any device not online, firmware status that is not up to date, networks with their VLAN and client counts, and the number of wired and wireless clients.

## Rules

- Use only ids and MACs returned by a tool in this conversation. Never guess an id.
- Results are paged (`limit`, `offset`). Say when a list was truncated (`has_more`).
- Never print an API key, token or Wi-Fi passphrase. The tools never return passphrases; if one appears anyway, do not repeat it.
- Offline devices the user already accepts are not an incident: ask before calling them a problem.
