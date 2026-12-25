---
name: unifi-troubleshoot-client
description: Find and diagnose one UniFi client (a laptop, phone, camera) that cannot connect or is on the wrong network, read-only. Use when the user names a device or an IP and asks why it is offline, slow or misplaced.
---

# Troubleshoot a client

Names in `code` below are operations of the `unifi_execute` tool: `{"operation": "devices", "arguments": {...}}`. Operation `help` explains them.

Read-only until the user explicitly asks for a change, and then use `unifi-safe-writes`.

## Procedure

1. Resolve the console and site (`unifi-multi-site` if there are several).
2. `clients` and find the client by name, MAC or IP. If several match, list them and ask which one. Do not pick for the user.
3. Note its network, VLAN, type (wired or wireless) and access (`DEFAULT` or `GUEST`).
4. If it is absent from the list: it is offline or on another site. Check `dhcp` for a fixed IP reservation, and `devices` for the access point or switch it should be on being offline.
5. If it is on the wrong network: compare with `networks` (SSID to network mapping) and, for cross-VLAN traffic, `firewall_policies` (a missing allow between two zones is the usual cause; see `unifi-firewall-bindings`).
6. For signal, speed or traffic of the client, use `read_path` with path `api/s/{site}/stat/sta` and `find` set to its MAC.
7. Say what you found and what you could not see. Offer one next step; do not make changes.

## Rules

- Never guess an id or MAC; copy them from tool output.
- Do not authorize or revoke guest access, restart devices or change policies from this skill.
