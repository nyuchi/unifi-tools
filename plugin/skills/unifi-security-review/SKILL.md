---
name: unifi-security-review
description: Review a UniFi site's segmentation and exposure read-only (zones, policies, port forwards, guest networks, firmware). Use when the user asks whether their network is configured safely.
---

# Security review

Read-only. Report findings; do not change anything.

## Checklist

1. `unifi_list_firewall_zones`: duplicate zone names (a known cause of policies landing in the wrong zone), zones holding no networks.
2. `unifi_list_firewall_policies`: allow policies between zones that look broader than needed (any address, any port), disabled policies, policies without logging, and the order of user-defined rules.
3. `unifi_list_networks`: port forwards from the WAN (which ports, to which host), guest SSIDs and whether they are isolated, networks with DHCP off.
4. `unifi_list_devices`: firmware status that is not up to date, devices offline.
5. `unifi_list_threats`: intrusion events of the last week. Lead with those that were only detected, not blocked, and those whose source is one of the site's own devices. An error here means the log could not be read, not that there were no threats.
6. `unifi_list_clients`: clients with `GUEST` access that are on non-guest networks.

## Report

Order findings by risk (exposed ports first). For each: what you saw, why it matters, and the smallest fix. Mark anything you could not check (for example, console APIs that did not answer) as unknown, not as fine.

## Rules

- Never print keys, tokens or passphrases. Do not paste full client MAC lists unless asked.
- Do not claim the network is secure; say what was reviewed.
