---
name: unifi-firewall-bindings
description: Safely list, add or remove one-way firewall bindings between two UniFi zones (policies named with the "bind: " prefix) using dry runs and explicit confirmation. Use when a service in one VLAN must reach a service in another.
---

# Firewall bindings (`bind:`)

Reads (`hosts`, `sites`, `firewall_policies`, ...) are operations of the `unifi_execute` tool. Changes are operations of the `unifi_change` tool, with the same shape: `{"operation": ..., "arguments": {...}}`. `unifi_change` is listed only when changes are switched on at the server.

A binding is one one-way ALLOW policy, with return traffic, between two private addresses in different zones, for 1 to 16 ports. The server only ever creates or deletes policies whose name starts with `bind:`. It resolves each zone through the network that owns the address, never by zone name, and refuses to run when two zones share a name.

## Procedure

1. Get explicit `host_id` and `site_id` from `hosts` and `sites`. Writes never use defaults.
2. Read first: `firewall_policies` with `bindings_only: true`, and `firewall_zones`. If the wanted binding exists, stop.
3. Ask the user for the client address, server address and ports. They must be private addresses in different zones. Repeat them back.
4. Call `firewall_binding_add` with `dry_run: true`. Show the user the plan: source zone, destination zone, ports and the exact policy name.
5. Only after the user says yes to that plan, call it again with `dry_run: false` and `confirm: true`.
6. Verify with `firewall_policies` (`bindings_only: true`) and report the new policy.
7. To remove: `firewall_binding_remove` with the label, `dry_run: true` first, then `confirm: true` after approval. Only `bind:` policies can be removed.

## A whole zone for one device

`firewall_zone_access_add` with `client_ip` and `to_zone` lets one private address reach every address and port in one internal zone. Use it only when the user asks for a device that may go everywhere there, such as the computer they administer from. Same steps: preview, their yes to that zone, then run. `firewall_binding_remove` takes it back.

## Rules

- Writes need the admin tier and `UNIFI_WRITES_ENABLED=true` on the server. If refused, say which permission is missing; do not look for another way.
- Never create a binding "to be safe" or wider than asked. Ports are listed, not ranges.
- Never edit or delete a policy that does not start with `bind:`; tell the user to do that in the UniFi interface.
