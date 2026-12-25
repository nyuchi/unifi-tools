---
name: unifi-safe-writes
description: Checklist for changes on UniFi with unifi_change (restart a device, power-cycle a PoE port, authorize or revoke guest access) so every change is previewed, confirmed and audited. Use before calling it.
---

# Safe writes

Reads (`hosts`, `sites`, `firewall_policies`, ...) are operations of the `unifi_execute` tool. Changes are operations of the `unifi_change` tool, with the same shape: `{"operation": ..., "arguments": {...}}`. `unifi_change` is listed only when changes are switched on at the server.

`unifi_change` changes the live network: `restart_device`, `power_cycle_port`, `guest_access` (write tier) and the firewall bindings (admin tier, see `unifi-firewall-bindings`).

## Checklist (all of it, every time)

1. Read first. Identify the target from tool output: `host_id`, `site_id`, and the device MAC or client id. Never guess them.
2. Say what will happen and who is affected: a restart drops everything behind that device for a few minutes; a power-cycle cuts power to whatever is on that port (a camera, an access point); guest access changes who can use the guest network.
3. Preview with `dry_run: true`. Show the user the result.
4. Get an explicit yes for that exact action. A general "go ahead" earlier in the conversation is not enough for a different device or port.
5. Run it with `dry_run: false` and `confirm: true`.
6. Verify with a read (`devices`, `clients`) and report the outcome. Devices need time to come back; check again before calling it a failure.

## Rules

- If the server refuses (tier, `UNIFI_WRITES_ENABLED` off, rate limit, audit file not writable), report the exact reason. Do not retry, and do not suggest ways around the refusal.
- Do not restart the gateway or the device this conversation depends on without saying so first.
- Never print a key or token.
