---
name: unifi-safe-writes
description: Checklist for the UniFi write tools (restart a device, power-cycle a PoE port, authorize or revoke guest access) so every change is previewed, confirmed and audited. Use before calling any write tool.
---

# Safe writes

Write tools change the live network: `unifi_restart_device`, `unifi_power_cycle_port`, `unifi_guest_access` (write tier) and the firewall binding tools (admin tier, see `unifi-firewall-bindings`).

## Checklist (all of it, every time)

1. Read first. Identify the target from tool output: `host_id`, `site_id`, and the device MAC or client id. Never guess them.
2. Say what will happen and who is affected: a restart drops everything behind that device for a few minutes; a power-cycle cuts power to whatever is on that port (a camera, an access point); guest access changes who can use the guest network.
3. Preview with `dry_run: true`. Show the user the result.
4. Get an explicit yes for that exact action. A general "go ahead" earlier in the conversation is not enough for a different device or port.
5. Run it with `dry_run: false` and `confirm: true`.
6. Verify with a read tool (`unifi_list_devices`, `unifi_list_clients`) and report the outcome. Devices need time to come back; check again before calling it a failure.

## Rules

- If the server refuses (tier, `UNIFI_WRITES_ENABLED` off, rate limit, audit file not writable), report the exact reason. Do not retry, and do not suggest ways around the refusal.
- Do not restart the gateway or the device this conversation depends on without saying so first.
- Never print a key or token.
