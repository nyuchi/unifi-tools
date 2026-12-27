---
name: unifi-safe-writes
description: Checklist for changes on UniFi with unifi_change (restart a device, power-cycle a PoE port, authorize or revoke guest access, change what intrusion prevention ignores) so every change is previewed, confirmed and audited. Use before calling it.
---

# Safe writes

Reads (`hosts`, `sites`, `firewall_policies`, ...) are operations of the `unifi_execute` tool. Changes are operations of the `unifi_change` tool, with the same shape: `{"operation": ..., "arguments": {...}}`. `unifi_change` is listed only when changes are switched on at the server.

`unifi_change` changes the live network: `restart_device`, `power_cycle_port`, `guest_access` (write tier), `allow_list_add`, `allow_list_remove`, `signature_allow_add` and `signature_allow_remove` (admin tier), and the firewall bindings (admin tier, see `unifi-firewall-bindings`).

## Checklist (all of it, every time)

1. Read first. Identify the target from tool output: `host_id`, `site_id`, and the device MAC, client id or address. Never guess them.
2. Say what will happen and who is affected: a restart drops everything behind that device for a few minutes; a power-cycle cuts power to whatever is on that port (a camera, an access point); guest access changes who can use the guest network; an address on the allow list is no longer checked for attacks, for any device.
3. Preview with `dry_run: true`. Show the user the result.
4. Get an explicit yes for that exact action. A general "go ahead" earlier in the conversation is not enough for a different device or port.
5. Run it with `dry_run: false` and `confirm: true`.
6. Verify with a read (`devices`, `clients`) and report the outcome. Devices need time to come back; check again before calling it a failure.

## One signature or the allow list

- When one signature is wrong about one device, use `signature_allow_add`: that device is exempt from that signature and still checked by every other. Take the signature's number, name and category from the blocked flow (`read_path`, `v2/api/site/{site}/traffic-flows`), never from memory.
- After it, have the user repeat what was blocked. An empty threats list does not prove that UniFi stopped blocking.

The allow list is the wide choice:

- Use it for an address that keeps being blocked by mistake. First look at `threats`: which rule, which devices, and who the address belongs to. Say so if you cannot tell that it is a mistake.
- One address per change, never a range. A private address takes that whole device out of protection: suggest it only if the user asks for it.
- The preview shows the list before and after, and the call that undoes it. Give the user the undo with the result.

## Rules

- If the server refuses (tier, `UNIFI_WRITES_ENABLED` off, rate limit, audit file not writable), report the exact reason. Do not retry, and do not suggest ways around the refusal.
- Do not restart the gateway or the device this conversation depends on without saying so first.
- Never print a key or token.
