---
name: unifi-multi-site
description: Choose the right UniFi console and site when an API key sees several, and pass explicit ids to every call. Use before any read or write when more than one console or site exists, or when a call answers with a list of choices.
---

# Several consoles and sites

Names in `code` below are operations of the `unifi_execute` tool: `{"operation": "devices", "arguments": {...}}`. Operation `help` explains them.

One Site Manager key can see many consoles, and each console can hold several sites.

## Procedure

1. `hosts` gives every console (`host_id`, name). `sites` gives every site with its `host_id` and `site_id`.
2. If there is exactly one console and one site, reads work without ids.
3. Otherwise, ask the user which console and site they mean, by name, and then pass `host_id` and `site_id` on every call.
4. If a call answers with "Several consoles are linked: pass host_id" and a list, that is not an error to work around: show the list and ask.
5. Writes always need explicit `host_id` and `site_id`, even when a default exists for reads. A site name is not an id; copy the id from tool output.

## Rules

- Never assume the first row is the right one.
- When you summarise results from several sites, label each with its console and site name.
