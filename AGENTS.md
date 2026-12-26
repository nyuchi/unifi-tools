# AGENTS.md

Rules for AI coding agents (Claude Code, Codex, Gemini, Cursor, Copilot and others) working in this repository. Humans: use it as the review checklist.

## What this is

UniFi tooling in Rust: an MCP server, a poller, a dashboard, an operator CLI and the UniFi-specific monitoring toolkit, all on one client (`crates/unifi-client`). Read `README.md` and `docs/security.md` first.

## Rules

- **Rust only.** No JavaScript, TypeScript, Node, npm or Astro anywhere. Dashboard pages are server-rendered Axum with Mzizi Roots components; no JS build step. One exception: `crates/unifi-mcp/src/panels/bridge.js`, the MCP Apps handshake, which a sandboxed panel cannot do without a script. It has no dependency and no build step and draws nothing; everything a panel shows is rendered in Rust. Do not add a second script or grow that one into a renderer.
- **Live networks are not test fixtures.** Never call a real UniFi console or Site Manager from tests or tools you run here. Use the fakes in `tests/`. Do not run write tools.
- **Secrets.** Never print, log, commit or paste a key or token. Keys are files (`UNIFI_API_KEY_FILE`). `.env` is local only; `.env.example` holds placeholders.
- **Nothing personal.** Only RFC 5737 ranges, `10.99.0.0/16` for fictional private ranges, and `example.com`. `cargo test -p unifi-ops --test scan` must pass.
- **Writes are gated.** Dry run, explicit `confirm`, tiers, audit log, `bind:` / `mon:` prefixes. Do not weaken a gate to make a test pass.
- **URLs** from configuration go through `bundu_access_jwt::safe_url::trim_url` (parsed, https or exact loopback).
- **One build at a time**; `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0` on small machines. Check free disk before big builds.
- **Before you finish:** `cargo fmt --all`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo deny check`.
- **No branding of other projects**; this project is not affiliated with Ubiquiti. Keep the `NOTICE` attribution.
- **Releases** are made by the tag-only workflow, never by hand. Do not publish, push to the default branch, or change repository visibility.
- `bundu-access-jwt` and `bundu-static-tokens` must stay free of dependencies on other workspace crates.

## Layout

See the table in `README.md`. Skills for end users are in `plugin/skills/`; the Claude Code plugin is `plugin/` and its marketplace file is `.claude-plugin/marketplace.json`.
