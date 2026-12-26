# Contributing

Thanks for helping. This is a Rust-only project; please do not add JavaScript, TypeScript or Node tooling (the one exception, the panel handshake script, is explained in `AGENTS.md`).

- Build and test: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all`, `cargo deny check`. One build at a time on small machines.
- No live calls: tests use fakes. Never put a real key, address, host name or e-mail anywhere (use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `10.99.0.0/16` for fictional private ranges, `example.com`). `cargo test -p unifi-ops --test scan` checks this.
- Anything that writes to a UniFi console is gated: dry run first, explicit confirm, tiers, audit. Keep it that way.
- TLS and JWT crypto stay on `aws-lc-rs`; `openssl` and `ring` are banned by `deny.toml`.
- Commit messages in the imperative; sign off your commits (`git commit -s`).
- Licence: contributions are under Apache-2.0.
