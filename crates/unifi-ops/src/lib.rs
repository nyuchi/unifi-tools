//! `unifi-ops`: the operator tooling of the home network, one binary.
//!
//! | subcommand | replaces |
//! | --- | --- |
//! | `test-connection` | `scripts/test-connection.mjs` |
//! | `connapi` | `scripts/connapi.mjs` |
//! | `bind` | `scripts/network/bind.mjs` |
//! | `baseline-policies` | `scripts/network/baseline-policies.mjs` |
//! | `create-vlans` | `scripts/network/create-vlans.mjs` |
//! | `monitoring` | `unifi-monitoring` (check, prepare, bind, settings) |
//! | `keys` | (new) add, list, rename and remove named API keys |
//! | `history` | (new) compaction and pruning of the poller history |
//!
//! The monitoring-stack scripts are not here; `docs/overlap.md` names their owners.

pub mod checks;
pub mod common;
pub mod history;
pub mod keys;
pub mod net;
