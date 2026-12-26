//! UniFi MCP: a remote MCP server for the UniFi Network Integration API.
//! See the README for the tools, the configuration and the security model.
//!
//! The UniFi client lives in `unifi-client` and the Cloudflare Access verifier
//! in `bundu-access-jwt`; authorization (the tiers) is in `auth`.

pub mod audit;
pub mod check;
pub mod config;
pub mod execute;
pub mod mcp;
pub mod metrics;
pub mod panels;
pub mod ratelimit;
pub mod server;
pub mod state;
pub mod tools;

pub mod auth;
pub use unifi_client::{tls, unifi};
