//! The one UniFi client of this workspace: the Site Manager cloud API
//! (`https://api.ui.com`) and each console's Network Integration and legacy
//! APIs behind the connector bridge. The MCP server, the `unifi-ops` CLI, the
//! poller and the dashboard all use this crate; nothing else talks to UniFi.
//!
//! The API key is never printed, logged or put in an error.

pub mod allow_list;
pub mod config;
pub mod env;
pub mod extras;
pub mod net;
pub mod raw;
pub mod redact;
pub mod signatures;
pub mod tls;
pub mod unifi;
pub mod zones;

pub use config::{BIND_PREFIX, KeySource, SecretFile, UnifiCfg, trim_url};
pub use unifi::{Observer, Unifi, UpErr};
