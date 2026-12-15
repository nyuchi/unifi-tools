//! UniFi monitoring (the Rust port of `unifi-monitoring`, whose history
//! this repository carries): managed one-way firewall bindings into and out of
//! the Monitoring zone, read-only acceptance checks, and idempotent SNMPv3,
//! IPFIX, syslog and TCP-timeout settings. Everything that writes is a dry run
//! unless `apply` is set, touches only managed objects, and prints its rollback.
//!
//! All HTTP goes through `unifi-client`: the `mon:` bindings and the MCP
//! server's `bind:` bindings share one policy builder.

pub mod bindings;
pub mod checks;
pub mod cli;
pub mod config;
pub mod prepare;
pub mod settings;

use unifi_client::Unifi;
use unifi_client::unifi::{Ids, Target};

pub use config::Config;

/// A configured client, its console and site, and the configuration.
pub struct Monitor<'a> {
    pub unifi: &'a Unifi,
    pub ids: Ids,
    pub cfg: &'a Config,
}

impl<'a> Monitor<'a> {
    /// Resolve the console and site the configuration names (ids or names),
    /// else the only one.
    pub async fn connect(unifi: &'a Unifi, cfg: &'a Config) -> Result<Monitor<'a>, String> {
        let u = &cfg.unifi;
        let mut target = Target {
            host: u.console_id.clone(),
            site: u.site_id.clone(),
        };
        if target.host.is_none()
            && let Some(name) = &u.console_name
        {
            let hosts = unifi.host_list().await.map_err(|e| e.to_string())?;
            target.host = Some(
                hosts
                    .iter()
                    .find(|(_, n)| n == name)
                    .map(|(i, _)| i.clone())
                    .ok_or_else(|| format!("no console named {name}"))?
                    .clone(),
            );
        }
        if target.site.is_none()
            && let (Some(name), Some(host)) = (&u.site_name, &target.host)
        {
            let sites = unifi.site_list(host).await.map_err(|e| e.to_string())?;
            target.site = Some(
                sites
                    .iter()
                    .find(|(_, n)| n == name)
                    .map(|(i, _)| i.clone())
                    .ok_or_else(|| format!("no site named {name}"))?,
            );
        }
        let ids = unifi.resolve(&target).await.map_err(|e| e.to_string())?;
        Ok(Monitor { unifi, ids, cfg })
    }
}
