//! Read-only: what the site still needs before monitoring can be wired in.
//! Creating the zone and network is done once in the UniFi UI (see
//! `docs/unifi-monitoring/firewall-model.md`).

use serde_json::Value;
use unifi_client::unifi::{ZoneRef, assert_unique_zone_names};

use crate::Monitor;

fn sv(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn plan(cfg: &crate::Config, zones: &[Value], nets: &[Value]) -> Vec<String> {
    let m = &cfg.monitoring;
    let mut lines = Vec::new();
    let refs: Vec<ZoneRef> = zones
        .iter()
        .map(|z| ZoneRef {
            id: sv(z, "id"),
            name: sv(z, "name"),
        })
        .collect();
    match assert_unique_zone_names(&refs) {
        Ok(()) => lines.push(format!("ok: {} zones, names unique", zones.len())),
        Err(e) => lines.push(format!("TODO: {e}")),
    }
    let zone = zones.iter().find(|z| sv(z, "name") == m.zone_name);
    let net = nets.iter().find(|n| sv(n, "name") == m.network_name);
    match zone {
        None => lines.push(format!(
            "TODO: create firewall zone \"{}\" (Settings, Security, Zones)",
            m.zone_name
        )),
        Some(_) => lines.push(format!("ok: zone \"{}\" exists", m.zone_name)),
    }
    match net {
        None => lines.push(format!(
            "TODO: create network \"{}\" with VLAN {}{}, assign it to zone \"{}\"",
            m.network_name,
            m.vlan_id.map(|v| v.to_string()).unwrap_or("<id>".into()),
            m.subnet.as_ref().map(|s| format!(", subnet {s}")).unwrap_or_default(),
            m.zone_name
        )),
        Some(n) => {
            if let Some(v) = m.vlan_id
                && n.get("vlanId").and_then(Value::as_i64) != Some(v)
            {
                lines.push(format!(
                    "TODO: network \"{}\" has vlan {}, config says {v}",
                    m.network_name,
                    n.get("vlanId").map(|x| x.to_string()).unwrap_or("undefined".into())
                ));
            }
            if zone.is_some_and(|z| sv(n, "zoneId") != sv(z, "id")) {
                lines.push(format!(
                    "TODO: move network \"{}\" into zone \"{}\"",
                    m.network_name, m.zone_name
                ));
            } else {
                lines.push(format!("ok: network \"{}\" present", m.network_name));
            }
        }
    }
    lines
        .push("next: unifi-ops monitoring bind sync (dry run), then settings snmpv3, ipfix, syslog, then check".into());
    lines
}

pub async fn run(m: &Monitor<'_>) -> Result<Vec<String>, String> {
    let zones = m
        .unifi
        .integration_list(&m.ids, "/firewall/zones")
        .await
        .map_err(|e| e.to_string())?;
    let nets = crate::checks::networks(m).await?;
    Ok(plan(m.cfg, &zones, &nets))
}
