//! Read-only acceptance checks: an array of `{id, status, evidence}`. Evidence
//! never contains keys, passphrases or community strings: only booleans, counts
//! and names.

use serde_json::{Value, json};

use crate::Monitor;
use crate::bindings::isolation_findings;
use crate::config::Config;

#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub id: &'static str,
    /// `None` is PENDING.
    pub ok: Option<bool>,
    pub evidence: String,
}

impl Check {
    pub fn status(&self) -> &'static str {
        match self.ok {
            None => "PENDING",
            Some(true) => "PASS",
            Some(false) => "FAIL",
        }
    }

    pub fn json(&self) -> Value {
        json!({"id": self.id, "status": self.status(), "evidence": self.evidence})
    }
}

fn sv(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

/// The JS `${x}` of a possibly missing value.
fn show(v: &Value) -> String {
    match v {
        Value::Null => "undefined".into(),
        Value::String(s) => s.clone(),
        o => o.to_string(),
    }
}

fn setting(settings: &[Value], key: &str) -> Value {
    settings
        .iter()
        .find(|s| s.get("key").and_then(Value::as_str) == Some(key))
        .cloned()
        .unwrap_or(Value::Null)
}

/// The pure part: zones, networks (with `vlanId`, `enabled`, `zoneId`), policies
/// and the legacy settings (or the error that stopped reading them).
pub fn evaluate(
    cfg: &Config,
    zones: &[Value],
    nets: &[Value],
    policies: &[Value],
    settings: Result<Vec<Value>, String>,
) -> Vec<Check> {
    let mut out = Vec::new();
    let m = &cfg.monitoring;
    let zn = |id: &str| {
        zones
            .iter()
            .find(|z| sv(z, "id") == id)
            .map(|z| sv(z, "name"))
            .unwrap_or_default()
    };
    let mut counts: std::collections::BTreeMap<String, u32> = Default::default();
    for z in zones {
        *counts.entry(sv(z, "name")).or_default() += 1;
    }
    let dupes: Vec<String> = counts
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(k, n)| format!("{k}x{n}"))
        .collect();
    out.push(Check {
        id: "P0-zones-unique",
        ok: Some(dupes.is_empty()),
        evidence: if dupes.is_empty() {
            format!("{} zones, all names unique", zones.len())
        } else {
            format!("duplicate zones: {}", dupes.join(", "))
        },
    });
    let mon = nets.iter().find(|n| sv(n, "name") == m.network_name);
    let mon_zone = zones.iter().find(|z| sv(z, "name") == m.zone_name);
    let vlan_ok = mon.is_some_and(|n| {
        n.get("enabled").and_then(Value::as_bool) != Some(false)
            && m.vlan_id
                .is_none_or(|v| n.get("vlanId").and_then(Value::as_i64) == Some(v))
    });
    out.push(Check {
        id: "P1-vlan",
        ok: Some(vlan_ok),
        evidence: match mon {
            Some(n) => format!(
                "{} vlan {}, zone {}",
                m.network_name,
                show(&n["vlanId"]),
                zn(&sv(n, "zoneId"))
            ),
            None => format!("no network named {}", m.network_name),
        },
    });
    let holds = mon_zone.is_some_and(|z| mon.is_none_or(|n| sv(n, "zoneId") == sv(z, "id")));
    out.push(Check {
        id: "P1-zone",
        ok: Some(holds),
        evidence: match mon_zone {
            Some(z) => format!(
                "zone {} exists{}",
                m.zone_name,
                if mon.is_some_and(|n| sv(n, "zoneId") != sv(z, "id")) {
                    " but does not hold the network"
                } else {
                    " and holds the network"
                }
            ),
            None => format!("no {} zone", m.zone_name),
        },
    });
    if let Some(z) = mon_zone {
        let f = isolation_findings(policies, &sv(z, "id"), &m.binding_prefix);
        let names = |l: &[&Value]| l.iter().map(|p| sv(p, "name")).collect::<Vec<_>>().join(", ");
        out.push(Check {
            id: "P1-isolation",
            ok: Some(f.unmanaged_into.is_empty()),
            evidence: if f.unmanaged_into.is_empty() {
                format!("{} managed binding(s) into {}, no others", f.into.len(), m.zone_name)
            } else {
                format!(
                    "unmanaged allow rules into {}: {}",
                    m.zone_name,
                    names(&f.unmanaged_into)
                )
            },
        });
        out.push(Check {
            id: "P1-egress-managed",
            ok: Some(f.unmanaged_out.is_empty()),
            evidence: if f.unmanaged_out.is_empty() {
                format!("{} managed rule(s) out of {}", f.out.len(), m.zone_name)
            } else {
                format!(
                    "unmanaged allow rules out of {}: {}",
                    m.zone_name,
                    names(&f.unmanaged_out)
                )
            },
        });
    } else {
        for id in ["P1-isolation", "P1-egress-managed"] {
            out.push(Check {
                id,
                ok: None,
                evidence: format!("waiting for the {} zone", m.zone_name),
            });
        }
    }
    let settings = match settings {
        Ok(s) => s,
        Err(e) => {
            for id in ["P2-snmp-v3", "P2-ipfix", "P2-syslog", "X-tcp-timeout"] {
                out.push(Check {
                    id,
                    ok: Some(false),
                    evidence: e.clone(),
                });
            }
            return out;
        }
    };
    let snmp = setting(&settings, "snmp");
    out.push(Check {
        id: "P2-snmp-v3",
        ok: Some(snmp["enabledV3"] == json!(true) && snmp["enabled"] != json!(true)),
        evidence: format!("v3={} v2c={}", show(&snmp["enabledV3"]), show(&snmp["enabled"])),
    });
    let nf = setting(&settings, "netflow");
    let want = cfg.collector.ipfix.as_ref();
    let want_host = want.and_then(|w| w.host.as_deref()).filter(|h| !h.is_empty());
    let want_port = want.and_then(|w| w.port);
    let server = sv(&nf, "server");
    let nf_ok = nf["enabled"] == json!(true)
        && want_host.is_none_or(|h| server == h)
        && want_port.is_none_or(|p| nf["port"].as_i64() == Some(i64::from(p)));
    out.push(Check {
        id: "P2-ipfix",
        ok: Some(nf_ok),
        evidence: format!(
            "netflow enabled={} version={} port={} destination {}{}",
            show(&nf["enabled"]),
            show(&nf["version"]),
            show(&nf["port"]),
            if server.is_empty() { "EMPTY" } else { "set" },
            if want_host.is_some_and(|h| !server.is_empty() && server != h) {
                " (differs from config)"
            } else {
                ""
            }
        ),
    });
    // With this_controller on, devices log to the controller and ignore the
    // destination address, so the collector never sees a packet.
    let rs = setting(&settings, "rsyslogd");
    let want_sys = cfg
        .collector
        .syslog
        .as_ref()
        .and_then(|w| w.host.as_deref())
        .filter(|h| !h.is_empty());
    let ip = sv(&rs, "ip");
    out.push(Check {
        id: "P2-syslog",
        ok: Some(
            rs["enabled"] == json!(true)
                && !ip.is_empty()
                && rs["this_controller"] != json!(true)
                && want_sys.is_none_or(|h| ip == h),
        ),
        evidence: format!(
            "remote syslog enabled={} destination {} this_controller={}",
            show(&rs["enabled"]),
            if ip.is_empty() { "EMPTY" } else { "set" },
            show(&rs["this_controller"])
        ),
    });
    let usg = setting(&settings, "usg");
    let exp = cfg.expect.tcp_established_timeout;
    out.push(Check {
        id: "X-tcp-timeout",
        ok: Some(exp.is_none_or(|w| usg["tcp_established_timeout"].as_i64() == Some(w))),
        evidence: format!(
            "tcp_established_timeout={} (expected {})",
            show(&usg["tcp_established_timeout"]),
            exp.map(|e| e.to_string()).unwrap_or("undefined".into())
        ),
    });
    out
}

/// Gather the inputs from the console and evaluate.
pub async fn run(m: &Monitor<'_>) -> Result<Vec<Check>, String> {
    let zones = m
        .unifi
        .integration_list(&m.ids, "/firewall/zones")
        .await
        .map_err(|e| e.to_string())?;
    let policies = m
        .unifi
        .integration_list(&m.ids, "/firewall/policies")
        .await
        .map_err(|e| e.to_string())?;
    let nets = networks(m).await?;
    let settings = legacy_settings(m).await;
    Ok(evaluate(m.cfg, &zones, &nets, &policies, settings))
}

/// Networks with the per-network detail the list lacks.
pub async fn networks(m: &Monitor<'_>) -> Result<Vec<Value>, String> {
    let list = m
        .unifi
        .integration_list(&m.ids, "/networks")
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for n in list {
        let id = sv(&n, "id");
        let d = m
            .unifi
            .integration_call(
                &m.ids,
                reqwest::Method::GET,
                &format!("/networks/{}", unifi_client::unifi::enc(&id)),
                None,
            )
            .await
            .map(|(_, v)| v)
            .map_err(|e| e.to_string())?;
        let pick = |k: &str| {
            n.get(k)
                .filter(|v| !v.is_null())
                .or_else(|| d.get(k))
                .cloned()
                .unwrap_or(Value::Null)
        };
        out.push(json!({"id": id, "name": sv(&n, "name"), "zoneId": pick("zoneId"), "vlanId": pick("vlanId"), "enabled": pick("enabled"),
            "hostIpAddress": d.pointer("/ipv4Configuration/hostIpAddress"), "prefixLength": d.pointer("/ipv4Configuration/prefixLength")}));
    }
    Ok(out)
}

/// `rest/setting` rows of the console's legacy API.
pub async fn legacy_settings(m: &Monitor<'_>) -> Result<Vec<Value>, String> {
    match m
        .unifi
        .legacy_call(&m.ids, reqwest::Method::GET, "rest/setting", None)
        .await
    {
        Ok((_, v)) => Ok(v.get("data").and_then(Value::as_array).cloned().unwrap_or_default()),
        Err(unifi_client::UpErr::KeyRejected(s)) => Err(unifi_client::UpErr::KeyRejected(s).to_string()),
        Err(e) => Err(format!("legacy settings read failed: {e}")),
    }
}
