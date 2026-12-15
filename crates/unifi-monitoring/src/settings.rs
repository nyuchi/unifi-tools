//! Idempotent, dry-run-by-default changes to the controller settings that
//! monitoring needs: SNMPv3, IPFIX export, remote syslog, TCP timeout.
//!
//! They live in the controller's legacy settings API, one object per key:
//! `GET rest/setting` and `PUT rest/setting/<key>/<_id>` with the merged object.
//! Secrets (the SNMPv3 passphrase) come from the environment, are sent to the
//! controller and are never printed, logged or put in a rollback command.

use reqwest::Method;
use serde_json::{Map, Value, json};
use unifi_client::env::Env;

use crate::Monitor;
use crate::checks::legacy_settings;

const CLI: &str = "unifi-ops monitoring";
pub const SETTABLE_KEYS: [&str; 4] = ["snmp", "netflow", "rsyslogd", "usg"];
pub const PROFILES: [&str; 4] = ["snmpv3", "ipfix", "syslog", "tcp-timeout"];

pub fn is_secret_field(f: &str) -> bool {
    let l = f.to_ascii_lowercase();
    ["pass", "secret", "community", "token", "psk", "apikey", "api_key"]
        .iter()
        .any(|k| l.contains(k))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub field: String,
    pub from: Value,
    pub to: Value,
}

#[derive(Debug, PartialEq)]
pub struct SettingResult {
    pub key: String,
    pub changes: Vec<Change>,
    pub missing: Vec<String>,
    /// `unchanged`, `dry-run` or `applied`.
    pub action: &'static str,
    pub rollback: Vec<String>,
}

pub fn describe_change(c: &Change) -> String {
    let show = |v: &Value| {
        if is_secret_field(&c.field) {
            "<redacted>".to_string()
        } else {
            v.to_string()
        }
    };
    format!("{}: {} -> {}", c.field, show(&c.from), show(&c.to))
}

/// A secret from `NAME` or from the file named by `NAME_FILE`, trimmed.
pub fn read_secret(env: &Env, name: &str) -> Result<Option<String>, String> {
    if let Some(f) = env.get(&format!("{name}_FILE")) {
        return std::fs::read_to_string(&f)
            .map(|s| Some(s.trim().to_string()))
            .map_err(|e| format!("cannot read {name}_FILE: {:?}", e.kind()));
    }
    Ok(env.get(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
}

async fn netflow_network_ids(m: &Monitor<'_>) -> Result<Vec<Value>, String> {
    let (_, v) = m
        .unifi
        .legacy_call(&m.ids, Method::GET, "rest/networkconf", None)
        .await
        .map_err(|e| format!("legacy networks read failed: {e}"))?;
    let nets: Vec<Value> = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    let names = &m.cfg.netflow.network_names;
    let name = |n: &Value| n.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    let pick: Vec<&Value> = if names.is_empty() {
        nets.iter()
            .filter(|n| {
                n.get("purpose").and_then(Value::as_str) == Some("corporate")
                    && name(n) != m.cfg.monitoring.network_name
            })
            .collect()
    } else {
        nets.iter().filter(|n| names.contains(&name(n))).collect()
    };
    if !names.is_empty() && pick.len() != names.len() {
        return Err("netflow.networkNames lists a network that does not exist".into());
    }
    let mut ids: Vec<String> = pick
        .iter()
        .filter_map(|n| n.get("_id").and_then(Value::as_str).map(str::to_string))
        .collect();
    ids.sort();
    Ok(ids.into_iter().map(Value::String).collect())
}

/// The setting key and the desired field values of a profile. Fields not
/// listed are left alone.
pub async fn desired(m: &Monitor<'_>, env: &Env, profile: &str) -> Result<(&'static str, Map<String, Value>), String> {
    let cfg = m.cfg;
    let mut d = Map::new();
    let key = match profile {
        "snmpv3" => {
            d.insert("enabledV3".into(), json!(true));
            d.insert("enabled".into(), json!(false));
            if let Some(u) = &cfg.snmp.username {
                d.insert("username".into(), json!(u));
            }
            if let Some(p) = read_secret(env, "UNIFI_SNMP_V3_PASSPHRASE")? {
                d.insert("x_password".into(), json!(p));
            }
            "snmp"
        }
        "ipfix" => {
            let c = cfg
                .collector
                .ipfix
                .as_ref()
                .and_then(|c| c.host.clone())
                .ok_or("collector.ipfix.host is not configured")?;
            d.insert("enabled".into(), json!(true));
            d.insert("version".into(), json!(10));
            d.insert("server".into(), json!(c));
            d.insert(
                "port".into(),
                json!(cfg.collector.ipfix.as_ref().and_then(|c| c.port).unwrap_or(2055)),
            );
            if let Some(r) = cfg.netflow.refresh_rate {
                d.insert("refresh_rate".into(), json!(r));
            }
            if let Some(r) = cfg.netflow.export_frequency {
                d.insert("export_frequency".into(), json!(r));
            }
            d.insert("network_ids".into(), Value::Array(netflow_network_ids(m).await?));
            "netflow"
        }
        "syslog" => {
            let c = cfg
                .collector
                .syslog
                .as_ref()
                .and_then(|c| c.host.clone())
                .ok_or("collector.syslog.host is not configured")?;
            // this_controller must be false: when true, devices log to the
            // controller and ignore the destination address.
            d.insert("enabled".into(), json!(true));
            d.insert("ip".into(), json!(c));
            d.insert(
                "port".into(),
                json!(cfg.collector.syslog.as_ref().and_then(|c| c.port).unwrap_or(514)),
            );
            d.insert("this_controller".into(), json!(false));
            "rsyslogd"
        }
        "tcp-timeout" => {
            let t = cfg
                .expect
                .tcp_established_timeout
                .ok_or("expect.tcpEstablishedTimeout is not configured")?;
            d.insert("tcp_established_timeout".into(), json!(t));
            "usg"
        }
        other => return Err(format!("unknown profile {other}: {}", PROFILES.join(", "))),
    };
    Ok((key, d))
}

/// Compute (and when `apply` is true perform) one settings change.
pub async fn apply_setting(
    m: &Monitor<'_>,
    key: &str,
    desired: &Map<String, Value>,
    apply: bool,
) -> Result<SettingResult, String> {
    let settings = legacy_settings(m).await?;
    let cur = settings
        .iter()
        .find(|s| s.get("key").and_then(Value::as_str) == Some(key))
        .ok_or_else(|| format!("setting \"{key}\" not found on this controller"))?;
    let missing: Vec<String> = desired
        .keys()
        .filter(|f| cur.get(f.as_str()).is_none())
        .cloned()
        .collect();
    let mut changes = Vec::new();
    for (field, to) in desired {
        let from = cur.get(field.as_str()).cloned().unwrap_or(Value::Null);
        if from == *to {
            continue;
        }
        // Secret values are redacted in the result so nothing downstream can print them.
        let hide = is_secret_field(field);
        changes.push(Change {
            field: field.clone(),
            from: if hide { json!("<redacted>") } else { from },
            to: if hide { json!("<redacted>") } else { to.clone() },
        });
    }
    let mut res = SettingResult {
        key: key.into(),
        changes,
        missing,
        action: "unchanged",
        rollback: vec![],
    };
    if res.changes.is_empty() {
        return Ok(res);
    }
    let safe: Vec<&Change> = res
        .changes
        .iter()
        .filter(|c| !is_secret_field(&c.field) && cur.get(c.field.as_str()).is_some())
        .collect();
    let secret: Vec<&str> = res
        .changes
        .iter()
        .filter(|c| is_secret_field(&c.field))
        .map(|c| c.field.as_str())
        .collect();
    if !safe.is_empty() {
        res.rollback.push(format!(
            "{CLI} settings set {key} {} --apply",
            safe.iter()
                .map(|c| format!("{}={}", c.field, c.from))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    if !secret.is_empty() {
        res.rollback.push(format!(
            "restore {} on \"{key}\" from your own backup (not printed)",
            secret.join(", ")
        ));
    }
    if !apply {
        res.action = "dry-run";
        return Ok(res);
    }
    let mut merged = cur.as_object().cloned().unwrap_or_default();
    merged.extend(desired.clone());
    let id = cur.get("_id").and_then(Value::as_str).unwrap_or("");
    m.unifi
        .legacy_call(
            &m.ids,
            Method::PUT,
            &format!("rest/setting/{key}/{id}"),
            Some(&Value::Object(merged)),
        )
        .await
        .map_err(|e| format!("PUT {key} failed: {e}"))?;
    res.action = "applied";
    Ok(res)
}

pub async fn apply_profile(m: &Monitor<'_>, env: &Env, profile: &str, apply: bool) -> Result<SettingResult, String> {
    let (key, d) = desired(m, env, profile).await?;
    apply_setting(m, key, &d, apply).await
}

/// `field=value` pairs: the value is JSON when it parses, else a string.
pub fn parse_pairs(pairs: &[String]) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for p in pairs {
        let i = p
            .find('=')
            .filter(|i| *i >= 1)
            .ok_or_else(|| format!("expected field=value, got \"{p}\""))?;
        let raw = &p[i + 1..];
        out.insert(
            p[..i].to_string(),
            serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string())),
        );
    }
    Ok(out)
}

pub async fn set_fields(m: &Monitor<'_>, key: &str, pairs: &[String], apply: bool) -> Result<SettingResult, String> {
    if !SETTABLE_KEYS.contains(&key) {
        return Err(format!("key must be one of: {}", SETTABLE_KEYS.join(", ")));
    }
    let d = parse_pairs(pairs)?;
    let secret: Vec<&str> = d.keys().map(String::as_str).filter(|f| is_secret_field(f)).collect();
    if !secret.is_empty() {
        return Err(format!(
            "refusing to set secret field(s) {} from the command line",
            secret.join(", ")
        ));
    }
    apply_setting(m, key, &d, apply).await
}

/// Current monitoring-relevant settings with secret fields redacted.
pub async fn show(m: &Monitor<'_>) -> Result<Value, String> {
    let settings = legacy_settings(m).await?;
    let mut out = Map::new();
    for k in SETTABLE_KEYS {
        let Some(s) = settings
            .iter()
            .find(|x| x.get("key").and_then(Value::as_str) == Some(k))
        else {
            continue;
        };
        let obj: Map<String, Value> = s
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(f, _)| !["_id", "site_id"].contains(&f.as_str()))
            .map(|(f, v)| {
                (
                    f.clone(),
                    if is_secret_field(f) {
                        json!("<redacted>")
                    } else {
                        v.clone()
                    },
                )
            })
            .collect();
        out.insert(k.into(), Value::Object(obj));
    }
    Ok(Value::Object(out))
}
