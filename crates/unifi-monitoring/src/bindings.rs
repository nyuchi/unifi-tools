//! Managed firewall bindings into and out of the Monitoring zone.
//!
//! A binding is ONE one-way ALLOW policy named `<prefix><src> -> <dst>:<ports>/<proto>`
//! (or `<prefix><label>`) with return traffic automatic. Nothing but policies
//! carrying the prefix is ever created or deleted here, and nothing writes
//! unless `apply` is true. The policy itself is built by `unifi-client`, the
//! same builder the MCP server's `bind:` bindings use.

use std::net::Ipv4Addr;

use serde_json::Value;
use unifi_client::unifi::{PolicySpec, Proto, ZoneRef, assert_unique_zone_names};

use crate::Monitor;
use crate::config::BindingCfg;

const CLI: &str = "unifi-ops monitoring";
const DESCRIPTION: &str = "managed: monitoring binding (unifi-monitoring)";

#[derive(Debug, Clone, PartialEq)]
pub struct Spec {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ports: Vec<u16>,
    pub proto: Proto,
    pub label: Option<String>,
}

impl Spec {
    pub fn ports_text(&self) -> String {
        self.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
    }

    pub fn from_parts(
        src: &str,
        dst: &str,
        ports: &str,
        proto: Option<&str>,
        label: Option<&str>,
    ) -> Result<Spec, String> {
        let ip = |s: &str| s.parse::<Ipv4Addr>().ok();
        let (Some(src), Some(dst)) = (ip(src), ip(dst)) else {
            return Err("src and dst must be exact IPv4 addresses".into());
        };
        let proto = Proto::parse(proto.unwrap_or("tcp")).ok_or("proto must be tcp, udp or both")?;
        let list: Option<Vec<u16>> = ports
            .split(',')
            .map(|p| {
                if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                    p.parse::<u16>().ok().filter(|n| *n >= 1)
                } else {
                    None
                }
            })
            .collect();
        let ports = list.ok_or("ports must be numbers 1-65535, comma separated")?;
        Ok(Spec {
            src,
            dst,
            ports,
            proto,
            label: label.map(str::to_string),
        })
    }

    pub fn from_cfg(b: &BindingCfg) -> Result<Spec, String> {
        let ports = match &b.ports {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
        Spec::from_parts(&b.src, &b.dst, &ports, b.proto.as_deref(), b.label.as_deref())
    }

    fn flags(&self) -> String {
        format!(
            "{} {} {} --proto {}{}",
            self.src,
            self.dst,
            self.ports_text(),
            self.proto.slug(),
            self.label
                .as_ref()
                .map(|l| format!(" --label {}", serde_json::to_string(l).unwrap_or_default()))
                .unwrap_or_default()
        )
    }
}

pub fn binding_name(prefix: &str, s: &Spec) -> String {
    format!(
        "{prefix}{}",
        s.label
            .clone()
            .unwrap_or_else(|| format!("{} -> {}:{}/{}", s.src, s.dst, s.ports_text(), s.proto.slug()))
    )
}

#[derive(Debug, PartialEq)]
pub struct Outcome {
    /// `create`, `exists`, `dry-run`, `remove` or `absent`.
    pub action: &'static str,
    pub name: String,
    pub summary: Option<String>,
    pub rollback: Option<String>,
}

fn sv(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

pub async fn add(m: &Monitor<'_>, spec: &Spec, apply: bool) -> Result<Outcome, String> {
    let prefix = &m.cfg.monitoring.binding_prefix;
    let name = binding_name(prefix, spec);
    let plan = m
        .unifi
        .plan_binding_with(
            &m.ids,
            &PolicySpec {
                description: DESCRIPTION,
                name: &name,
                src: spec.src,
                dst: spec.dst,
                ports: &spec.ports,
                proto: spec.proto,
            },
            Some(&m.cfg.monitoring.zone_name),
        )
        .await
        .map_err(|e| e.to_string())?;
    let summary = format!(
        "{} {} -> {} {} ports {}/{} [\"{name}\"]",
        plan.src_zone.name,
        spec.src,
        plan.dst_zone.name,
        spec.dst,
        spec.ports_text(),
        spec.proto.slug()
    );
    let rollback = format!("{CLI} bind remove {} --apply", spec.flags());
    let existing = m.unifi.policies(&m.ids).await.map_err(|e| e.to_string())?;
    if existing.iter().any(|p| p.name == name) {
        return Ok(Outcome {
            action: "exists",
            name,
            summary: Some(summary),
            rollback: None,
        });
    }
    if !apply {
        return Ok(Outcome {
            action: "dry-run",
            name,
            summary: Some(summary),
            rollback: Some(rollback),
        });
    }
    m.unifi
        .create_binding_with(&m.ids, prefix, &plan)
        .await
        .map_err(|e| format!("create failed: {e}"))?;
    Ok(Outcome {
        action: "create",
        name,
        summary: Some(summary),
        rollback: Some(rollback),
    })
}

/// `spec` is a full binding spec, or `name` (a label or the full policy name).
pub async fn remove(m: &Monitor<'_>, spec: Option<&Spec>, name: Option<&str>, apply: bool) -> Result<Outcome, String> {
    let prefix = &m.cfg.monitoring.binding_prefix;
    let full = match (name, spec) {
        (Some(n), _) => {
            if n.starts_with(prefix.as_str()) {
                n.to_string()
            } else {
                format!("{prefix}{n}")
            }
        }
        (None, Some(s)) => binding_name(prefix, s),
        _ => return Err("remove needs <src> <dst> <ports> or --name".into()),
    };
    let hits = m
        .unifi
        .find_bindings_with(&m.ids, prefix, &full)
        .await
        .map_err(|e| e.to_string())?;
    if hits.is_empty() {
        return Ok(Outcome {
            action: "absent",
            name: full,
            summary: None,
            rollback: None,
        });
    }
    let rollback = if name.is_some() {
        None
    } else {
        spec.map(|s| format!("{CLI} bind add {} --apply", s.flags()))
    };
    if !apply {
        return Ok(Outcome {
            action: "dry-run",
            name: full,
            summary: None,
            rollback,
        });
    }
    for h in &hits {
        m.unifi
            .delete_policy_with(&m.ids, prefix, h)
            .await
            .map_err(|e| format!("delete failed: {e}"))?;
    }
    Ok(Outcome {
        action: "remove",
        name: full,
        summary: None,
        rollback,
    })
}

pub struct Listed {
    pub name: String,
    pub from: String,
    pub to: String,
    pub enabled: bool,
}

pub async fn list(m: &Monitor<'_>) -> Result<Vec<Listed>, String> {
    let prefix = &m.cfg.monitoring.binding_prefix;
    Ok(m.unifi
        .policies(&m.ids)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|p| p.name.starts_with(prefix.as_str()) && p.origin != "SYSTEM_DEFINED")
        .map(|p| Listed {
            name: p.name,
            from: p.from_zone,
            to: p.to_zone,
            enabled: p.enabled,
        })
        .collect())
}

pub struct Findings<'a> {
    pub into: Vec<&'a Value>,
    pub out: Vec<&'a Value>,
    pub unmanaged_into: Vec<&'a Value>,
    pub unmanaged_out: Vec<&'a Value>,
}

/// Pure: allow policies into/out of the monitoring zone that are not managed
/// bindings. System-defined and disabled policies are not counted.
pub fn isolation_findings<'a>(policies: &'a [Value], mon_zone_id: &str, prefix: &str) -> Findings<'a> {
    let live: Vec<&Value> = policies
        .iter()
        .filter(|p| {
            p.pointer("/action/type").and_then(Value::as_str) == Some("ALLOW")
                && p.get("enabled").and_then(Value::as_bool) != Some(false)
                && p.pointer("/metadata/origin").and_then(Value::as_str) != Some("SYSTEM_DEFINED")
        })
        .collect();
    let into: Vec<&Value> = live
        .iter()
        .copied()
        .filter(|p| p.pointer("/destination/zoneId").and_then(Value::as_str) == Some(mon_zone_id))
        .collect();
    let out: Vec<&Value> = live
        .iter()
        .copied()
        .filter(|p| p.pointer("/source/zoneId").and_then(Value::as_str) == Some(mon_zone_id))
        .collect();
    let unmanaged = |l: &[&'a Value]| {
        l.iter()
            .copied()
            .filter(|p| !sv(p, "name").starts_with(prefix))
            .collect()
    };
    Findings {
        unmanaged_into: unmanaged(&into),
        unmanaged_out: unmanaged(&out),
        into,
        out,
    }
}

pub struct Synced {
    pub results: Vec<Outcome>,
    pub unlisted: Vec<String>,
}

/// Add every binding in the config that is missing. Never deletes.
pub async fn sync(m: &Monitor<'_>, apply: bool) -> Result<Synced, String> {
    let prefix = &m.cfg.monitoring.binding_prefix;
    let mut results = Vec::new();
    let mut wanted = Vec::new();
    for b in &m.cfg.bindings {
        let spec = Spec::from_cfg(b)?;
        wanted.push(binding_name(prefix, &spec));
        results.push(add(m, &spec, apply).await?);
    }
    let unlisted = list(m)
        .await?
        .into_iter()
        .map(|b| b.name)
        .filter(|n| !wanted.contains(n) && !n.ends_with("(Return)"))
        .collect();
    Ok(Synced { results, unlisted })
}

/// Read-only: managed bindings are enabled and logging, and nothing else is
/// allowed in or out of the Monitoring zone.
pub async fn verify(m: &Monitor<'_>) -> Result<Vec<String>, String> {
    let prefix = &m.cfg.monitoring.binding_prefix;
    let zones = m
        .unifi
        .integration_list(&m.ids, "/firewall/zones")
        .await
        .map_err(|e| e.to_string())?;
    let refs: Vec<ZoneRef> = zones
        .iter()
        .map(|z| ZoneRef {
            id: sv(z, "id"),
            name: sv(z, "name"),
        })
        .collect();
    assert_unique_zone_names(&refs)?;
    let mon = refs
        .iter()
        .find(|z| z.name == m.cfg.monitoring.zone_name)
        .ok_or_else(|| {
            format!(
                "no \"{}\" zone: create the zone and network first",
                m.cfg.monitoring.zone_name
            )
        })?;
    let policies = m
        .unifi
        .integration_list(&m.ids, "/firewall/policies")
        .await
        .map_err(|e| e.to_string())?;
    let f = isolation_findings(&policies, &mon.id, prefix);
    let mut problems = Vec::new();
    for p in &f.unmanaged_into {
        problems.push(format!("unmanaged allow into zone: {}", sv(p, "name")));
    }
    for p in &f.unmanaged_out {
        problems.push(format!("unmanaged allow out of zone: {}", sv(p, "name")));
    }
    for p in policies.iter().filter(|p| {
        sv(p, "name").starts_with(prefix.as_str())
            && p.pointer("/metadata/origin").and_then(Value::as_str) != Some("SYSTEM_DEFINED")
    }) {
        if p.get("enabled").and_then(Value::as_bool) == Some(false) {
            problems.push(format!("binding disabled: {}", sv(p, "name")));
        }
        if p.get("loggingEnabled").and_then(Value::as_bool) != Some(true) {
            problems.push(format!("binding not logging: {}", sv(p, "name")));
        }
    }
    let names: Vec<String> = policies.iter().map(|p| sv(p, "name")).collect();
    for b in &m.cfg.bindings {
        let n = binding_name(prefix, &Spec::from_cfg(b)?);
        if !names.contains(&n) {
            problems.push(format!("configured binding missing: {n}"));
        }
    }
    Ok(problems)
}
