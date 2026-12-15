//! Firewall and network operator commands: `bind`, `baseline-policies`,
//! `create-vlans`. (The `mon:` monitoring bindings are in `unifi-monitoring`.) Zones are always resolved through the
//! network that owns an address (never by zone name), and every command
//! refuses to run when two zones share a name.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use reqwest::Method;
use serde_json::{Value, json};
use unifi_client::BIND_PREFIX;
use unifi_client::unifi::{Ids, NetInfo, ZoneRef, assert_unique_zone_names, binding_body, zone_for_ip};

use crate::common::{Ctx, Exit, Res, parse_ports};

fn sv(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Zones and networks of the site.
pub struct Names {
    pub zones: Vec<Value>,
    pub nets: HashMap<String, String>,
    pub zn: HashMap<String, String>,
}

impl Names {
    pub async fn load(c: &Ctx, ids: &Ids) -> Res<Names> {
        let nets = c.unifi.integration_list(ids, "/networks").await?;
        let zones = c.unifi.integration_list(ids, "/firewall/zones").await?;
        Ok(Names {
            nets: nets.iter().map(|n| (sv(n, "id"), sv(n, "name"))).collect(),
            zn: zones.iter().map(|z| (sv(z, "id"), sv(z, "name"))).collect(),
            zones,
        })
    }

    pub fn zone_refs(&self) -> Vec<ZoneRef> {
        self.zones
            .iter()
            .map(|z| ZoneRef {
                id: sv(z, "id"),
                name: sv(z, "name"),
            })
            .collect()
    }

    /// Refuse to go on when two zones share a name.
    pub fn assert_unique(&self) -> Res {
        assert_unique_zone_names(&self.zone_refs()).map_err(|e| Exit::new(2, format!("REFUSING TO RUN: {e}")))
    }

    pub fn zone(&self, id: &str) -> String {
        self.zn.get(id).cloned().unwrap_or_default()
    }
}

async fn policies(c: &Ctx, ids: &Ids) -> Res<Vec<Value>> {
    Ok(c.unifi.integration_list(ids, "/firewall/policies").await?)
}

fn ip_items(ips: &[&str]) -> Value {
    json!({"type": "IP_ADDRESSES", "matchOpposite": false,
        "items": ips.iter().map(|v| json!({"type": "IP_ADDRESS", "value": v})).collect::<Vec<_>>()})
}

fn port_items(ports: &[u16]) -> Value {
    json!({"type": "PORTS", "matchOpposite": false,
        "items": ports.iter().map(|v| json!({"type": "PORT_NUMBER", "value": v})).collect::<Vec<_>>()})
}

// ---------------------------------------------------------------- bind

/// `bind add|remove|list|check`: the only way Apps (VLAN 20) and Workloads (VLAN 10) talk to each other.
pub async fn bind(c: &Ctx, args: &[String], dry: bool) -> Res {
    let ids = c.ids().await?;
    let names = Names::load(c, &ids).await?;
    names.assert_unique()?;
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let (a, b, p, label) = (args.get(1), args.get(2), args.get(3), args.get(4));
    let infos = if matches!(cmd, "check" | "add") {
        c.unifi.net_infos(&ids).await?
    } else {
        Vec::new()
    };
    if cmd == "check" {
        for n in &infos {
            println!(
                "{:<22} {}/{}  zone {}",
                n.name,
                n.host_ip.map(|i| i.to_string()).unwrap_or_default(),
                n.prefix.map(|p| p.to_string()).unwrap_or_default(),
                names.zone(&n.zone_id)
            );
        }
        println!("{} zones, names unique", names.zones.len());
    }
    if cmd == "add" {
        let (Some(a), Some(b), Some(p)) = (a, b, p) else {
            return Err(Exit::new(1, "usage: add <client-ip> <server-ip> <ports> [label]"));
        };
        let (sz, dz) = zones_of(a, b, &infos, &names)?;
        if sz.id == dz.id {
            return Err(Exit::new(1, "same zone: no binding needed"));
        }
        let ports = parse_ports(p).ok_or_else(|| Exit::new(1, "ports must be numbers"))?;
        let name = format!(
            "{BIND_PREFIX}{}",
            label.cloned().unwrap_or_else(|| format!("{a} -> {b}:{p}"))
        );
        let body = binding_body(&name, &sz, &dz, ip(a)?, ip(b)?, &ports);
        if dry {
            println!(
                "DRY RUN: {} ({}) {a} -> {} ({}) {b} ports {p}  [\"{name}\"]",
                sz.name, sz.id, dz.name, dz.id
            );
            return Ok(());
        }
        let r = c.call(&ids, Method::POST, "/firewall/policies", Some(&body)).await?;
        if r.ok() {
            println!("bound: {} {a} -> {} {b} ports {p}  [\"{name}\"]", sz.name, dz.name);
        } else {
            println!("FAILED {} {}", r.status, r.text);
        }
    }
    if cmd == "remove" {
        let Some(a) = a else {
            return Err(Exit::new(1, "usage: remove <label-or-policy-name>"));
        };
        let want = if a.starts_with(BIND_PREFIX) {
            a.clone()
        } else {
            format!("{BIND_PREFIX}{a}")
        };
        let hit = c.unifi.find_bindings(&ids, &want).await?;
        if hit.is_empty() {
            return Err(Exit::new(1, format!("no such binding: {want}")));
        }
        for h in hit {
            c.unifi.delete_policy(&ids, &h).await?;
            println!("removed {} 200", h.name);
        }
    }
    if matches!(cmd, "list" | "add" | "remove") {
        let all: Vec<Value> = policies(c, &ids)
            .await?
            .into_iter()
            .filter(|x| sv(x, "name").starts_with(BIND_PREFIX))
            .collect();
        println!("{} service binding(s):", all.len());
        for x in all {
            println!(
                "  {} -> {}  {}",
                names.zone(x.pointer("/source/zoneId").and_then(Value::as_str).unwrap_or("")),
                names.zone(x.pointer("/destination/zoneId").and_then(Value::as_str).unwrap_or("")),
                sv(&x, "name")
            );
        }
    }
    Ok(())
}

fn ip(s: &str) -> Res<Ipv4Addr> {
    s.parse()
        .map_err(|_| Exit::new(1, format!("{s} is not an IPv4 address")))
}

fn zones_of(a: &str, b: &str, infos: &[NetInfo], names: &Names) -> Res<(ZoneRef, ZoneRef)> {
    let z = names.zone_refs();
    let sz = zone_for_ip(ip(a)?, infos, &z).map_err(Exit::from)?;
    let dz = zone_for_ip(ip(b)?, infos, &z).map_err(Exit::from)?;
    Ok((sz, dz))
}

// ---------------------------------------------------------------- baseline-policies

/// What `baseline-policies` and `create-vlans` read: the VLANs to create and the
/// policies that make up the segmentation. Nothing about a particular network is
/// built in; see `examples/baseline.example.json`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Baseline {
    #[serde(default)]
    pub vlans: Vec<VlanDef>,
    #[serde(default)]
    pub policies: Vec<PolicyDef>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct VlanDef {
    pub zone: String,
    pub name: String,
    pub vlan: u32,
    /// First three octets of the /24, for example `192.0.2`.
    pub base: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct SideDef {
    pub zone: String,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct PolicyDef {
    pub name: String,
    pub src: SideDef,
    pub dst: SideDef,
    #[serde(default)]
    pub block: bool,
    /// Allow return traffic (default true).
    #[serde(rename = "return")]
    pub ret: Option<bool>,
    #[serde(default)]
    pub ipv6: bool,
    /// `TCP_UDP`, `TCP` or `UDP`; omitted means any protocol.
    pub proto: Option<String>,
}

impl Baseline {
    pub fn load(path: &std::path::Path) -> Res<Baseline> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            Exit::new(
                1,
                format!(
                    "cannot read {}: {:?}. Copy examples/baseline.example.json and edit it.",
                    path.display(),
                    e.kind()
                ),
            )
        })?;
        serde_json::from_str(&text).map_err(|e| Exit::new(1, format!("{}: {e}", path.display())))
    }
}

struct Side<'a> {
    zone: &'a str,
    ip: Vec<&'a str>,
    ports: Vec<u16>,
}

#[derive(Default)]
struct Opt<'a> {
    block: bool,
    ret: Option<bool>,
    v6: bool,
    proto: Option<&'a str>,
}

fn mk(z: &HashMap<String, String>, name: &str, src: Side, dst: Side, o: Opt) -> Res<Value> {
    let zone = |s: &Side| -> Res<Value> {
        let id = z
            .get(s.zone)
            .ok_or_else(|| Exit::new(2, format!("no zone named {}", s.zone)))?;
        let mut v = json!({"zoneId": id});
        if !s.ip.is_empty() || !s.ports.is_empty() {
            let mut tf = json!({"type": if !s.ip.is_empty() { "IP_ADDRESS" } else { "PORT" }});
            if !s.ip.is_empty() {
                tf["ipAddressFilter"] = ip_items(&s.ip);
            }
            if !s.ports.is_empty() {
                tf["portFilter"] = port_items(&s.ports);
            }
            v["trafficFilter"] = tf;
        }
        Ok(v)
    };
    let mut scope = json!({"ipVersion": if o.v6 { "IPV4_AND_IPV6" } else { "IPV4" }});
    if let Some(p) = o.proto {
        scope["protocolFilter"] = json!({"type": "PRESET", "preset": {"name": p}});
    }
    Ok(json!({
        "name": name, "description": "managed: vlan-segmentation", "enabled": true, "loggingEnabled": false,
        "action": if o.block { json!({"type": "BLOCK"}) } else { json!({"type": "ALLOW", "allowReturnTraffic": o.ret.unwrap_or(true)}) },
        "source": zone(&src)?, "destination": zone(&dst)?, "ipProtocolScope": scope,
    }))
}

/// The wanted baseline policies, by name and body.
pub fn baseline_wanted(z: &HashMap<String, String>, b: &Baseline) -> Res<Vec<Value>> {
    fn side(s: &SideDef) -> Side<'_> {
        Side {
            zone: s.zone.as_str(),
            ip: s.ips.iter().map(String::as_str).collect(),
            ports: s.ports.clone(),
        }
    }
    b.policies
        .iter()
        .map(|p| {
            mk(
                z,
                &p.name,
                side(&p.src),
                side(&p.dst),
                Opt {
                    block: p.block,
                    ret: p.ret,
                    v6: p.ipv6,
                    proto: p.proto.as_deref(),
                },
            )
        })
        .collect()
}

/// `baseline-policies [build|list]`: create the missing baseline policies, then print the VLAN policies in evaluation order.
pub async fn baseline_policies(c: &Ctx, base: &Baseline, mode: &str) -> Res {
    let ids = c.ids().await?;
    let names = Names::load(c, &ids).await?;
    let z: HashMap<String, String> = names.zones.iter().map(|x| (sv(x, "name"), sv(x, "id"))).collect();
    if mode == "build" {
        let want = baseline_wanted(&z, base)?;
        let existing: Vec<String> = policies(c, &ids).await?.iter().map(|p| sv(p, "name")).collect();
        for p in want {
            let name = sv(&p, "name");
            if existing.contains(&name) {
                println!("exists {name}");
                continue;
            }
            let r = c.call(&ids, Method::POST, "/firewall/policies", Some(&p)).await?;
            println!(
                "{} {name} {}",
                if r.ok() { "ok  " } else { "FAIL" },
                if r.ok() { String::new() } else { r.text.clone() }
            );
            if !r.ok() {
                return Err(Exit::new(1, ""));
            }
        }
    }
    let in_scope = |zid: &str| matches!(names.zone(zid).as_str(), "Workloads" | "Apps");
    let mut all: Vec<Value> = policies(c, &ids)
        .await?
        .into_iter()
        .filter(|p| {
            p.pointer("/metadata/origin").and_then(Value::as_str) == Some("USER_DEFINED")
                && (in_scope(p.pointer("/source/zoneId").and_then(Value::as_str).unwrap_or(""))
                    || in_scope(p.pointer("/destination/zoneId").and_then(Value::as_str).unwrap_or("")))
        })
        .collect();
    all.sort_by_key(|p| p.get("index").and_then(Value::as_i64).unwrap_or(0));
    println!("== VLAN policies (evaluation order):");
    for p in all {
        println!(
            "  {}  {} {:<5} {} -> {}  \"{}\"",
            p.get("index").map(|i| i.to_string()).unwrap_or_default(),
            if p.get("enabled").and_then(Value::as_bool) == Some(true) {
                "on "
            } else {
                "OFF"
            },
            p.pointer("/action/type").and_then(Value::as_str).unwrap_or(""),
            names.zone(p.pointer("/source/zoneId").and_then(Value::as_str).unwrap_or("")),
            names.zone(p.pointer("/destination/zoneId").and_then(Value::as_str).unwrap_or("")),
            sv(&p, "name")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- create-vlans

/// The VLAN network body.
pub fn vlan_body(name: &str, vlan: u32, zone_id: &str, base: &str) -> Value {
    json!({
        "management": "GATEWAY", "name": name, "enabled": true, "vlanId": vlan, "zoneId": zone_id,
        "isolationEnabled": false, "internetAccessEnabled": true, "mdnsForwardingEnabled": false, "cellularBackupEnabled": false,
        "ipv4Configuration": {
            "autoScaleEnabled": false, "hostIpAddress": format!("{base}.1"), "prefixLength": 24,
            "dhcpConfiguration": {"mode": "SERVER", "ipAddressRange": {"start": format!("{base}.100"), "stop": format!("{base}.250")},
                "leaseTimeSeconds": 86400, "pingConflictDetectionEnabled": true},
        },
    })
}

/// `create-vlans`: the Workloads (10) and Apps (20) networks and zones, rolled back if the policy list breaks.
pub async fn create_vlans(c: &Ctx, base: &Baseline) -> Res {
    let ids = c.ids().await?;
    let ids_ref = &ids;
    let list_ok = || async move {
        c.call(ids_ref, Method::GET, "/firewall/policies?limit=200", None)
            .await
            .map(|r| r.status == 200)
    };
    let mut created: Vec<(&'static str, String)> = Vec::new();
    let rollback = |created: Vec<(&'static str, String)>| async move {
        for (k, id) in created.into_iter().rev() {
            let path = if k == "zone" {
                format!("/firewall/zones/{id}")
            } else {
                format!("/networks/{id}")
            };
            let _ = c.call(ids_ref, Method::DELETE, &path, None).await;
        }
    };
    for d in &base.vlans {
        let names = Names::load(c, &ids).await?;
        if names.nets.values().any(|n| *n == d.name) {
            println!("exists network {}", d.name);
            continue;
        }
        let zone_id = match names.zones.iter().find(|z| sv(z, "name") == d.zone.as_str()) {
            Some(z) => sv(z, "id"),
            None => {
                let r = c
                    .call(
                        &ids,
                        Method::POST,
                        "/firewall/zones",
                        Some(&json!({"name": &d.zone, "networkIds": []})),
                    )
                    .await?;
                println!("zone {} {}", d.zone, r.status);
                let id = sv(&r.json, "id");
                created.push(("zone", id.clone()));
                id
            }
        };
        println!(
            "policy list after empty zone: {}",
            if list_ok().await? { "OK" } else { "BROKEN" }
        );
        let r = c
            .call(
                &ids,
                Method::POST,
                "/networks",
                Some(&vlan_body(&d.name, d.vlan, &zone_id, &d.base)),
            )
            .await?;
        println!(
            "network {} vlan {} -> {} {}",
            d.name,
            d.vlan,
            r.status,
            if r.ok() {
                format!("id {}", sv(&r.json, "id"))
            } else {
                r.text.clone()
            }
        );
        if !r.ok() {
            rollback(created).await;
            println!("ROLLED BACK");
            return Err(Exit::new(2, ""));
        }
        created.push(("network", sv(&r.json, "id")));
        let ok = list_ok().await?;
        println!("policy list after network: {}", if ok { "OK" } else { "BROKEN" });
        if !ok {
            rollback(created).await;
            println!("ROLLED BACK");
            return Err(Exit::new(3, ""));
        }
    }
    let n = Names::load(c, &ids).await?;
    let line: Vec<String> = n
        .zones
        .iter()
        .map(|z| {
            let nets: Vec<String> = z
                .get("networkIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|i| n.nets.get(i).cloned().unwrap_or_default())
                .collect();
            format!("{}[{}]", sv(z, "name"), nets.join("+"))
        })
        .collect();
    println!("zones: {}", line.join("  "));
    Ok(())
}
