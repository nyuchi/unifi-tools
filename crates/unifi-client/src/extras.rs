//! Reads the poller, the CLI and the dashboard need on top of the MCP tools:
//! API status, live device stats, port profiles, the firewall overview, security
//! events, and raw calls for the operator scripts. Field names are camelCase so
//! the JSON matches what the dashboard has always consumed.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use reqwest::Method;
use serde::Serialize;
use serde_json::{Value, json};

use crate::unifi::{Ids, R, Unifi, UpErr, enc, os, s};

fn rows(v: &Value) -> Vec<Value> {
    v.get("data").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn fnum(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(t) => t.trim().parse().ok(),
        _ => None,
    }
}

fn g(v: &Value, k: &str) -> Option<f64> {
    v.get(k).and_then(fnum)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiStatus {
    pub ok: bool,
    pub base_url: String,
    pub latency_ms: u64,
    pub site_count: usize,
    pub host_count: usize,
    pub device_count: usize,
    pub online_devices: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsolePort {
    pub idx: i64,
    pub name: String,
    pub up: bool,
    pub speed_mbps: f64,
    pub poe: bool,
    pub poe_watts: Option<f64>,
    pub is_uplink: bool,
    pub profile_id: String,
    pub peer_mac: String,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleRadio {
    pub band: String,
    pub channel: Option<f64>,
    pub stations: i64,
    pub utilization: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WanStat {
    pub ip: String,
    pub speed_mbps: f64,
    pub up: bool,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
}

/// Live device stats from the console's `stat/device`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStat {
    pub mac: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub model: String,
    pub version: String,
    pub uptime_sec: f64,
    pub cpu: Option<f64>,
    pub mem: Option<f64>,
    pub temp_c: Option<f64>,
    pub stations: i64,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub wan: Option<WanStat>,
    pub radios: Vec<ConsoleRadio>,
    pub ports: Vec<ConsolePort>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallZoneSummary {
    pub id: String,
    pub name: String,
    pub networks: Vec<String>,
    pub system: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicySummary {
    pub name: String,
    pub enabled: bool,
    pub action: String,
    pub from: String,
    pub to: String,
    pub origin: String,
}

/// User-defined and derived policies only; `system_count` counts the built-ins.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallOverview {
    pub zones: Vec<FirewallZoneSummary>,
    pub policies: Vec<FirewallPolicySummary>,
    pub system_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatEndpoint {
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    pub local: bool,
}

/// One security event (intrusion prevention or firewall block) from the
/// console's v2 system log.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatEvent {
    pub id: String,
    /// Epoch milliseconds.
    pub t: i64,
    pub event: String,
    pub key: String,
    /// `ips`, `firewall` or `other`.
    pub kind: String,
    pub severity: String,
    pub src: ThreatEndpoint,
    pub dst: ThreatEndpoint,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// How `trigger` was found: `log` (the entry names it), `flow` (the
    /// traffic flow with the same parties, nearest in time) or absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_from: Option<&'static str>,
    /// The console's category for the rule, when it gives one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Where the event was read: `security_log` or `traffic_flows`.
    pub recorded_in: &'static str,
    /// `internal`, `inbound`, `outbound` or `external`.
    pub scope: String,
    /// The console's other named parameters (for an intrusion event: the rule,
    /// category or signature), by the console's own names. Firmware versions
    /// name these differently, so they are passed on rather than guessed at.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

impl ThreatEvent {
    /// What the console did, read from the event and its key: `blocked`,
    /// `detected` (seen, not stopped) or `unknown`.
    pub fn action(&self) -> &'static str {
        let has = |w: &str| self.event.to_uppercase().contains(w) || self.key.to_uppercase().contains(w);
        if has("BLOCK") {
            "blocked"
        } else if has("DETECT") {
            "detected"
        } else {
            "unknown"
        }
    }
}

pub use crate::net::is_private_address;

fn threat_endpoint(params: &Value, side: &str) -> ThreatEndpoint {
    for kind in ["CLIENT", "DEVICE", "IP"] {
        let Some(raw) = params.get(format!("{side}_{kind}")).filter(|r| r.is_object()) else {
            continue;
        };
        if kind == "IP" {
            let ip = os(raw, "id").or_else(|| os(raw, "name")).unwrap_or_default();
            return ThreatEndpoint {
                label: os(raw, "name")
                    .or_else(|| (!ip.is_empty()).then(|| ip.clone()))
                    .unwrap_or("unknown".into()),
                ip: (!ip.is_empty()).then_some(ip),
                mac: None,
                local: false,
            };
        }
        let mac = os(raw, "id");
        return ThreatEndpoint {
            label: os(raw, "hostname")
                .or_else(|| os(raw, "name"))
                .or_else(|| mac.clone())
                .unwrap_or("unknown".into()),
            ip: os(raw, "ip"),
            mac,
            local: true,
        };
    }
    ThreatEndpoint {
        label: "unknown".into(),
        ip: None,
        mac: None,
        local: false,
    }
}

/// Longest detail value kept, in characters, and most details per event.
const MAX_DETAIL: usize = 200;
const MAX_DETAILS: usize = 12;

/// Parameters other than the two endpoints and the trigger, as text.
fn threat_details(params: &Value) -> BTreeMap<String, String> {
    let Some(m) = params.as_object() else {
        return BTreeMap::new();
    };
    m.iter()
        .filter(|(k, _)| !k.starts_with("SRC_") && !k.starts_with("DST_") && k.as_str() != "TRIGGER")
        .filter_map(|(k, v)| {
            let text = match v {
                Value::String(t) => t.clone(),
                Value::Number(n) => n.to_string(),
                Value::Object(_) => os(v, "name").or_else(|| os(v, "id"))?,
                _ => return None,
            };
            let text: String = text.trim().chars().take(MAX_DETAIL).collect();
            (!text.is_empty()).then(|| (k.chars().take(64).collect(), text))
        })
        .take(MAX_DETAILS)
        .collect()
}

fn internal(e: &ThreatEndpoint) -> bool {
    e.local || e.ip.as_deref().is_some_and(is_private_address)
}

fn scope(src_internal: bool, dst_internal: bool) -> &'static str {
    match (src_internal, dst_internal) {
        (true, true) => "internal",
        (false, true) => "inbound",
        (true, false) => "outbound",
        (false, false) => "external",
    }
}

pub fn normalize_threat(row: &Value) -> ThreatEvent {
    let params = row.get("parameters").cloned().unwrap_or(Value::Null);
    let key = s(row, "key");
    let event = s(row, "event");
    let sub = s(row, "subcategory");
    let src = threat_endpoint(&params, "SRC");
    let dst = threat_endpoint(&params, "DST");
    let kind = if sub == "SECURITY_INTRUSION_PREVENTION" || event.starts_with("THREAT") {
        "ips"
    } else if sub == "SECURITY_FIREWALL" || event == "BLOCKED_BY_FIREWALL" || key.starts_with("TRAFFIC_BLOCKED") {
        "firewall"
    } else {
        "other"
    };
    let (si, di) = (internal(&src), internal(&dst));
    let t = row.get("timestamp").and_then(Value::as_i64).unwrap_or(0);
    let trigger = params
        .pointer("/TRIGGER/name")
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
        .map(str::to_string);
    ThreatEvent {
        id: os(row, "id").unwrap_or_else(|| format!("{t}-{key}")),
        t,
        event,
        key,
        kind: kind.into(),
        severity: os(row, "severity").unwrap_or_else(|| "UNKNOWN".into()).to_uppercase(),
        trigger_from: trigger.as_ref().map(|_| "log"),
        trigger,
        category: None,
        recorded_in: "security_log",
        scope: scope(si, di).into(),
        details: threat_details(&params),
        src,
        dst,
    }
}

const MAX_THREAT_PAGES: i64 = 10;
const THREAT_PAGE_SIZE: i64 = 100;
/// The most events [`Unifi::security_events`] reads; a result this long may be cut.
pub const MAX_THREAT_EVENTS: usize = (MAX_THREAT_PAGES * THREAT_PAGE_SIZE) as usize;

// ---- the rule behind an intrusion event ------------------------------------------------
//
// The security log says who, when and how severe, but on current consoles not
// which rule matched. The traffic flows do: each intrusion-prevention match is a
// policy on the flow. The two records share no id, so they are joined on the
// parties and the time.

/// An intrusion-prevention match, from one traffic flow.
#[derive(Debug, Clone)]
struct FlowHit {
    id: String,
    t: i64,
    rule: Option<String>,
    category: Option<String>,
    blocked: bool,
    risk: String,
    src: ThreatEndpoint,
    dst: ThreatEndpoint,
}

/// How far apart the log's and the flow's times for one detection may be. The
/// console writes the log entry up to about five minutes after the detection.
const FLOW_MATCH_MS: i64 = 10 * 60_000;
/// Matches this close to the nearest one are one moment: several rules can fire on it.
const FLOW_TIE_MS: i64 = 2_000;

fn flow_endpoint(v: &Value) -> ThreatEndpoint {
    let text = |k: &str| os(v, k).map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    let (ip, mac) = (text("ip"), text("mac"));
    ThreatEndpoint {
        label: text("client_name")
            .or_else(|| text("host_name"))
            .or_else(|| ip.clone())
            .or_else(|| mac.clone())
            .unwrap_or("unknown".into()),
        local: mac.is_some(),
        ip,
        mac,
    }
}

/// The flow as an intrusion match, or `None` when no such rule matched it.
fn flow_hit(row: &Value) -> Option<FlowHit> {
    let matched: Vec<&Value> = row
        .get("policies")?
        .as_array()?
        .iter()
        .filter(|p| s(p, "type") == "INTRUSION_PREVENTION")
        .collect();
    let first = matched.first()?;
    let clip = |t: String| t.trim().chars().take(MAX_DETAIL).collect::<String>();
    let mut names: Vec<String> = vec![];
    for n in matched.iter().filter_map(|p| os(p, "name")).map(clip) {
        if !n.is_empty() && !names.contains(&n) {
            names.push(n);
        }
    }
    let end = |k: &str| flow_endpoint(row.get(k).unwrap_or(&Value::Null));
    Some(FlowHit {
        id: s(row, "id"),
        t: row.get("time").and_then(Value::as_i64)?,
        rule: (!names.is_empty()).then(|| names.join(" or ")),
        category: os(first, "ips_category").map(clip).filter(|c| !c.is_empty()),
        blocked: s(row, "action").to_uppercase().starts_with("BLOCK"),
        risk: os(row, "risk").unwrap_or_else(|| "UNKNOWN".into()).to_uppercase(),
        src: end("source"),
        dst: end("destination"),
    })
}

fn same_party(a: &ThreatEndpoint, b: &ThreatEndpoint) -> bool {
    let eq = |x: &Option<String>, y: &Option<String>| match (x, y) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    };
    eq(&a.mac, &b.mac) || eq(&a.ip, &b.ip)
}

/// The same two parties, in either direction: the log names the sender of the
/// offending packet first, a flow the side that opened the connection.
fn same_parties(e: &ThreatEvent, f: &FlowHit) -> bool {
    (same_party(&e.src, &f.src) && same_party(&e.dst, &f.dst))
        || (same_party(&e.src, &f.dst) && same_party(&e.dst, &f.src))
}

/// When the console detected it. The log's own time is when the entry was
/// written; `INITIATOR_ID` is an object id, whose first four bytes are the
/// second the detection was recorded.
fn detected_at(e: &ThreatEvent) -> i64 {
    e.details
        .get("INITIATOR_ID")
        .filter(|id| id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|id| i64::from_str_radix(&id[..8], 16).ok())
        .map(|secs| secs * 1000)
        .filter(|t| (e.t - t).abs() <= FLOW_MATCH_MS)
        .unwrap_or(e.t)
}

/// Names the rule on each log entry from the flows, and adds the matches the
/// log has no entry for.
fn join_flows(events: &mut Vec<ThreatEvent>, flows: Vec<FlowHit>) {
    let mut in_log = vec![false; flows.len()];
    for e in events.iter_mut().filter(|e| e.kind == "ips") {
        let at = detected_at(e);
        let near: Vec<(usize, i64)> = flows
            .iter()
            .enumerate()
            .filter(|(_, f)| (f.t - at).abs() <= FLOW_MATCH_MS && same_parties(e, f))
            .map(|(i, f)| (i, (f.t - at).abs()))
            .collect();
        // Every one of them belongs to this incident, so none is added again below.
        near.iter().for_each(|(i, _)| in_log[*i] = true);
        let Some(best) = near.iter().map(|(_, d)| *d).min() else {
            continue;
        };
        let at_once = || {
            near.iter()
                .filter(|(_, d)| *d <= best + FLOW_TIE_MS)
                .map(|(i, _)| &flows[*i])
        };
        if e.trigger.is_none() {
            let mut rules: Vec<&str> = vec![];
            for r in at_once().filter_map(|f| f.rule.as_deref()) {
                if !rules.contains(&r) {
                    rules.push(r);
                }
            }
            if !rules.is_empty() {
                e.trigger = Some(rules.join(" or "));
                e.trigger_from = Some("flow");
            }
        }
        e.category = at_once().find_map(|f| f.category.clone());
    }
    for (f, _) in flows.into_iter().zip(in_log).filter(|(_, seen)| !seen) {
        let event = if f.blocked { "THREAT_BLOCKED" } else { "THREAT_DETECTED" };
        events.push(ThreatEvent {
            id: f.id,
            t: f.t,
            event: event.into(),
            key: event.into(),
            kind: "ips".into(),
            severity: f.risk,
            scope: scope(internal(&f.src), internal(&f.dst)).into(),
            src: f.src,
            dst: f.dst,
            trigger_from: f.rule.as_ref().map(|_| "flow"),
            trigger: f.rule,
            category: f.category,
            recorded_in: "traffic_flows",
            details: BTreeMap::new(),
        });
    }
}

/// What [`Unifi::security_events`] read.
#[derive(Debug, Clone)]
pub struct SecurityEvents {
    /// Newest first.
    pub events: Vec<ThreatEvent>,
    /// The log held more than one reading takes: older events are missing.
    pub truncated: bool,
    /// Why the traffic flows, which name the rules, could not be read in full.
    /// `None` when they were.
    pub flows_problem: Option<String>,
}

/// The array filters a traffic-flow query must carry, empty meaning no filter.
pub(crate) const FLOW_FILTERS: [&str; 27] = [
    "risk",
    "action",
    "direction",
    "protocol",
    "policy",
    "policy_type",
    "service",
    "source_host",
    "source_mac",
    "source_ip",
    "source_port",
    "source_network_id",
    "source_domain",
    "source_zone_id",
    "source_region",
    "destination_host",
    "destination_mac",
    "destination_ip",
    "destination_port",
    "destination_network_id",
    "destination_domain",
    "destination_zone_id",
    "destination_region",
    "in_network_id",
    "out_network_id",
    "next_ai_query",
    "except_for",
];

fn stat_from(d: &Value) -> DeviceStat {
    let sys = d.get("system-stats").cloned().unwrap_or(Value::Null);
    let temp = d
        .get("temperatures")
        .and_then(Value::as_array)
        .and_then(|t| t.first())
        .and_then(|t| g(t, "value"))
        .or_else(|| g(d, "general_temperature"));
    let up = d.get("uplink").cloned().unwrap_or(Value::Null);
    let wan = d.get("wan1").filter(|w| w.is_object()).map(|w| WanStat {
        ip: s(w, "ip"),
        speed_mbps: g(w, "speed").unwrap_or(0.0),
        up: w.get("up").and_then(Value::as_bool).unwrap_or(false),
        rx_bps: g(w, "rx_bytes-r"),
        tx_bps: g(w, "tx_bytes-r"),
    });
    let arr = |k: &str| d.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    DeviceStat {
        mac: s(d, "mac"),
        name: os(d, "name").unwrap_or_else(|| s(d, "mac")),
        kind: s(d, "type"),
        model: s(d, "model"),
        version: s(d, "version"),
        uptime_sec: g(d, "uptime").unwrap_or(0.0),
        cpu: g(&sys, "cpu"),
        mem: g(&sys, "mem"),
        temp_c: temp,
        stations: g(d, "num_sta").unwrap_or(0.0) as i64,
        rx_bps: g(d, "rx_bytes-r").or_else(|| g(&up, "rx_bytes-r")),
        tx_bps: g(d, "tx_bytes-r").or_else(|| g(&up, "tx_bytes-r")),
        wan,
        radios: arr("radio_table_stats")
            .iter()
            .map(|r| ConsoleRadio {
                band: s(r, "radio"),
                channel: g(r, "channel"),
                stations: g(r, "num_sta").unwrap_or(0.0) as i64,
                utilization: g(r, "cu_total"),
            })
            .collect(),
        ports: arr("port_table")
            .iter()
            .map(|p| {
                let idx = g(p, "port_idx").unwrap_or(0.0) as i64;
                ConsolePort {
                    idx,
                    name: os(p, "name").unwrap_or_else(|| format!("Port {idx}")),
                    up: p.get("up").and_then(Value::as_bool).unwrap_or(false),
                    speed_mbps: g(p, "speed").unwrap_or(0.0),
                    poe: p.get("port_poe").and_then(Value::as_bool).unwrap_or(false),
                    poe_watts: if p.get("poe_good").and_then(Value::as_bool).unwrap_or(false) {
                        g(p, "poe_power")
                    } else {
                        None
                    },
                    is_uplink: p.get("is_uplink").and_then(Value::as_bool).unwrap_or(false),
                    profile_id: s(p, "portconf_id"),
                    peer_mac: p
                        .pointer("/last_connection/mac")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    rx_bps: g(p, "rx_bytes-r"),
                    tx_bps: g(p, "tx_bytes-r"),
                }
            })
            .collect(),
    }
}

impl Unifi {
    /// Health check: the latency of one cloud call plus counts of consoles and devices.
    pub async fn status(&self) -> R<ApiStatus> {
        let started = Instant::now();
        let sites = self.sites().await?;
        let latency_ms = started.elapsed().as_millis() as u64;
        let hosts = self.hosts_raw().await?;
        let groups = self.device_groups().await?;
        let devices: Vec<&Value> = groups
            .iter()
            .flat_map(|g| g.get("devices").and_then(Value::as_array).into_iter().flatten())
            .collect();
        Ok(ApiStatus {
            ok: true,
            base_url: self.base_url().to_string(),
            latency_ms,
            site_count: sites.len(),
            host_count: hosts.len(),
            device_count: devices.len(),
            online_devices: devices.iter().filter(|d| s(d, "status") == "online").count(),
        })
    }

    /// Live per-device stats (one `stat/device` call).
    pub async fn device_stats(&self, ids: &Ids) -> R<Vec<DeviceStat>> {
        let v = self
            .con_get(&ids.host, &format!("{}/stat/device", Self::legacy(ids)))
            .await?;
        Ok(rows(&v).iter().map(stat_from).collect())
    }

    /// Port profile id to name (`rest/portconf`).
    pub async fn port_profiles(&self, ids: &Ids) -> R<HashMap<String, String>> {
        let v = self
            .con_get(&ids.host, &format!("{}/rest/portconf", Self::legacy(ids)))
            .await?;
        Ok(rows(&v)
            .iter()
            .filter(|p| !s(p, "_id").is_empty())
            .map(|p| (s(p, "_id"), s(p, "name")))
            .collect())
    }

    /// Zones and user/derived policies (read only).
    pub async fn firewall_overview(&self, ids: &Ids) -> R<FirewallOverview> {
        let zones = self.zones(ids).await?;
        let pols = self.policies(ids).await?;
        let all = pols.len();
        let keep: Vec<_> = pols.into_iter().filter(|p| p.origin != "SYSTEM_DEFINED").collect();
        Ok(FirewallOverview {
            zones: zones
                .into_iter()
                .map(|z| FirewallZoneSummary {
                    id: z.id,
                    name: z.name,
                    networks: z.networks,
                    system: z.system,
                })
                .collect(),
            system_count: all - keep.len(),
            policies: keep
                .into_iter()
                .map(|p| FirewallPolicySummary {
                    name: p.name,
                    enabled: p.enabled,
                    action: p.action,
                    from: p.from_zone,
                    to: p.to_zone,
                    origin: p.origin,
                })
                .collect(),
        })
    }

    /// Security events of the last `days` days, newest first: the console's v2
    /// system log (100 per page, at most 10 pages), with the matching rule taken
    /// from the traffic flows. Flows that cannot be read cost the rule names, not
    /// the events.
    pub async fn security_events(&self, ids: &Ids, days: u32) -> R<SecurityEvents> {
        let path = self.site_v2(ids, "system-log/all");
        let to = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let from = to - i64::from(days) * 86_400_000;
        let mut events: Vec<ThreatEvent> = Vec::new();
        let mut pages = 1i64;
        let mut page = 0i64;
        while page < pages.min(MAX_THREAT_PAGES) {
            let body = json!({"timestampFrom": from, "timestampTo": to, "categories": ["SECURITY"], "pageNumber": page, "pageSize": THREAT_PAGE_SIZE});
            let v = self
                .send(Some(&ids.host), Method::POST, &path, &[], Some(&body))
                .await?;
            pages = v.get("total_page_count").and_then(Value::as_i64).unwrap_or(1);
            events.extend(rows(&v).iter().map(normalize_threat));
            page += 1;
        }
        let truncated = events.len() >= MAX_THREAT_EVENTS;
        let flows_problem = match self.intrusion_flows(ids, from, to).await {
            Ok((flows, cut)) => {
                join_flows(&mut events, flows);
                cut.then(|| "The console holds more traffic flows than one reading takes, so older events may lack their rule. Ask for fewer days.".to_string())
            }
            Err(UpErr::NotFound(_)) | Err(UpErr::Status(405, _)) => {
                Some("This console does not offer its traffic flows to the API, so rules are named only where the log names them.".to_string())
            }
            Err(e) => Some(format!("The traffic flows, which name the rules, could not be read: {e}")),
        };
        events.sort_by_key(|e| std::cmp::Reverse(e.t));
        Ok(SecurityEvents {
            events,
            truncated,
            flows_problem,
        })
    }

    fn site_v2(&self, ids: &Ids, what: &str) -> String {
        format!(
            "/v1/connector/consoles/{}/network/v2/api/site/{}/{what}",
            enc(&ids.host),
            enc(&ids.legacy_site)
        )
    }

    /// Flows an intrusion-prevention rule matched, and whether some were left out.
    async fn intrusion_flows(&self, ids: &Ids, from: i64, to: i64) -> R<(Vec<FlowHit>, bool)> {
        let path = self.site_v2(ids, "traffic-flows");
        let (mut out, mut cut) = (vec![], false);
        for page in 0..MAX_THREAT_PAGES {
            let mut body = json!({"timestampFrom": from, "timestampTo": to, "pageNumber": page, "pageSize": THREAT_PAGE_SIZE, "search_text": "", "skip_count": false});
            for f in FLOW_FILTERS {
                body[f] = json!([]);
            }
            body["policy_type"] = json!(["INTRUSION_PREVENTION"]);
            let v = self
                .send(Some(&ids.host), Method::POST, &path, &[], Some(&body))
                .await?;
            // Checked again here: a console that ignores the filter sends every flow.
            out.extend(rows(&v).iter().filter_map(flow_hit));
            cut = v.get("has_next").and_then(Value::as_bool) == Some(true);
            if !cut {
                break;
            }
        }
        Ok((out, cut))
    }

    // ---- raw calls for the operator tooling -------------------------------------

    /// A call on the console's Integration API, `path` relative to the site
    /// root (for example `/firewall/policies`). Returns the status and body.
    pub async fn integration_call(
        &self,
        ids: &Ids,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> R<(u16, Value)> {
        let full = format!("{}{}", Self::integ(ids), path);
        self.send_status(Some(&ids.host), method, &full, &[], body).await
    }

    /// Every row of an Integration API list, `path` relative to the site root.
    pub async fn integration_list(&self, ids: &Ids, path: &str) -> R<Vec<Value>> {
        self.list_all(&ids.host, &format!("{}{}", Self::integ(ids), path)).await
    }

    /// A call on the console's legacy API (`/proxy/network/api/s/{site}/...`).
    pub async fn legacy_call(&self, ids: &Ids, method: Method, path: &str, body: Option<&Value>) -> R<(u16, Value)> {
        let full = format!("{}/{}", Self::legacy(ids), path.trim_start_matches('/'));
        self.send_status(Some(&ids.host), method, &full, &[], body).await
    }
}
