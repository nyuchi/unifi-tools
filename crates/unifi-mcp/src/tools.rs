//! The tools: argument and output types, the permission/rate/confirm gates,
//! and the logic that maps each tool onto the UniFi client.
//!
//! Reads need the read tier (every verified identity). The write tools need
//! the write tier (firewall and intrusion prevention: admin), `UNIFI_WRITES_ENABLED=true`,
//! `confirm: true` (or `dry_run: true`, which changes nothing), and are
//! rate limited and audited. Firewall changes only ever touch policies whose
//! name starts with `bind: `.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use unifi_client::allow_list::{AllowStep, listable};
use unifi_client::extras::ThreatEndpoint;
use unifi_client::redact;
use unifi_client::signatures::{Side, Signature};

use crate::auth::{Caller, Tier};
use crate::config::BIND_PREFIX;
use crate::panels::{self, Panel};
use crate::state::AppState;
use crate::unifi::{
    ClientOut, DeviceOut, DhcpScopeOut, FixedIpOut, Ids, NetworkOut, PolicyOut, PortForwardOut, Target, UpErr, WlanOut,
    ZoneOut, is_private, norm_mac,
};

/// Largest serialized tool result, in bytes.
pub(crate) const MAX_BYTES: usize = 90_000;

/// (name, lowest tier that may call it, writes).
pub const TOOLS: &[(&str, Tier, bool)] = &[
    ("unifi_execute", Tier::Read, false),
    ("unifi_show_panel", Tier::Read, false),
    ("unifi_change", Tier::Write, true),
];

/// The tools a client is shown: the one that changes things only where changes are switched on.
pub fn listed(writes_enabled: bool) -> impl Iterator<Item = &'static (&'static str, Tier, bool)> {
    TOOLS.iter().filter(move |(_, _, writes)| writes_enabled || !writes)
}

/// A refusal or failure, with a metrics label.
#[derive(Debug, Clone)]
pub struct Out {
    pub text: String,
    /// error, denied, blocked, no_key, key_rejected, rate_limited.
    pub outcome: &'static str,
}

pub type ToolRes = Result<Value, Out>;

pub(crate) fn refused(text: impl Into<String>, outcome: &'static str) -> Out {
    Out {
        text: text.into(),
        outcome,
    }
}

pub(crate) fn bad(text: impl Into<String>) -> Out {
    refused(text, "error")
}

impl From<UpErr> for Out {
    fn from(e: UpErr) -> Self {
        // UniFi's own words can quote what it was asked about.
        let e = match e {
            UpErr::Status(s, b) if redact::holds_secret(&b) => UpErr::Status(s, redact::HIDDEN.into()),
            e => e,
        };
        Out {
            outcome: e.outcome(),
            text: e.to_string(),
        }
    }
}

/// Every answer but `read_path`'s, which is cleaned before it is filtered, and `help`'s, which
/// holds nothing from UniFi, goes through here. The rows have no field for a key, but names,
/// descriptions and event details are free text.
fn to_value<T: Serialize>(t: &T) -> ToolRes {
    let v = serde_json::to_value(t).map_err(|e| bad(format!("could not serialize the result: {e}")))?;
    let v = redact::redact(v, false).value;
    if v.to_string().len() > MAX_BYTES {
        return Err(bad("The result is too large; lower limit or filter it."));
    }
    Ok(v)
}

// ---- gates ------------------------------------------------------------------

fn tier_hint(t: Tier) -> &'static str {
    match t {
        Tier::Read => "unifi:read",
        Tier::Write => "unifi:write (your email must be in UNIFI_WRITE_EMAILS or UNIFI_ADMIN_EMAILS on the server)",
        Tier::Admin => "unifi:admin (your email must be in UNIFI_ADMIN_EMAILS on the server)",
    }
}

/// Tier check. The refusal names the missing permission.
pub fn require(_st: &AppState, c: &Caller, tool: &str, need: Tier) -> Result<(), Out> {
    if c.has(need) {
        return Ok(());
    }
    tracing::warn!(target: "audit", tool, who = %c.subject, need = need.name(), have = c.tier.name(), "tool refused: tier");
    Err(refused(
        format!(
            "Refused: {tool} needs the {} permission. You hold {}.",
            tier_hint(need),
            c.tier.name()
        ),
        "denied",
    ))
}

/// The gate of a read tool: tier, then the rate limit.
pub fn read_gate(st: &AppState, c: &Caller, tool: &str) -> Result<(), Out> {
    require(st, c, tool, Tier::Read)?;
    if let Some(m) = st.limiter.check(&c.subject, false) {
        return Err(refused(m, "rate_limited"));
    }
    Ok(())
}

/// The rest of a write's gate (after the tier check and argument validation).
/// `dry_run` skips the writes switch, the write rate limit, `confirm` and the
/// audit intent: it makes no change.
pub async fn write_gate(
    st: &AppState,
    c: &Caller,
    tool: &str,
    dry_run: bool,
    confirm: bool,
    detail: &Value,
) -> Result<(), Out> {
    if let Some(m) = st.limiter.check(&c.subject, !dry_run) {
        tracing::warn!(target: "audit", tool, who = %c.subject, "write refused: rate limit");
        return Err(refused(m, "rate_limited"));
    }
    if dry_run {
        return Ok(());
    }
    if !st.cfg.writes_enabled {
        tracing::warn!(target: "audit", tool, who = %c.subject, "write refused: writes disabled");
        return Err(refused(
            "Blocked: UniFi MCP is in read-only mode (UNIFI_WRITES_ENABLED is not \"true\"). Use dry_run: true to preview.",
            "blocked",
        ));
    }
    if !confirm {
        return Err(refused(
            format!(
                "Not run: {tool} changes the live network. Call again with confirm: true to proceed (or dry_run: true to preview)."
            ),
            "blocked",
        ));
    }
    st.audit
        .record(&c.subject, tool, "attempt", detail)
        .await
        .map_err(|e| refused(format!("Blocked: the write could not be audited ({e})."), "blocked"))
}

async fn audit_result(st: &AppState, c: &Caller, tool: &str, ok: bool, detail: &Value) {
    let _ = st
        .audit
        .record(&c.subject, tool, if ok { "ok" } else { "failed" }, detail)
        .await;
}

// ---- paging -------------------------------------------------------------------

fn d50() -> u32 {
    50
}
fn d100() -> u32 {
    100
}

fn page<T: Clone>(all: &[T], limit: u32, offset: u32) -> (Vec<T>, usize, usize, bool, Option<usize>) {
    let total = all.len();
    let off = (offset as usize).min(total);
    let rows: Vec<T> = all.iter().skip(off).take(limit as usize).cloned().collect();
    let next = off + rows.len();
    let more = total > next;
    (rows.clone(), total, rows.len(), more, more.then_some(next))
}

pub(crate) async fn resolve(st: &AppState, host: &Option<String>, site: &Option<String>) -> Result<Ids, Out> {
    let clean = |o: &Option<String>| {
        o.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    Ok(st
        .unifi
        .resolve(&Target {
            host: clean(host),
            site: clean(site),
        })
        .await?)
}

/// Writes never fall back to a default: both ids must be in the call.
fn explicit(host: &str, site: &str) -> Result<(), Out> {
    if host.trim().is_empty() || site.trim().is_empty() || !valid_id(host) || !valid_id(site) {
        return Err(bad(
            "Write tools need an explicit host_id and site_id (see the hosts and sites operations); no defaults apply.",
        ));
    }
    Ok(())
}

async fn resolve_explicit(st: &AppState, host: &str, site: &str) -> Result<Ids, Out> {
    Ok(st
        .unifi
        .resolve(&Target {
            host: Some(host.trim().to_string()),
            site: Some(site.trim().to_string()),
        })
        .await?)
}

// ---- read tools -----------------------------------------------------------------

#[derive(Serialize, JsonSchema)]
pub struct StatusOut {
    pub ok: bool,
    pub base_url: String,
    pub latency_ms: u64,
    pub site_count: usize,
    pub host_count: usize,
    pub device_count: usize,
    pub online_devices: usize,
    pub writes_enabled: bool,
    /// Keys in the key file.
    pub key_count: usize,
    /// Their names, never the keys themselves.
    pub key_names: Vec<String>,
    /// Keys UniFi rejected, by name; their consoles are missing from the counts.
    pub key_errors: Vec<String>,
    /// Connections that did not answer; their sites and devices are missing from the counts.
    pub connection_errors: Vec<String>,
}

pub async fn status(st: &AppState) -> ToolRes {
    let t = std::time::Instant::now();
    let sites = st.unifi.sites().await?;
    let latency_ms = t.elapsed().as_millis() as u64;
    let hosts = st.unifi.hosts_raw().await?;
    let groups = st.unifi.device_groups().await?;
    let devs: Vec<&Value> = groups
        .iter()
        .flat_map(|g| g.get("devices").and_then(Value::as_array).into_iter().flatten())
        .collect();
    let (key_names, key_errors) = st.unifi.key_state().await;
    to_value(&StatusOut {
        ok: true,
        base_url: st.unifi.base_url().to_string(),
        latency_ms,
        site_count: sites.len(),
        host_count: hosts.len(),
        device_count: devs.len(),
        online_devices: devs
            .iter()
            .filter(|d| d.get("status").and_then(Value::as_str) == Some("online"))
            .count(),
        writes_enabled: st.cfg.writes_enabled,
        key_count: key_names.len(),
        key_names,
        key_errors,
        connection_errors: st.unifi.connection_errors(),
    })
}

#[derive(Serialize, JsonSchema)]
pub struct SiteOut {
    pub id: String,
    /// The console (host) this site belongs to.
    pub host_id: String,
    pub name: String,
    pub desc: Option<String>,
    pub timezone: Option<String>,
    pub statistics: Option<Value>,
}

#[derive(Serialize, JsonSchema)]
pub struct SitesOut {
    pub sites: Vec<SiteOut>,
    pub count: usize,
}

pub async fn sites(st: &AppState) -> ToolRes {
    let rows = st.unifi.sites().await?;
    let sites: Vec<SiteOut> = rows
        .iter()
        .take(200)
        .map(|r| SiteOut {
            id: r.get("siteId").and_then(Value::as_str).unwrap_or("").to_string(),
            host_id: r.get("hostId").and_then(Value::as_str).unwrap_or("").to_string(),
            name: r
                .pointer("/meta/name")
                .and_then(Value::as_str)
                .unwrap_or("(unnamed)")
                .to_string(),
            desc: r.pointer("/meta/desc").and_then(Value::as_str).map(str::to_string),
            timezone: r.pointer("/meta/timezone").and_then(Value::as_str).map(str::to_string),
            statistics: r.get("statistics").cloned(),
        })
        .collect();
    let count = sites.len();
    to_value(&SitesOut { sites, count })
}

#[derive(Serialize, JsonSchema)]
pub struct HostOut {
    pub id: String,
    pub name: String,
    pub ip: Option<String>,
    pub last_connection_state_change: Option<String>,
    pub controllers: Vec<String>,
}

#[derive(Serialize, JsonSchema)]
pub struct HostsOut {
    pub hosts: Vec<HostOut>,
    pub count: usize,
}

pub async fn hosts(st: &AppState) -> ToolRes {
    let rows = st.unifi.hosts_raw().await?;
    let mut names = std::collections::HashMap::new();
    for g in st.unifi.device_groups().await? {
        if let (Some(id), Some(n)) = (
            g.get("hostId").and_then(Value::as_str),
            g.get("hostName").and_then(Value::as_str),
        ) {
            names.insert(id.to_string(), n.to_string());
        }
    }
    let t = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).map(str::to_string);
    let hosts: Vec<HostOut> = rows
        .iter()
        .take(200)
        .map(|r| {
            let id = t(r, "id").unwrap_or_default();
            let controllers = r
                .pointer("/userData/controllers")
                .or_else(|| r.get("controllers"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            HostOut {
                name: t(r, "name")
                    .or_else(|| t(r, "friendlyName"))
                    .or_else(|| t(r, "shortname"))
                    .or_else(|| names.get(&id).cloned())
                    .unwrap_or_else(|| "(unnamed console)".into()),
                ip: t(r, "ipAddress"),
                last_connection_state_change: t(r, "lastConnectionStateChange"),
                controllers,
                id,
            }
        })
        .collect();
    let count = hosts.len();
    to_value(&HostsOut { hosts, count })
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProductLine {
    #[default]
    All,
    /// Gateways, switches and access points.
    Network,
    /// Cameras.
    Protect,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListDevicesArgs {
    /// Only this console (host id from the hosts operation). Default: every console.
    pub host_id: Option<String>,
    /// network = gateways/switches/APs, protect = cameras, all = everything.
    #[serde(default)]
    pub product_line: ProductLine,
    /// Maximum devices to return (1 to 200, default 50).
    #[serde(default = "d50")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: u32,
    /// Devices to skip, for paging.
    #[serde(default)]
    pub offset: u32,
}

#[derive(Serialize, JsonSchema)]
pub struct DevicesOut {
    pub devices: Vec<DeviceOut>,
    pub total: usize,
    pub count: usize,
    pub offset: u32,
    pub has_more: bool,
    pub next_offset: Option<usize>,
}

pub async fn devices(st: &AppState, a: &ListDevicesArgs) -> ToolRes {
    let all = st.unifi.devices(a.host_id.as_deref()).await?;
    let filtered: Vec<DeviceOut> = all
        .into_iter()
        .filter(|d| match a.product_line {
            ProductLine::All => true,
            ProductLine::Network => d.product_line == "network",
            ProductLine::Protect => d.product_line == "protect",
        })
        .collect();
    let (devices, total, count, has_more, next_offset) = page(&filtered, a.limit.clamp(1, 200), a.offset);
    to_value(&DevicesOut {
        devices,
        total,
        count,
        offset: a.offset,
        has_more,
        next_offset,
    })
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PageArgs {
    /// Console id from the hosts operation. Optional when only one console exists.
    pub host_id: Option<String>,
    /// Site id from the sites operation. Optional when the console has one site.
    pub site_id: Option<String>,
    /// Maximum rows to return (1 to 200, default 100).
    #[serde(default = "d100")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: u32,
    /// Rows to skip, for paging.
    #[serde(default)]
    pub offset: u32,
}

#[derive(Serialize, JsonSchema)]
pub struct ClientsOut {
    pub clients: Vec<ClientOut>,
    pub total: usize,
    pub count: usize,
    pub offset: u32,
    pub has_more: bool,
    pub next_offset: Option<usize>,
}

pub async fn clients(st: &AppState, a: &PageArgs) -> ToolRes {
    let ids = resolve(st, &a.host_id, &a.site_id).await?;
    let all = st.unifi.clients(&ids).await?;
    let (clients, total, count, has_more, next_offset) = page(&all, a.limit.clamp(1, 200), a.offset);
    to_value(&ClientsOut {
        clients,
        total,
        count,
        offset: a.offset,
        has_more,
        next_offset,
    })
}

#[derive(Serialize, JsonSchema)]
pub struct InventoryOut {
    pub networks: Vec<NetworkOut>,
    pub wlans: Vec<WlanOut>,
    pub port_forwards: Vec<PortForwardOut>,
    /// True when a list was cut at 200 rows.
    pub truncated: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TargetArgs {
    /// Console id from the hosts operation. Optional when only one console exists.
    pub host_id: Option<String>,
    /// Site id from the sites operation. Optional when the console has one site.
    pub site_id: Option<String>,
}

pub async fn networks(st: &AppState, a: &TargetArgs) -> ToolRes {
    let ids = resolve(st, &a.host_id, &a.site_id).await?;
    let (mut n, mut w, mut p) = st.unifi.inventory(&ids).await?;
    let truncated = n.len() > 200 || w.len() > 200 || p.len() > 200;
    n.truncate(200);
    w.truncate(200);
    p.truncate(200);
    to_value(&InventoryOut {
        networks: n,
        wlans: w,
        port_forwards: p,
        truncated,
    })
}

#[derive(Serialize, JsonSchema)]
pub struct ZonesOut {
    pub zones: Vec<ZoneOut>,
    pub count: usize,
}

pub async fn zones(st: &AppState, a: &TargetArgs) -> ToolRes {
    let ids = resolve(st, &a.host_id, &a.site_id).await?;
    let mut zones = st.unifi.zones(&ids).await?;
    zones.truncate(200);
    let count = zones.len();
    to_value(&ZonesOut { zones, count })
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListPoliciesArgs {
    /// Console id (optional when only one console exists).
    pub host_id: Option<String>,
    /// Site id (optional when the console has one site).
    pub site_id: Option<String>,
    /// Only the `bind: ` policies this server manages.
    #[serde(default)]
    pub bindings_only: bool,
    /// Include system-defined (built-in) policies. Default false.
    #[serde(default)]
    pub include_system: bool,
    /// Maximum rows to return (1 to 200, default 100).
    #[serde(default = "d100")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

#[derive(Serialize, JsonSchema)]
pub struct PoliciesOut {
    pub policies: Vec<PolicyOut>,
    pub total: usize,
    pub count: usize,
    pub offset: u32,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    /// Built-in policies left out (unless include_system).
    pub system_policies_omitted: usize,
}

pub async fn policies(st: &AppState, a: &ListPoliciesArgs) -> ToolRes {
    let ids = resolve(st, &a.host_id, &a.site_id).await?;
    let all = st.unifi.policies(&ids).await?;
    let omitted = if a.include_system {
        0
    } else {
        all.iter().filter(|p| p.origin == "SYSTEM_DEFINED").count()
    };
    let mut rows: Vec<PolicyOut> = all
        .into_iter()
        .filter(|p| a.include_system || p.origin != "SYSTEM_DEFINED")
        .filter(|p| !a.bindings_only || p.managed_binding)
        .collect();
    rows.sort_by_key(|p| p.index.unwrap_or(i64::MAX));
    let (policies, total, count, has_more, next_offset) = page(&rows, a.limit.clamp(1, 200), a.offset);
    to_value(&PoliciesOut {
        policies,
        total,
        count,
        offset: a.offset,
        has_more,
        next_offset,
        system_policies_omitted: omitted,
    })
}

#[derive(Serialize, JsonSchema)]
pub struct DhcpOut {
    pub scopes: Vec<DhcpScopeOut>,
    pub fixed_ips: Vec<FixedIpOut>,
    pub fixed_ip_total: usize,
    pub fixed_ip_count: usize,
    pub offset: u32,
    pub has_more: bool,
    pub next_offset: Option<usize>,
}

pub async fn dhcp(st: &AppState, a: &PageArgs) -> ToolRes {
    let ids = resolve(st, &a.host_id, &a.site_id).await?;
    let (mut scopes, fixed) = st.unifi.dhcp(&ids).await?;
    scopes.truncate(200);
    let (fixed_ips, fixed_ip_total, fixed_ip_count, has_more, next_offset) =
        page(&fixed, a.limit.clamp(1, 200), a.offset);
    to_value(&DhcpOut {
        scopes,
        fixed_ips,
        fixed_ip_total,
        fixed_ip_count,
        offset: a.offset,
        has_more,
        next_offset,
    })
}

fn d7() -> u32 {
    7
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ThreatsArgs {
    /// Console id from the hosts operation. Optional when only one console exists.
    pub host_id: Option<String>,
    /// Site id from the sites operation. Optional when the console has one site.
    pub site_id: Option<String>,
    /// How many days back to read (1 to 30, default 7).
    #[serde(default = "d7")]
    #[schemars(range(min = 1, max = 30))]
    pub days: u32,
    /// Only events after this time, in epoch milliseconds (an earlier answer's `newest_ms`), for "anything new?" checks.
    pub since_ms: Option<i64>,
    /// Also return firewall blocks and other security events. Default false: intrusion events only.
    #[serde(default)]
    pub include_firewall: bool,
    /// Maximum events to return (1 to 200, default 100), newest first.
    #[serde(default = "d100")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: u32,
    /// Events to skip, for paging.
    #[serde(default)]
    pub offset: u32,
}

#[derive(Clone, Serialize, JsonSchema)]
pub struct ThreatPartyOut {
    pub name: String,
    pub ip: Option<String>,
    pub mac: Option<String>,
    /// True when the console knows it as one of the site's own clients or devices.
    pub local: bool,
}

#[derive(Clone, Serialize, JsonSchema)]
pub struct ThreatOut {
    pub id: String,
    /// UTC, RFC 3339.
    pub time: String,
    pub time_ms: i64,
    /// The console's event type, e.g. THREAT_BLOCKED.
    pub event: String,
    /// ips (intrusion detection or prevention), firewall or other.
    pub kind: String,
    /// blocked, detected (seen, not stopped) or unknown.
    pub action: String,
    /// The console's severity, upper case; UNKNOWN when it gave none.
    pub severity: String,
    /// The rule or policy that matched, when the console names it.
    pub rule: Option<String>,
    /// How the rule was found: log (the entry names it) or flow (taken from the traffic flow between the same two parties nearest in time, so very likely but not certain). Null without a rule.
    pub rule_from: Option<String>,
    /// The console's category for the rule, when it gives one.
    pub category: Option<String>,
    /// security_log, or traffic_flows for a match the console's security log has no entry for.
    pub recorded_in: String,
    /// internal, inbound, outbound or external.
    pub scope: String,
    pub source: ThreatPartyOut,
    pub destination: ThreatPartyOut,
    /// Other fields the console attached (signature, category), under its own names.
    pub details: BTreeMap<String, String>,
}

#[derive(Serialize, JsonSchema)]
pub struct ThreatsOut {
    pub events: Vec<ThreatOut>,
    pub total: usize,
    pub count: usize,
    pub offset: u32,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    /// Matching events by severity.
    pub by_severity: BTreeMap<String, usize>,
    /// Matching events by action (blocked, detected, unknown).
    pub by_action: BTreeMap<String, usize>,
    /// Time of the newest matching event; pass it as since_ms next time. Null when there are none.
    pub newest_ms: Option<i64>,
    /// True when the log held more events than one call reads: older ones are missing. Ask for fewer days.
    pub truncated: bool,
    /// Why rules may be missing: the traffic flows that name them could not be read in full. Null when they were.
    pub rules_note: Option<String>,
}

fn threat_party(e: ThreatEndpoint) -> ThreatPartyOut {
    ThreatPartyOut {
        name: e.label,
        ip: e.ip,
        mac: e.mac,
        local: e.local,
    }
}

fn rfc3339(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

pub async fn threats(st: &AppState, a: &ThreatsArgs) -> ToolRes {
    let ids = resolve(st, &a.host_id, &a.site_id).await?;
    let log = match st.unifi.security_events(&ids, a.days.clamp(1, 30)).await {
        // An empty list would read as "no threats", so say plainly that nothing was read.
        Err(UpErr::NotFound(_)) | Err(UpErr::Status(405, _)) => {
            return Err(bad(
                "This console does not offer its security log to the API (older UniFi Network versions do not), so threats could not be read. This does not mean there were none.",
            ));
        }
        r => r?,
    };
    let (truncated, rules_note) = (log.truncated, log.flows_problem);
    let rows: Vec<ThreatOut> = log
        .events
        .into_iter()
        .filter(|e| a.include_firewall || e.kind == "ips")
        .filter(|e| a.since_ms.is_none_or(|s| e.t > s))
        .map(|e| ThreatOut {
            time: rfc3339(e.t),
            time_ms: e.t,
            action: e.action().to_string(),
            id: e.id,
            event: e.event,
            kind: e.kind,
            severity: e.severity,
            rule: e.trigger,
            rule_from: e.trigger_from.map(str::to_string),
            category: e.category,
            recorded_in: e.recorded_in.to_string(),
            scope: e.scope,
            source: threat_party(e.src),
            destination: threat_party(e.dst),
            details: e.details,
        })
        .collect();
    let (mut by_severity, mut by_action) = (BTreeMap::new(), BTreeMap::new());
    for r in &rows {
        *by_severity.entry(r.severity.clone()).or_insert(0) += 1;
        *by_action.entry(r.action.clone()).or_insert(0) += 1;
    }
    let newest_ms = rows.first().map(|r| r.time_ms);
    let (events, total, count, has_more, next_offset) = page(&rows, a.limit.clamp(1, 200), a.offset);
    to_value(&ThreatsOut {
        events,
        total,
        count,
        offset: a.offset,
        has_more,
        next_offset,
        by_severity,
        by_action,
        newest_ms,
        truncated,
        rules_note,
    })
}

// ---- the visual panel --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PanelKind {
    /// Intrusion events: blocked or only seen, severity, rule, who to whom.
    Threats,
    /// Gateways, switches, access points and cameras, with what is offline first.
    Devices,
    /// What is connected now, by network.
    Clients,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PanelArgs {
    /// Which panel to draw: threats, devices or clients.
    pub panel: PanelKind,
    /// Console id from the hosts operation. Optional when only one console exists; devices then covers every console.
    pub host_id: Option<String>,
    /// Site id from the sites operation. Optional when the console has one site. Not used by devices.
    pub site_id: Option<String>,
    /// For threats: how many days back to read (1 to 30, default 7).
    #[serde(default = "d7")]
    #[schemars(range(min = 1, max = 30))]
    pub days: u32,
}

#[derive(Serialize, JsonSchema)]
pub struct PanelOut {
    pub panel: PanelKind,
    pub title: String,
    /// What the panel says at a glance.
    pub summary: String,
    /// The lines most worth a look (at most 10); clients: the count on each network.
    pub highlights: Vec<String>,
    /// UTC, RFC 3339.
    pub read_at: String,
}

/// The panel for people, and the same facts in words and as data for clients that draw nothing.
pub struct Shown {
    pub panel: Panel,
    pub text: String,
    pub data: Value,
}

/// The drawn rows skip `to_value`; a name is the only free text on them.
fn clean_name(name: &mut String) {
    if redact::holds_secret(name) {
        *name = redact::HIDDEN.into();
    }
}

pub async fn show_panel(st: &AppState, a: &PanelArgs) -> Result<Shown, Out> {
    let now = time::OffsetDateTime::now_utc();
    let read_at = rfc3339(now.unix_timestamp() * 1000);
    let (panel, operation) = match a.panel {
        PanelKind::Threats => {
            let days = a.days.clamp(1, 30);
            let v = threats(
                st,
                &ThreatsArgs {
                    host_id: a.host_id.clone(),
                    site_id: a.site_id.clone(),
                    days,
                    since_ms: None,
                    include_firewall: false,
                    limit: 200,
                    offset: 0,
                },
            )
            .await?;
            (panels::threats(&v, days, &read_at), "threats")
        }
        PanelKind::Devices => {
            let host = a.host_id.as_deref().map(str::trim).filter(|h| !h.is_empty());
            let mut rows = st.unifi.devices(host).await?;
            rows.iter_mut().for_each(|d| clean_name(&mut d.name));
            (panels::devices(&rows, &read_at), "devices")
        }
        PanelKind::Clients => {
            let ids = resolve(st, &a.host_id, &a.site_id).await?;
            let mut rows = st.unifi.clients(&ids).await?;
            rows.iter_mut().for_each(|c| clean_name(&mut c.name));
            (panels::clients(&rows, &read_at), "clients")
        }
    };
    let data = to_value(&PanelOut {
        panel: a.panel,
        title: panel.title.clone(),
        summary: panel.summary.clone(),
        highlights: panel.attention.clone(),
        read_at,
    })?;
    Ok(Shown {
        text: panel.text(operation),
        panel,
        data,
    })
}

// ---- write tools -------------------------------------------------------------------

#[derive(Serialize, JsonSchema)]
pub struct WriteOut {
    pub ok: bool,
    pub host_id: String,
    pub site_id: String,
    /// True when nothing was changed (a preview).
    pub dry_run: bool,
    pub action: String,
    pub detail: String,
    /// The policy that would be, or was, created or the policies removed; for the allow list and
    /// the signatures, the entry, what it stood in before and after, and the change that undoes it.
    pub plan: Option<Value>,
}

fn write_out(ids: &Ids, dry_run: bool, action: &str, detail: String, plan: Option<Value>) -> ToolRes {
    to_value(&WriteOut {
        ok: true,
        host_id: ids.host.clone(),
        site_id: ids.site.clone(),
        dry_run,
        action: action.to_string(),
        detail,
        plan,
    })
}

fn valid_mac(m: &str) -> bool {
    let n = norm_mac(m);
    n.len() == 12 && n.chars().all(|c| c.is_ascii_hexdigit())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| !c.is_control())
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RestartArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// MAC address of the device, e.g. "02:00:00:aa:00:01".
    pub mac: String,
    /// Preview only: resolve the device and change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Must be true for the restart to run.
    #[serde(default)]
    pub confirm: bool,
}

pub async fn restart_device(st: &AppState, c: &Caller, a: &RestartArgs) -> ToolRes {
    const T: &str = "unifi_restart_device";
    require(st, c, T, Tier::Write)?;
    explicit(&a.host_id, &a.site_id)?;
    if !valid_mac(&a.mac) {
        return Err(bad("mac must be a MAC address such as 02:00:00:aa:00:01."));
    }
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "mac": norm_mac(&a.mac), "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let (id, name) = st.unifi.device_by_mac(&ids, &a.mac).await?;
    if a.dry_run {
        return write_out(
            &ids,
            true,
            "RESTART",
            format!("{name} would restart (about a minute of downtime for everything through it)."),
            None,
        );
    }
    let r = st.unifi.restart_device(&ids, &id).await;
    audit_result(st, c, T, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "device": name, "error": r.as_ref().err().map(|e| e.outcome())})).await;
    r?;
    write_out(&ids, false, "RESTART", format!("{name} is restarting"), None)
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PowerCycleArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// MAC address of the switch.
    pub mac: String,
    /// Port number as printed on the switch (1 to 48).
    #[schemars(range(min = 1, max = 48))]
    pub port: u32,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

pub async fn power_cycle_port(st: &AppState, c: &Caller, a: &PowerCycleArgs) -> ToolRes {
    const T: &str = "unifi_power_cycle_port";
    require(st, c, T, Tier::Write)?;
    explicit(&a.host_id, &a.site_id)?;
    if !valid_mac(&a.mac) || !(1..=48).contains(&a.port) {
        return Err(bad("mac must be a MAC address and port a number from 1 to 48."));
    }
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "mac": norm_mac(&a.mac), "port": a.port, "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let (id, name) = st.unifi.device_by_mac(&ids, &a.mac).await?;
    if a.dry_run {
        return write_out(
            &ids,
            true,
            "POWER_CYCLE",
            format!("{name} port {} would be power-cycled.", a.port),
            None,
        );
    }
    let r = st.unifi.power_cycle_port(&ids, &id, a.port).await;
    audit_result(
        st,
        c,
        T,
        r.is_ok(),
        &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "device": name, "port": a.port}),
    )
    .await;
    r?;
    write_out(
        &ids,
        false,
        "POWER_CYCLE",
        format!("{name} port {} power-cycled", a.port),
        None,
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuestArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// Client id from the clients operation.
    pub client_id: String,
    /// true grants guest access; false revokes it and disconnects the client.
    pub authorize: bool,
    /// Access duration in minutes (authorize only).
    #[schemars(range(min = 1, max = 1_000_000))]
    pub time_limit_minutes: Option<u32>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

pub async fn guest_access(st: &AppState, c: &Caller, a: &GuestArgs) -> ToolRes {
    const T: &str = "unifi_guest_access";
    require(st, c, T, Tier::Write)?;
    explicit(&a.host_id, &a.site_id)?;
    if !valid_id(&a.client_id) || a.time_limit_minutes.is_some_and(|m| m == 0 || m > 1_000_000) {
        return Err(bad(
            "client_id is required and time_limit_minutes must be 1 to 1000000.",
        ));
    }
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "client_id": a.client_id, "authorize": a.authorize, "minutes": a.time_limit_minutes, "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let action = if a.authorize {
        "AUTHORIZE_GUEST_ACCESS"
    } else {
        "UNAUTHORIZE_GUEST_ACCESS"
    };
    if a.dry_run {
        return write_out(
            &ids,
            true,
            action,
            format!(
                "Guest access would be {} for client {}.",
                if a.authorize {
                    "granted"
                } else {
                    "revoked (client disconnected)"
                },
                a.client_id
            ),
            None,
        );
    }
    let r = st
        .unifi
        .guest_access(&ids, &a.client_id, a.authorize, a.time_limit_minutes)
        .await;
    audit_result(st, c, T, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "client_id": a.client_id, "action": action})).await;
    r?;
    write_out(
        &ids,
        false,
        action,
        if a.authorize {
            "Guest access granted".into()
        } else {
            "Guest access revoked; client disconnected".into()
        },
        None,
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BindAddArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// Address that initiates the connection (private IPv4).
    pub client_ip: String,
    /// Address that receives it (private IPv4, in another zone).
    pub server_ip: String,
    /// Destination ports (1 to 16 numbers, 1-65535).
    #[schemars(length(min = 1, max = 16))]
    pub ports: Vec<u16>,
    /// Policy label; the policy is named `bind: <label>`. Default `<client> -> <server>:<ports>`.
    #[schemars(length(max = 80))]
    pub label: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

fn valid_label(l: &str) -> bool {
    !l.trim().is_empty()
        && l.len() <= 80
        && l.trim() == l
        && l.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | ':' | '>' | '-' | ',' | '/' | '(' | ')')
        })
}

fn private_ip(s: &str, what: &str) -> Result<Ipv4Addr, Out> {
    let v: Ipv4Addr = s
        .trim()
        .parse()
        .map_err(|_| bad(format!("{what} must be an IPv4 address.")))?;
    if !is_private(v) {
        return Err(bad(format!(
            "{what} must be a private (RFC 1918) address: bindings are for the internal VLANs."
        )));
    }
    Ok(v)
}

pub async fn binding_add(st: &AppState, c: &Caller, a: &BindAddArgs) -> ToolRes {
    const T: &str = "unifi_firewall_binding_add";
    require(st, c, T, Tier::Admin)?;
    explicit(&a.host_id, &a.site_id)?;
    let client = private_ip(&a.client_ip, "client_ip")?;
    let server = private_ip(&a.server_ip, "server_ip")?;
    if client == server {
        return Err(bad("client_ip and server_ip must differ."));
    }
    let mut ports = a.ports.clone();
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() || ports.len() > 16 || ports.contains(&0) {
        return Err(bad("ports must be 1 to 16 distinct numbers from 1 to 65535."));
    }
    let list = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
    let label = a
        .label
        .clone()
        .unwrap_or_else(|| format!("{client} -> {server}:{list}"));
    if !valid_label(&label) {
        return Err(bad(
            "label must be 1 to 80 characters of letters, digits, space and . _ : > - , / ( ).",
        ));
    }
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "client_ip": client.to_string(), "server_ip": server.to_string(), "ports": ports, "name": format!("{BIND_PREFIX}{label}"), "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let plan = st.unifi.plan_binding(&ids, client, server, &ports, &label).await?;
    let summary =
        json!({"name": plan.name, "from_zone": plan.src_zone.name, "to_zone": plan.dst_zone.name, "policy": plan.body});
    let sentence = format!(
        "{} {client} -> {} {server} ports {list}",
        plan.src_zone.name, plan.dst_zone.name
    );
    if a.dry_run {
        return write_out(
            &ids,
            true,
            "CREATE_BINDING",
            format!("Would bind {sentence} as \"{}\".", plan.name),
            Some(summary),
        );
    }
    let r = st.unifi.create_binding(&ids, &plan).await;
    audit_result(st, c, T, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "name": plan.name, "id": r.as_ref().ok().cloned().flatten()})).await;
    r?;
    write_out(
        &ids,
        false,
        "CREATE_BINDING",
        format!("Bound {sentence} as \"{}\".", plan.name),
        Some(summary),
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ZoneAccessArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// The one device that gets in (private IPv4). Give it a fixed address first.
    pub client_ip: String,
    /// The zone it may reach, by name (see firewall_zones). Not External or Gateway.
    #[schemars(length(min = 1, max = 80))]
    pub to_zone: String,
    /// Policy label; the policy is named `bind: <label>`. Default `<client> -> <zone> zone`.
    #[schemars(length(max = 80))]
    pub label: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

/// Let one device reach every address and port of one zone. `firewall_binding_remove` takes it back.
pub async fn zone_access_add(st: &AppState, c: &Caller, a: &ZoneAccessArgs) -> ToolRes {
    const T: &str = "unifi_firewall_zone_access_add";
    require(st, c, T, Tier::Admin)?;
    explicit(&a.host_id, &a.site_id)?;
    let client = private_ip(&a.client_ip, "client_ip")?;
    if a.to_zone.trim().is_empty() || a.to_zone.len() > 80 || a.to_zone.chars().any(char::is_control) {
        return Err(bad("to_zone must be the name of one zone (see firewall_zones)."));
    }
    if a.label.as_deref().is_some_and(|l| !valid_label(l)) {
        return Err(bad(
            "label must be 1 to 80 characters of letters, digits, space and . _ : > - , / ( ).",
        ));
    }
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "client_ip": client.to_string(), "to_zone": a.to_zone, "label": a.label, "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let (plan, networks) = st
        .unifi
        .plan_zone_access(&ids, client, &a.to_zone, a.label.as_deref())
        .await?;
    // The default label takes the zone's name, which a person chose: the undo must accept it too.
    let label = plan.name.strip_prefix(BIND_PREFIX).unwrap_or_default().to_string();
    if !valid_label(&label) {
        return Err(bad(
            "The zone's name does not fit in a policy label. Pass a label of letters, digits, space and . _ : > - , / ( ).",
        ));
    }
    let summary = json!({"name": plan.name, "from_zone": plan.src_zone.name, "to_zone": plan.dst_zone.name, "networks": networks, "policy": plan.body,
        "undo": {"operation": "firewall_binding_remove", "arguments": {"host_id": ids.host, "site_id": ids.site, "label": label}}});
    let sentence = format!(
        "{client} ({}) open connections to every address and port in the {} zone, as \"{}\". The zone gets no way in to it.",
        plan.src_zone.name, plan.dst_zone.name, plan.name
    );
    if a.dry_run {
        return write_out(
            &ids,
            true,
            "ALLOW_ZONE_ACCESS",
            format!("Would let {sentence}"),
            Some(summary),
        );
    }
    let r = st.unifi.create_binding(&ids, &plan).await;
    audit_result(st, c, T, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "name": plan.name, "id": r.as_ref().ok().cloned().flatten()})).await;
    r?;
    write_out(
        &ids,
        false,
        "ALLOW_ZONE_ACCESS",
        format!("The firewall now lets {sentence}"),
        Some(summary),
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BindRemoveArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// The binding label, with or without the `bind: ` prefix.
    #[schemars(length(min = 1, max = 90))]
    pub label: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

pub async fn binding_remove(st: &AppState, c: &Caller, a: &BindRemoveArgs) -> ToolRes {
    const T: &str = "unifi_firewall_binding_remove";
    require(st, c, T, Tier::Admin)?;
    explicit(&a.host_id, &a.site_id)?;
    let label = a.label.strip_prefix(BIND_PREFIX).unwrap_or(&a.label);
    if !valid_label(label) {
        return Err(bad(
            "label must be 1 to 80 characters of letters, digits, space and . _ : > - , / ( ).",
        ));
    }
    let name = format!("{BIND_PREFIX}{label}");
    let detail =
        json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "name": name, "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let hits = st.unifi.find_bindings(&ids, &name).await?;
    if hits.is_empty() {
        return Err(bad(format!(
            "No binding named \"{name}\". List them with the firewall_policies operation and bindings_only."
        )));
    }
    if hits.len() > 5 {
        return Err(bad(format!(
            "{} policies share the name \"{name}\"; resolve that in the UniFi UI first.",
            hits.len()
        )));
    }
    let plan = json!({"removes": hits.iter().map(|p| json!({"id": p.id, "name": p.name, "from_zone": p.from_zone, "to_zone": p.to_zone})).collect::<Vec<_>>()});
    if a.dry_run {
        return write_out(
            &ids,
            true,
            "REMOVE_BINDING",
            format!("Would remove {} policy named \"{name}\".", hits.len()),
            Some(plan),
        );
    }
    let mut failed: Option<UpErr> = None;
    for p in &hits {
        if let Err(e) = st.unifi.delete_policy(&ids, p).await {
            failed = Some(e);
            break;
        }
    }
    audit_result(st, c, T, failed.is_none(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "name": name, "ids": hits.iter().map(|p| p.id.clone()).collect::<Vec<_>>()})).await;
    if let Some(e) = failed {
        return Err(e.into());
    }
    write_out(
        &ids,
        false,
        "REMOVE_BINDING",
        format!("Removed {} policy named \"{name}\".", hits.len()),
        Some(plan),
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AllowListArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// One IPv4 address, e.g. "192.0.2.10". No ranges.
    #[schemars(length(max = 40))]
    pub address: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

/// Add one address to the intrusion-prevention allow list, or take it off.
async fn allow_list(st: &AppState, c: &Caller, a: &AllowListArgs, step: AllowStep) -> ToolRes {
    let (tool, action, back) = match step {
        AllowStep::Add => ("unifi_allow_list_add", "ALLOW_LIST_ADD", "allow_list_remove"),
        AllowStep::Remove => ("unifi_allow_list_remove", "ALLOW_LIST_REMOVE", "allow_list_add"),
    };
    require(st, c, tool, Tier::Admin)?;
    explicit(&a.host_id, &a.site_id)?;
    let ip = listable(&a.address).map_err(bad)?;
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "address": ip.to_string(), "dry_run": a.dry_run});
    write_gate(st, c, tool, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let plan = if a.dry_run {
        st.unifi.plan_allow_change(&ids, step, ip).await?
    } else {
        let r = st.unifi.allow_change(&ids, step, ip).await;
        audit_result(st, c, tool, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "address": ip.to_string(), "changed": r.as_ref().ok().map(|p| &p.changed), "error": r.as_ref().err().map(|e| e.outcome())})).await;
        r?
    };
    let detail = match (step, a.dry_run) {
        (AllowStep::Add, true) if is_private(ip) => format!(
            "{ip} would go on the allow list. It is a private address, so UniFi would stop checking everything this device sends and receives, attacks from it included."
        ),
        (AllowStep::Add, true) => format!(
            "{ip} would go on the allow list. UniFi would stop checking and blocking traffic to and from it, for every device on the site."
        ),
        (AllowStep::Add, false) => {
            format!(
                "{ip} is on the allow list: UniFi no longer checks traffic to and from it. Read back and confirmed."
            )
        }
        (AllowStep::Remove, true) => {
            format!("{ip} would come off the allow list. UniFi would check its traffic again and may block it.")
        }
        (AllowStep::Remove, false) => {
            format!("{ip} is off the allow list: UniFi checks its traffic again. Read back and confirmed.")
        }
    };
    let one_way = plan.changed.iter().any(|e| e["direction"] != "both");
    let detail = if step == AllowStep::Remove && one_way {
        format!("{detail} It was listed for one direction only; the undo lists it for both.")
    } else {
        detail
    };
    let entries = |l: &[Value]| -> Vec<Value> {
        l.iter()
            .map(|e| json!({"mode": e["mode"], "value": e["value"], "direction": e["direction"]}))
            .collect()
    };
    write_out(
        &ids,
        a.dry_run,
        action,
        detail,
        Some(json!({
            "entry": entries(&plan.changed),
            "list_before": entries(&plan.before),
            "list_after": entries(&plan.after),
            "undo": {"operation": back, "arguments": {"host_id": ids.host, "site_id": ids.site, "address": ip.to_string()}},
        })),
    )
}

pub async fn allow_list_add(st: &AppState, c: &Caller, a: &AllowListArgs) -> ToolRes {
    allow_list(st, c, a, AllowStep::Add).await
}

pub async fn allow_list_remove(st: &AppState, c: &Caller, a: &AllowListArgs) -> ToolRes {
    allow_list(st, c, a, AllowStep::Remove).await
}

// ---- one device, one signature -------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SideArg {
    /// What the device sends sets the signature off.
    #[default]
    Source,
    /// What is sent to the device sets it off.
    Destination,
    Both,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignatureAllowArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// The one device, by IPv4 address. No ranges.
    #[schemars(length(max = 40))]
    pub address: String,
    /// The signature's number: ips.signature_id of the blocked flow (read_path v2/api/site/{site}/traffic-flows).
    pub signature_id: u32,
    /// Its name: ips.signature of the same flow.
    #[schemars(length(min = 1, max = 200))]
    pub signature: String,
    /// Its category: ips.category_name of the same flow, e.g. "emerging-scan".
    #[schemars(length(min = 1, max = 64))]
    pub category: String,
    /// Which end of the traffic the device is. Default source.
    #[serde(default)]
    pub side: SideArg,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignatureDisallowArgs {
    /// Console id from the hosts operation (required, no default).
    pub host_id: String,
    /// Site id from the sites operation (required, no default).
    pub site_id: String,
    /// The one device, by IPv4 address. No ranges.
    #[schemars(length(max = 40))]
    pub address: String,
    /// The signature's number.
    pub signature_id: u32,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm: bool,
}

pub async fn signature_allow_add(st: &AppState, c: &Caller, a: &SignatureAllowArgs) -> ToolRes {
    const T: &str = "unifi_signature_allow_add";
    require(st, c, T, Tier::Admin)?;
    explicit(&a.host_id, &a.site_id)?;
    let ip = listable(&a.address).map_err(bad)?;
    let sig = Signature::check(a.signature_id, &a.signature, &a.category).map_err(bad)?;
    let side = match a.side {
        SideArg::Source => Side::Source,
        SideArg::Destination => Side::Destination,
        SideArg::Both => Side::Both,
    };
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "address": ip.to_string(), "signature_id": sig.id, "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let plan = if a.dry_run {
        st.unifi.plan_signature_add(&ids, &sig, ip, side).await?
    } else {
        let r = st.unifi.signature_add(&ids, &sig, ip, side).await;
        audit_result(st, c, T, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "address": ip.to_string(), "signature_id": sig.id, "changed": r.as_ref().ok().map(|p| &p.changed), "error": r.as_ref().err().map(|e| e.outcome())})).await;
        r?
    };
    let named = format!("signature {} ({})", sig.id, sig.name);
    let detail = if a.dry_run {
        format!(
            "{ip} would no longer set off {named}. Every other signature still checks it, and this one still checks every other device."
        )
    } else {
        format!(
            "{ip} is exempt from {named}. Read back and confirmed. Now repeat what was blocked: only a connection that works proves that UniFi stopped blocking it, since a block that is no longer reported looks the same in the threats list."
        )
    };
    write_out(
        &ids,
        a.dry_run,
        "SIGNATURE_ALLOW_ADD",
        detail,
        Some(json!({
            "entry": plan.changed,
            "signature_before": plan.before,
            "signature_after": plan.after,
            "undo": {"operation": "signature_allow_remove", "arguments": {"host_id": ids.host, "site_id": ids.site, "address": ip.to_string(), "signature_id": sig.id}},
        })),
    )
}

pub async fn signature_allow_remove(st: &AppState, c: &Caller, a: &SignatureDisallowArgs) -> ToolRes {
    const T: &str = "unifi_signature_allow_remove";
    require(st, c, T, Tier::Admin)?;
    explicit(&a.host_id, &a.site_id)?;
    let ip = listable(&a.address).map_err(bad)?;
    let id = a.signature_id;
    let detail = json!({"host_id": a.host_id, "site_id": a.site_id, "email": c.email, "address": ip.to_string(), "signature_id": id, "dry_run": a.dry_run});
    write_gate(st, c, T, a.dry_run, a.confirm, &detail).await?;
    let ids = resolve_explicit(st, &a.host_id, &a.site_id).await?;
    let plan = if a.dry_run {
        st.unifi.plan_signature_remove(&ids, id, ip).await?
    } else {
        let r = st.unifi.signature_remove(&ids, id, ip).await;
        audit_result(st, c, T, r.is_ok(), &json!({"host_id": ids.host, "site_id": ids.site, "email": c.email, "address": ip.to_string(), "signature_id": id, "changed": r.as_ref().ok().map(|p| &p.changed), "error": r.as_ref().err().map(|e| e.outcome())})).await;
        r?
    };
    let side = match plan.changed.first().and_then(|e| e["direction"].as_str()) {
        Some("src") => "source",
        Some("dest") => "destination",
        _ => "both",
    };
    write_out(
        &ids,
        a.dry_run,
        "SIGNATURE_ALLOW_REMOVE",
        if a.dry_run {
            format!("Signature {id} would check {ip} again and may block it.")
        } else {
            format!("Signature {id} checks {ip} again. Read back and confirmed.")
        },
        Some(json!({
            "entry": plan.changed,
            "signature_before": plan.before,
            "signature_after": plan.after,
            "undo": {"operation": "signature_allow_add", "arguments": {"host_id": ids.host, "site_id": ids.site, "address": ip.to_string(), "signature_id": id,
                "signature": plan.before["signature"], "category": plan.before["category"], "side": side}},
        })),
    )
}
