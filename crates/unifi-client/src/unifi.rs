//! The UniFi upstream: the Site Manager API at `https://api.ui.com` and the
//! console's Network Integration API behind its connector bridge
//! (`/v1/connector/consoles/{hostId}/network/...`). With `UNIFI_LOCAL` the client talks to one
//! console directly instead (`https://<console>/proxy/network/...`), trusting its certificate by
//! the SHA-256 in `UNIFI_CERT_SHA256`.
//!
//! The API key is read from its file on every request, sent only as the
//! `X-API-KEY` header (marked sensitive), and appears in no log, error or
//! tool output. Redirects are never followed.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Method;
use reqwest::header::HeaderValue;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::config::{BIND_PREFIX, UnifiCfg};

/// Pages of 200 fetched at most from one upstream list.
const MAX_PAGES: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpErr {
    /// No key configured or the key file is unreadable.
    NoKey(String),
    /// The upstream answered 401 or 403.
    KeyRejected(u16),
    /// Seconds to wait, when the upstream said.
    RateLimited(Option<u64>),
    /// More than one console/site and no unambiguous choice: lists the choices.
    Choose(String),
    NotFound(String),
    Status(u16, String),
    Timeout,
    Unreachable,
    TooLarge,
    Other(String),
}

impl std::fmt::Display for UpErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpErr::NoKey(m) => write!(
                f,
                "No UniFi API key is available ({m}). Create one at unifi.ui.com (Settings > API Keys), store it in the file named by UNIFI_API_KEY_FILE and restart the service."
            ),
            UpErr::KeyRejected(s) => write!(
                f,
                "upstream key rejected: UniFi answered HTTP {s} for the API key. The key is revoked, expired or lacks access; rotate it at unifi.ui.com (Settings > API Keys), replace the key file and restart the service."
            ),
            UpErr::RateLimited(w) => match w {
                Some(s) => write!(f, "UniFi rate limit reached (a console allows about 100 requests per minute). Retry after {s} seconds."),
                None => f.write_str("UniFi rate limit reached (a console allows about 100 requests per minute). Wait a minute and retry."),
            },
            UpErr::Choose(m) => f.write_str(m),
            UpErr::NotFound(m) => write!(f, "UniFi returned 404 ({m})."),
            UpErr::Status(s, b) => write!(f, "UniFi answered HTTP {s}: {b}"),
            UpErr::Timeout => f.write_str("UniFi did not answer in time."),
            UpErr::Unreachable => f.write_str("Could not reach UniFi (network error)."),
            UpErr::TooLarge => f.write_str("UniFi answered with more data than this server reads (UNIFI_MAX_BYTES)."),
            UpErr::Other(m) => f.write_str(m),
        }
    }
}

impl UpErr {
    pub fn outcome(&self) -> &'static str {
        match self {
            UpErr::NoKey(_) => "no_key",
            UpErr::KeyRejected(_) => "key_rejected",
            UpErr::RateLimited(_) => "rate_limited",
            _ => "error",
        }
    }
}

pub type R<T> = Result<T, UpErr>;

/// Percent-encode a path segment (everything but RFC 3986 unreserved).
pub fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn norm_mac(m: &str) -> String {
    m.chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect::<String>()
        .to_ascii_lowercase()
}

pub(crate) fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

pub(crate) fn os(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
}

pub(crate) fn bool_(v: &Value, k: &str) -> Option<bool> {
    v.get(k).and_then(Value::as_bool)
}

pub(crate) fn num(v: &Value, k: &str) -> Option<i64> {
    match v.get(k) {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(t)) => t.trim().parse().ok(),
        _ => None,
    }
}

// ---- output types -----------------------------------------------------------

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DeviceOut {
    pub host_id: String,
    pub name: String,
    pub model: String,
    pub mac: String,
    pub ip: String,
    pub state: String,
    pub version: String,
    pub firmware: String,
    pub product_line: String,
    pub host: String,
    pub network: String,
    pub vlan: Option<i64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ClientOut {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub ip: String,
    pub mac: String,
    pub connected_at: String,
    pub access: String,
    pub network: String,
    pub vlan: Option<i64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct NetworkOut {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub purpose: String,
    pub vlan: Option<i64>,
    pub subnet: String,
    pub dhcp: bool,
    pub client_count: u32,
}

/// A wireless network. There is no passphrase field: it is never read.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct WlanOut {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub security: String,
    pub wpa3: bool,
    pub is_guest: bool,
    pub hidden: bool,
    pub network: String,
    pub client_count: u32,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PortForwardOut {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub proto: String,
    pub dst_port: String,
    pub forward_to: String,
    pub forward_port: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ZoneOut {
    pub id: String,
    pub name: String,
    pub networks: Vec<String>,
    pub system: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PolicyOut {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: String,
    pub from_zone: String,
    pub to_zone: String,
    pub origin: String,
    pub index: Option<i64>,
    pub description: Option<String>,
    pub logging_enabled: Option<bool>,
    /// True when the name starts with `bind: ` (the only policies this server may change).
    pub managed_binding: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DhcpScopeOut {
    pub network: String,
    pub vlan: Option<i64>,
    pub subnet: String,
    pub dhcp_enabled: bool,
    pub range_start: Option<String>,
    pub range_stop: Option<String>,
    pub lease_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct FixedIpOut {
    pub mac: String,
    pub name: String,
    pub fixed_ip: String,
    pub network: String,
}

/// A network with the data needed to find the zone that owns an address.
#[derive(Debug, Clone)]
pub struct NetInfo {
    pub id: String,
    pub name: String,
    pub zone_id: String,
    pub host_ip: Option<Ipv4Addr>,
    pub prefix: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct ZoneRef {
    pub id: String,
    pub name: String,
}

/// A firewall binding ready to send: the policy body and what it connects.
#[derive(Debug, Clone)]
pub struct BindingPlan {
    pub name: String,
    pub body: Value,
    pub src_zone: ZoneRef,
    pub dst_zone: ZoneRef,
}

// ---- zone resolution (port of scripts/network/zonemap.mjs) ----------------------

fn in_subnet(ip: Ipv4Addr, host: Ipv4Addr, prefix: u8) -> bool {
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    };
    (u32::from(ip) & mask) == (u32::from(host) & mask)
}

/// Throws (Err) when two zones share a name, so a policy can never silently
/// target the wrong zone.
pub fn assert_unique_zone_names(zones: &[ZoneRef]) -> Result<(), String> {
    let mut seen: HashMap<&str, Vec<&str>> = HashMap::new();
    for z in zones {
        seen.entry(z.name.as_str()).or_default().push(z.id.as_str());
    }
    let mut dupes: Vec<String> = seen
        .iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(n, ids)| format!("{n} x{} ({})", ids.len(), ids.join(", ")))
        .collect();
    dupes.sort();
    if dupes.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "duplicate zone names: {}. Resolve them in the UniFi UI first.",
            dupes.join("; ")
        ))
    }
}

/// The zone attached to the one network containing `ip`.
pub fn zone_for_ip(ip: Ipv4Addr, nets: &[NetInfo], zones: &[ZoneRef]) -> Result<ZoneRef, String> {
    let hits: Vec<&NetInfo> = nets
        .iter()
        .filter(|n| matches!((n.host_ip, n.prefix), (Some(h), Some(p)) if in_subnet(ip, h, p)))
        .collect();
    match hits.as_slice() {
        [] => Err(format!("no network contains {ip}")),
        [n] => zones
            .iter()
            .find(|z| z.id == n.zone_id)
            .cloned()
            .ok_or_else(|| format!("network {} points at an unknown zone", n.name)),
        many => Err(format!(
            "{ip} is in several networks: {}",
            many.iter().map(|n| n.name.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// Loose RFC 1918 check: bindings are for the internal VLANs only.
pub fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

fn ip_filter(v: Ipv4Addr) -> Value {
    json!({"type": "IP_ADDRESSES", "matchOpposite": false, "items": [{"type": "IP_ADDRESS", "value": v.to_string()}]})
}

/// Transport protocols of a binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Both,
}

impl Proto {
    pub fn parse(s: &str) -> Option<Proto> {
        match s {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            "both" => Some(Proto::Both),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Both => "both",
        }
    }

    fn filter(self) -> Value {
        match self {
            Proto::Both => json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}}),
            Proto::Tcp => json!({"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "TCP"}}),
            Proto::Udp => json!({"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "UDP"}}),
        }
    }
}

/// The one policy body every managed firewall binding is made from (the `bind:`
/// service bindings of the MCP server and the CLI, and the `mon:` monitoring
/// bindings): a one-way ALLOW between two addresses and specific ports, with
/// return traffic automatic and logging on.
pub struct PolicySpec<'a> {
    pub description: &'a str,
    pub name: &'a str,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ports: &'a [u16],
    pub proto: Proto,
}

pub fn policy_body(spec: &PolicySpec<'_>, src: &ZoneRef, dst: &ZoneRef) -> Value {
    json!({
        "name": spec.name,
        "description": spec.description,
        "enabled": true,
        "loggingEnabled": true,
        "action": {"type": "ALLOW", "allowReturnTraffic": true},
        "source": {"zoneId": src.id, "trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": ip_filter(spec.src)}},
        "destination": {"zoneId": dst.id, "trafficFilter": {
            "type": "IP_ADDRESS",
            "ipAddressFilter": ip_filter(spec.dst),
            "portFilter": {"type": "PORTS", "matchOpposite": false,
                "items": spec.ports.iter().map(|p| json!({"type": "PORT_NUMBER", "value": p})).collect::<Vec<_>>()},
        }},
        "ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": spec.proto.filter()},
    })
}

/// The `bind:` service binding body (TCP and UDP).
pub fn binding_body(name: &str, src: &ZoneRef, dst: &ZoneRef, a: Ipv4Addr, b: Ipv4Addr, ports: &[u16]) -> Value {
    policy_body(
        &PolicySpec {
            description: "managed: service-binding",
            name,
            src: a,
            dst: b,
            ports,
            proto: Proto::Both,
        },
        src,
        dst,
    )
}

/// One address to everything in a zone, one way, any protocol and port.
pub fn zone_access_body(name: &str, src: &ZoneRef, dst: &ZoneRef, client: Ipv4Addr) -> Value {
    json!({
        "name": name,
        "description": "managed: zone-access",
        "enabled": true,
        "loggingEnabled": true,
        "action": {"type": "ALLOW", "allowReturnTraffic": true},
        "source": {"zoneId": src.id, "trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": ip_filter(client)}},
        "destination": {"zoneId": dst.id},
        "ipProtocolScope": {"ipVersion": "IPV4"},
    })
}

/// Zones that lead out of the local networks: never opened as a whole.
const OUTER_ZONES: [&str; 2] = ["external", "gateway"];

/// The internal zone a caller named, in any case.
pub fn inner_zone(name: &str, zones: &[ZoneRef]) -> Result<ZoneRef, String> {
    let name = name.trim();
    if OUTER_ZONES.iter().any(|z| z.eq_ignore_ascii_case(name)) {
        return Err(format!(
            "to_zone cannot be {name}: only a zone of local networks can be opened to a device."
        ));
    }
    let mut hits = zones.iter().filter(|z| z.name.eq_ignore_ascii_case(name));
    match (hits.next(), hits.next()) {
        (Some(z), None) => Ok(z.clone()),
        (Some(_), Some(_)) => Err(format!(
            "Two zones are called {name:?} but for upper and lower case. Rename one in the UniFi UI first."
        )),
        _ => Err(format!(
            "There is no zone {name:?} here. Zones: {}.",
            zones
                .iter()
                .map(|z| z.name.as_str())
                .filter(|n| !OUTER_ZONES.iter().any(|z| z.eq_ignore_ascii_case(n)))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

// ---- the client ---------------------------------------------------------------

/// What a caller named: a console and a site, either optional (reads) or both
/// required (writes; enforced by the tools).
#[derive(Debug, Clone, Default)]
pub struct Target {
    pub host: Option<String>,
    pub site: Option<String>,
}

/// A resolved console and site.
#[derive(Debug, Clone)]
pub struct Ids {
    pub host: String,
    pub host_name: String,
    pub site: String,
    pub site_name: String,
    /// The site's short name in the console's own API (`/api/s/{name}`).
    pub legacy_site: String,
}

const HOST_TTL: Duration = Duration::from_secs(60);
const SITE_TTL: Duration = Duration::from_secs(300);
const MAC_TTL: Duration = Duration::from_secs(600);
/// Longest Retry-After or throttle wait this server sits out before answering.
const MAX_WAIT: Duration = Duration::from_secs(8);

type HostList = Vec<(String, String)>;
type MacMap = HashMap<String, (String, String)>;

#[derive(Default)]
struct Caches {
    hosts: Option<(Instant, HostList)>,
    cloud_sites: Option<(Instant, Vec<Value>)>,
    sites: HashMap<String, (Instant, HostList)>,
    /// (host, site) -> normalised MAC -> (device id, name)
    macs: HashMap<(String, String), (Instant, MacMap)>,
}

/// The id of the one console in local mode.
pub const LOCAL_HOST: &str = "local";

/// Called with the outcome of each upstream request (an HTTP status or `network_error`).
pub type Observer = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Unifi {
    cfg: UnifiCfg,
    http: reqwest::Client,
    observer: Option<Observer>,
    caches: Mutex<Caches>,
    /// Single flight per cache key (hosts, cloud sites, each host's site list): concurrent misses on
    /// one key wait for one fetch, while a slow call on one key never blocks another.
    flight: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Request times per console: the cloud connector allows about 100 a minute each.
    windows: std::sync::Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Which key sees each console, learnt from the Site Manager lists. Only used with several keys.
    owners: std::sync::Mutex<HashMap<String, String>>,
    /// Consoles reached directly, by the name that is their host id.
    direct: Vec<(String, Unifi)>,
    /// Connections that failed the last time a list was read, with why.
    unreachable: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
    /// Keys UniFi rejected: name and what it answered.
    rejected: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

#[derive(Default)]
struct Snapshot {
    by_mac: HashMap<String, (String, Option<i64>)>,
    prefixes: HashMap<String, (String, Option<i64>)>,
    by_network: HashMap<String, u32>,
    by_essid: HashMap<String, u32>,
}

/// Errors that must not be swallowed by best-effort enrichment.
fn hard(e: &UpErr) -> bool {
    matches!(e, UpErr::RateLimited(_) | UpErr::KeyRejected(_) | UpErr::NoKey(_))
}

fn choices(list: &HostList) -> String {
    list.iter()
        .map(|(id, n)| format!("{id} ({n})"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl Unifi {
    pub(crate) fn flight_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut m = self.flight.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 256 {
            m.retain(|_, v| Arc::strong_count(v) > 1);
        }
        m.entry(key.to_string()).or_default().clone()
    }

    pub fn new(cfg: &UnifiCfg, observer: Option<Observer>) -> Result<Self, String> {
        let mut direct = Vec::new();
        for (name, one) in &cfg.consoles {
            direct.push((name.clone(), Unifi::new(one, observer.clone())?));
        }
        Ok(Self {
            direct,
            unreachable: std::sync::Mutex::default(),
            http: match cfg.cert_sha256 {
                Some(pin) => crate::tls::pinned_http_client(cfg.timeout, pin)?,
                None => crate::tls::http_client(cfg.timeout)?,
            },
            cfg: cfg.clone(),
            observer,
            caches: Mutex::new(Caches::default()),
            flight: std::sync::Mutex::default(),
            windows: std::sync::Mutex::new(HashMap::new()),
            owners: std::sync::Mutex::default(),
            rejected: std::sync::Mutex::default(),
        })
    }

    fn observe(&self, outcome: &str) {
        if let Some(o) = &self.observer {
            o(outcome);
        }
    }

    pub fn base_url(&self) -> &str {
        &self.cfg.base_url
    }

    pub fn key_file_set(&self) -> bool {
        self.cfg.key.is_some()
    }

    pub async fn probe_key_file(&self) -> Result<(), String> {
        match &self.cfg.key {
            None => Err("UNIFI_API_KEY_FILE is not set".into()),
            Some(f) => f.keys().await.map(|_| ()),
        }
    }

    /// Wait for a slot in the console's per-minute window, or say when to retry.
    async fn throttle(&self, console: &str) -> R<()> {
        for _ in 0..3 {
            let wait = {
                let mut w = self.windows.lock().unwrap_or_else(|e| e.into_inner());
                let q = w.entry(console.to_string()).or_default();
                let now = Instant::now();
                while q
                    .front()
                    .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
                {
                    q.pop_front();
                }
                if q.len() < self.cfg.console_rpm as usize {
                    q.push_back(now);
                    return Ok(());
                }
                Duration::from_secs(60).saturating_sub(now.duration_since(*q.front().unwrap_or(&now)))
            };
            if wait > MAX_WAIT {
                return Err(UpErr::RateLimited(Some(wait.as_secs() + 1)));
            }
            tokio::time::sleep(wait + Duration::from_millis(20)).await;
        }
        Err(UpErr::RateLimited(Some(5)))
    }

    /// One request. `console` is the host id for connector paths (per-console
    /// limit); a 429 with a short Retry-After is retried once.
    pub(crate) async fn send(
        &self,
        console: Option<&str>,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> R<Value> {
        self.send_status(console, method, path, query, body)
            .await
            .map(|(_, v)| v)
    }

    /// Like `send`, also returning the HTTP status of a successful answer.
    pub(crate) async fn send_status(
        &self,
        console: Option<&str>,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> R<(u16, Value)> {
        if let Some(host) = console
            && let Some((_, one)) = self.direct.iter().find(|(n, _)| n == host)
        {
            return one.send_keyed(Some(LOCAL_HOST), method, path, query, body).await;
        }
        self.send_keyed(console, method, path, query, body).await
    }

    /// One request over this connection, with the key that sees the console.
    async fn send_keyed(
        &self,
        console: Option<&str>,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> R<(u16, Value)> {
        let keys = self.keys().await?;
        let key = match console {
            Some(host) if keys.len() > 1 && !self.cfg.local => self.key_for(host, &keys).await?,
            _ => keys[0].1.clone(),
        };
        self.send_with(&key, console, method, path, query, body).await
    }

    async fn keys(&self) -> R<Vec<(String, String)>> {
        match &self.cfg.key {
            None => Err(UpErr::NoKey("UNIFI_API_KEY_FILE is not set".into())),
            Some(f) => f.keys().await.map_err(UpErr::NoKey),
        }
    }

    /// The key that sees `host`. A console not met yet makes the console lists be read once.
    async fn key_for(&self, host: &str, keys: &[(String, String)]) -> R<String> {
        let known = || {
            let owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
            owners.get(host).filter(|k| keys.iter().any(|(_, x)| x == *k)).cloned()
        };
        if let Some(k) = known() {
            return Ok(k);
        }
        self.cloud_list("/v1/hosts", &["id"]).await?;
        Ok(known().unwrap_or_else(|| keys[0].1.clone()))
    }

    /// The rows of a Site Manager list, merged over every key. A rejected key is noted and the
    /// others still answer; any other failure fails the call, so no console goes missing quietly.
    async fn cloud_list(&self, path: &str, identity: &[&str]) -> R<Vec<Value>> {
        let keys = self.keys().await?;
        let owner_field = if path == "/v1/hosts" { "id" } else { "hostId" };
        let mut out: Vec<Value> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut rejection = None;
        let mut answered = false;
        for (name, key) in &keys {
            let v = match self.send_with(key, None, Method::GET, path, &[], None).await {
                Ok((_, v)) => v,
                Err(UpErr::KeyRejected(status)) => {
                    let note = format!("key \"{name}\" rejected by UniFi (HTTP {status})");
                    tracing::warn!("{note}");
                    self.rejected
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(name.clone(), note);
                    rejection = Some(UpErr::KeyRejected(status));
                    continue;
                }
                Err(e) => return Err(e),
            };
            answered = true;
            self.rejected.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
            for row in v.get("data").and_then(Value::as_array).into_iter().flatten() {
                let host = s(row, owner_field);
                if !host.is_empty() {
                    let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners.insert(host, key.clone());
                }
                let id: Vec<String> = identity.iter().map(|f| s(row, f)).collect();
                if id.iter().all(String::is_empty) || seen.insert(id) {
                    out.push(row.clone());
                }
            }
        }
        match rejection {
            Some(e) if !answered => Err(e),
            _ => Ok(out),
        }
    }

    /// The names of the configured keys, and which of them UniFi last rejected.
    pub async fn key_state(&self) -> (Vec<String>, Vec<String>) {
        let names: Vec<String> = self
            .keys()
            .await
            .map_or_else(|_| Vec::new(), |k| k.into_iter().map(|(n, _)| n).collect());
        let rejected = self.rejected.lock().unwrap_or_else(|e| e.into_inner());
        let errors = names.iter().filter_map(|n| rejected.get(n).cloned()).collect();
        (names, errors)
    }

    async fn send_with(
        &self,
        key: &str,
        console: Option<&str>,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> R<(u16, Value)> {
        let mut hv = HeaderValue::from_str(key)
            .map_err(|_| UpErr::NoKey("the key file holds characters not valid in a header".into()))?;
        hv.set_sensitive(true);
        let url = format!("{}{}", self.cfg.base_url, self.route(path));
        for attempt in 0..2 {
            if let Some(c) = console {
                self.throttle(c).await?;
            }
            let mut req = self
                .http
                .request(method.clone(), &url)
                .header("X-API-KEY", hv.clone())
                .header("Accept", "application/json");
            if !query.is_empty() {
                req = req.query(query);
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let mut resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    self.observe("network_error");
                    return Err(if e.is_timeout() {
                        UpErr::Timeout
                    } else {
                        UpErr::Unreachable
                    });
                }
            };
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            let mut buf: Vec<u8> = Vec::new();
            loop {
                match resp.chunk().await {
                    Ok(Some(c)) => {
                        buf.extend_from_slice(&c);
                        if buf.len() > self.cfg.max_bytes {
                            return Err(UpErr::TooLarge);
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        return Err(if e.is_timeout() {
                            UpErr::Timeout
                        } else {
                            UpErr::Unreachable
                        });
                    }
                }
            }
            self.observe(&status.to_string());
            return match status {
                200..=299 => {
                    if buf.is_empty() {
                        Ok((status, Value::Null))
                    } else {
                        serde_json::from_slice(&buf)
                            .map(|v| (status, v))
                            .map_err(|_| UpErr::Other("UniFi answered with something that is not JSON.".into()))
                    }
                }
                401 | 403 => Err(UpErr::KeyRejected(status)),
                404 => Err(UpErr::NotFound(
                    path.split('?').next().unwrap_or("").chars().take(120).collect(),
                )),
                429 => {
                    let wait = retry_after.unwrap_or(2);
                    if attempt == 0 && Duration::from_secs(wait) <= MAX_WAIT / 2 {
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        continue;
                    }
                    Err(UpErr::RateLimited(Some(wait)))
                }
                _ => Err(UpErr::Status(
                    status,
                    String::from_utf8_lossy(&buf).chars().take(200).collect(),
                )),
            };
        }
        Err(UpErr::RateLimited(None))
    }

    pub(crate) async fn con_get(&self, host: &str, path: &str) -> R<Value> {
        self.send(Some(host), Method::GET, path, &[], None).await
    }

    /// All rows of a connector `{data: [...]}` list, up to `MAX_PAGES` pages of 200.
    pub(crate) async fn list_all(&self, host: &str, path: &str) -> R<Vec<Value>> {
        let mut out: Vec<Value> = Vec::new();
        for page in 0..MAX_PAGES {
            let q = [("limit", "200".to_string()), ("offset", (page * 200).to_string())];
            let v = self.send(Some(host), Method::GET, path, &q, None).await?;
            let rows = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
            let n = rows.len();
            out.extend(rows);
            if n < 200 {
                break;
            }
        }
        Ok(out)
    }

    // ---- consoles and sites -----------------------------------------------------

    /// Every console the key can see: (id, name). Cached briefly.
    pub async fn host_list(&self) -> R<HostList> {
        {
            let c = self.caches.lock().await;
            if let Some((t, l)) = &c.hosts
                && t.elapsed() < HOST_TTL
            {
                return Ok(l.clone());
            }
        }
        let flight = self.flight_lock("hosts");
        let _flight = flight.lock().await;
        {
            let c = self.caches.lock().await;
            if let Some((t, l)) = &c.hosts
                && t.elapsed() < HOST_TTL
            {
                return Ok(l.clone());
            }
        }
        let rows = self.hosts_raw().await?;
        let groups = self.device_groups().await.unwrap_or_default();
        let list: HostList = rows
            .iter()
            .map(|r| {
                let id = s(r, "id");
                let name = os(r, "name")
                    .or_else(|| os(r, "friendlyName"))
                    .or_else(|| {
                        r.pointer("/reportedState/name")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .or_else(|| {
                        groups
                            .iter()
                            .find(|g| s(g, "hostId") == id)
                            .and_then(|g| os(g, "hostName"))
                    })
                    .unwrap_or_else(|| "(unnamed console)".into());
                (id, name)
            })
            .collect();
        self.caches.lock().await.hosts = Some((Instant::now(), list.clone()));
        Ok(list)
    }

    /// The consoles' own site lists via the connector, cached.
    pub async fn site_list(&self, host: &str) -> R<HostList> {
        {
            let c = self.caches.lock().await;
            if let Some((t, l)) = c.sites.get(host)
                && t.elapsed() < SITE_TTL
            {
                return Ok(l.clone());
            }
        }
        let flight = self.flight_lock(&format!("sites:{host}"));
        let _flight = flight.lock().await;
        {
            let c = self.caches.lock().await;
            if let Some((t, l)) = c.sites.get(host)
                && t.elapsed() < SITE_TTL
            {
                return Ok(l.clone());
            }
        }
        let rows = self
            .list_all(
                host,
                &format!("/v1/connector/consoles/{}/network/integration/v1/sites", enc(host)),
            )
            .await?;
        let list: HostList = rows
            .iter()
            .map(|r| (s(r, "id"), os(r, "name").unwrap_or_else(|| "(unnamed site)".into())))
            .collect();
        self.caches
            .lock()
            .await
            .sites
            .insert(host.to_string(), (Instant::now(), list.clone()));
        Ok(list)
    }

    pub(crate) async fn cloud_sites(&self) -> R<Vec<Value>> {
        {
            let c = self.caches.lock().await;
            if let Some((t, l)) = &c.cloud_sites
                && t.elapsed() < SITE_TTL
            {
                return Ok(l.clone());
            }
        }
        let flight = self.flight_lock("cloud_sites");
        let _flight = flight.lock().await;
        {
            let c = self.caches.lock().await;
            if let Some((t, l)) = &c.cloud_sites
                && t.elapsed() < SITE_TTL
            {
                return Ok(l.clone());
            }
        }
        let rows = self.sites().await?;
        self.caches.lock().await.cloud_sites = Some((Instant::now(), rows.clone()));
        Ok(rows)
    }

    /// The console for a call: the named one (which must exist), the only one,
    /// or `UNIFI_DEFAULT_HOST_ID`; otherwise an error listing the choices.
    pub async fn resolve_host(&self, want: Option<&str>) -> R<(String, String)> {
        let hosts = self.host_list().await?;
        let found = |id: &str| hosts.iter().find(|(h, _)| h == id).cloned();
        if let Some(w) = want {
            return found(w).ok_or_else(|| {
                UpErr::Choose(format!(
                    "Unknown host_id \"{w}\". Consoles this key can see: {}.",
                    choices(&hosts)
                ))
            });
        }
        match hosts.as_slice() {
            [] => Err(UpErr::Other("No UniFi console is linked to this API key.".into())),
            [one] => Ok(one.clone()),
            _ => self.cfg.default_host_id.as_deref().and_then(found).ok_or_else(|| {
                UpErr::Choose(format!(
                    "Several consoles are linked: pass host_id. Choices: {}.",
                    choices(&hosts)
                ))
            }),
        }
    }

    pub async fn resolve(&self, t: &Target) -> R<Ids> {
        let (host, host_name) = self.resolve_host(t.host.as_deref()).await?;
        let sites = self.site_list(&host).await?;
        let found = |id: &str| sites.iter().find(|(x, _)| x == id).cloned();
        let (site, site_name) = if let Some(w) = t.site.as_deref() {
            found(w).ok_or_else(|| {
                UpErr::Choose(format!(
                    "Unknown site_id \"{w}\" on console {host_name}. Sites: {}.",
                    choices(&sites)
                ))
            })?
        } else {
            match sites.as_slice() {
                [] => return Err(UpErr::Other(format!("Console {host_name} reported no sites."))),
                [one] => one.clone(),
                _ => self.cfg.default_site_id.as_deref().and_then(found).ok_or_else(|| {
                    UpErr::Choose(format!(
                        "Console {host_name} has several sites: pass site_id. Choices: {}.",
                        choices(&sites)
                    ))
                })?,
            }
        };
        let legacy_site = self
            .cloud_sites()
            .await
            .ok()
            .and_then(|rows| {
                rows.iter()
                    .find(|r| s(r, "hostId") == host && s(r, "siteId") == site)
                    .and_then(|r| r.pointer("/meta/name").and_then(Value::as_str).map(str::to_string))
            })
            .unwrap_or_else(|| "default".into());
        Ok(Ids {
            host,
            host_name,
            site,
            site_name,
            legacy_site,
        })
    }

    pub(crate) fn integ(ids: &Ids) -> String {
        format!(
            "/v1/connector/consoles/{}/network/integration/v1/sites/{}",
            enc(&ids.host),
            enc(&ids.site)
        )
    }

    pub(crate) fn legacy(ids: &Ids) -> String {
        format!(
            "/v1/connector/consoles/{}/network/api/s/{}",
            enc(&ids.host),
            enc(&ids.legacy_site)
        )
    }

    // ---- reads ------------------------------------------------------------------

    /// The path to ask for. Through the cloud it is the connector path; on a console reached
    /// directly (`UNIFI_LOCAL`) the same call lives under `/proxy/network/...`.
    fn route(&self, path: &str) -> String {
        if self.cfg.local
            && let Some(rest) = path.strip_prefix("/v1/connector/consoles/")
            && let Some(i) = rest.find("/network/")
        {
            return format!("/proxy{}", &rest[i..]);
        }
        path.to_string()
    }

    pub async fn sites(&self) -> R<Vec<Value>> {
        let mut parts = vec![(None, self.own_sites().await)];
        for (name, one) in &self.direct {
            parts.push((Some(name.as_str()), one.own_sites().await));
        }
        self.gather(parts)
    }

    /// The rows of every connection, a direct console's under its name. A connection that fails
    /// is noted and the others still answer; when all fail, the first failure is the answer.
    fn gather(&self, parts: Vec<(Option<&str>, R<Vec<Value>>)>) -> R<Vec<Value>> {
        let mut out = Vec::new();
        let mut first = None;
        let mut answered = false;
        for (name, part) in parts {
            let label = name.unwrap_or("main");
            let mut failed = self.unreachable.lock().unwrap_or_else(|e| e.into_inner());
            match part {
                Ok(mut rows) => {
                    answered = true;
                    failed.remove(label);
                    if let Some(n) = name {
                        for row in &mut rows {
                            row["hostId"] = json!(n);
                            if row.get("hostName").is_some() {
                                row["hostName"] = json!(n);
                            }
                        }
                    }
                    out.append(&mut rows);
                }
                Err(e) => {
                    tracing::warn!("UniFi connection {label}: {e}");
                    failed.insert(label.to_string(), format!("{label}: {e}"));
                    first.get_or_insert(e);
                }
            }
        }
        match first {
            Some(e) if !answered => Err(e),
            _ => Ok(out),
        }
    }

    /// Why each failing connection failed, the last time it was asked.
    pub fn connection_errors(&self) -> Vec<String> {
        let failed = self.unreachable.lock().unwrap_or_else(|e| e.into_inner());
        failed.values().cloned().collect()
    }

    async fn own_sites(&self) -> R<Vec<Value>> {
        if self.cfg.local {
            let rows = self.list_all(LOCAL_HOST, "/proxy/network/integration/v1/sites").await?;
            return Ok(rows
                .iter()
                .map(|r| {
                    json!({
                        "hostId": LOCAL_HOST,
                        "siteId": s(r, "id"),
                        "meta": {"name": os(r, "internalReference").or_else(|| os(r, "name")).unwrap_or_else(|| "default".into())},
                    })
                })
                .collect());
        }
        self.cloud_list("/v1/sites", &["hostId", "siteId"]).await
    }

    pub async fn hosts_raw(&self) -> R<Vec<Value>> {
        let mut rows = self
            .gather(vec![(None, self.own_hosts().await)])
            .or_else(|e| if self.direct.is_empty() { Err(e) } else { Ok(Vec::new()) })?;
        rows.extend(self.direct.iter().map(|(n, _)| json!({"id": n, "name": n})));
        Ok(rows)
    }

    async fn own_hosts(&self) -> R<Vec<Value>> {
        if self.cfg.local {
            let name = crate::config::host_authority(&self.cfg.base_url).unwrap_or_else(|| "console".into());
            return Ok(vec![json!({"id": LOCAL_HOST, "name": name})]);
        }
        self.cloud_list("/v1/hosts", &["id"]).await
    }

    pub async fn device_groups(&self) -> R<Vec<Value>> {
        let mut parts = vec![(None, self.own_device_groups().await)];
        for (name, one) in &self.direct {
            parts.push((Some(name.as_str()), one.own_device_groups().await));
        }
        self.gather(parts)
    }

    async fn own_device_groups(&self) -> R<Vec<Value>> {
        if self.cfg.local {
            let mut devices = Vec::new();
            for (site, _) in self.site_list(LOCAL_HOST).await? {
                let path = format!("/proxy/network/integration/v1/sites/{}/devices", enc(&site));
                for mut d in self.list_all(LOCAL_HOST, &path).await? {
                    // the cloud calls it `status: online`; the console says `state: ONLINE`
                    let status = s(&d, "state").to_lowercase();
                    d["status"] = json!(status);
                    devices.push(d);
                }
            }
            let name = crate::config::host_authority(&self.cfg.base_url).unwrap_or_else(|| "console".into());
            return Ok(vec![
                json!({"hostId": LOCAL_HOST, "hostName": name, "devices": devices}),
            ]);
        }
        self.cloud_list("/v1/devices", &["hostId"]).await
    }

    /// Client placement from the console's stat/sta. Best effort: a missing
    /// endpoint leaves it empty, but a rate limit or a rejected key is reported.
    async fn snapshot(&self, ids: &Ids) -> R<Snapshot> {
        let mut snap = Snapshot::default();
        let v = match self
            .con_get(&ids.host, &format!("{}/stat/sta", Self::legacy(ids)))
            .await
        {
            Ok(v) => v,
            Err(e) if hard(&e) => return Err(e),
            Err(_) => return Ok(snap),
        };
        for row in v.get("data").and_then(Value::as_array).into_iter().flatten() {
            let mac = norm_mac(&s(row, "mac"));
            if mac.is_empty() {
                continue;
            }
            let place = (s(row, "network"), num(row, "vlan"));
            if !place.0.is_empty() {
                *snap.by_network.entry(place.0.clone()).or_insert(0) += 1;
                if let Some(ip) = os(row, "ip") {
                    let prefix: Vec<&str> = ip.split('.').take(3).collect();
                    if prefix.len() == 3 {
                        snap.prefixes.insert(prefix.join("."), place.clone());
                    }
                }
            }
            if let Some(e) = os(row, "essid") {
                *snap.by_essid.entry(e).or_insert(0) += 1;
            }
            snap.by_mac.insert(mac, place);
        }
        Ok(snap)
    }

    /// Devices across every console (or one, with `host_filter`). Network
    /// placement is added for consoles with exactly one site.
    pub async fn devices(&self, host_filter: Option<&str>) -> R<Vec<DeviceOut>> {
        if let Some(h) = host_filter {
            self.resolve_host(Some(h)).await?;
        }
        let groups = self.device_groups().await?;
        let mut out = Vec::new();
        for g in groups
            .iter()
            .filter(|g| host_filter.is_none_or(|h| s(g, "hostId") == h))
        {
            let host = s(g, "hostId");
            let snap = match self.site_list(&host).await {
                Ok(sites) if sites.len() == 1 => {
                    let ids = self
                        .resolve(&Target {
                            host: Some(host.clone()),
                            site: None,
                        })
                        .await;
                    match ids {
                        Ok(i) => self.snapshot(&i).await?,
                        Err(e) if hard(&e) => return Err(e),
                        Err(_) => Snapshot::default(),
                    }
                }
                _ => Snapshot::default(),
            };
            for d in g.get("devices").and_then(Value::as_array).into_iter().flatten() {
                let ip = s(d, "ip");
                let prefix: Vec<&str> = ip.split('.').take(3).collect();
                let place = if prefix.len() == 3 {
                    snap.prefixes.get(&prefix.join(".")).cloned()
                } else {
                    None
                };
                let (network, vlan) = place.unwrap_or_default();
                out.push(DeviceOut {
                    host_id: host.clone(),
                    name: os(d, "name")
                        .or_else(|| os(d, "shortname"))
                        .unwrap_or_else(|| "(unnamed)".into()),
                    model: s(d, "model"),
                    mac: s(d, "mac"),
                    ip,
                    state: os(d, "status").unwrap_or_else(|| "unknown".into()),
                    version: s(d, "version"),
                    firmware: s(d, "firmwareStatus"),
                    product_line: s(d, "productLine"),
                    host: s(g, "hostName"),
                    network,
                    vlan,
                });
            }
        }
        Ok(out)
    }

    pub async fn clients(&self, ids: &Ids) -> R<Vec<ClientOut>> {
        let rows = self
            .list_all(&ids.host, &format!("{}/clients", Self::integ(ids)))
            .await?;
        let snap = self.snapshot(ids).await?;
        Ok(rows
            .iter()
            .map(|c| {
                let (network, vlan) = snap
                    .by_mac
                    .get(&norm_mac(&s(c, "macAddress")))
                    .cloned()
                    .unwrap_or_default();
                ClientOut {
                    id: s(c, "id"),
                    name: os(c, "name").unwrap_or_else(|| "(unknown)".into()),
                    kind: s(c, "type"),
                    ip: s(c, "ipAddress"),
                    mac: s(c, "macAddress"),
                    connected_at: s(c, "connectedAt"),
                    access: c
                        .pointer("/access/type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    network,
                    vlan,
                }
            })
            .collect())
    }

    pub(crate) async fn legacy_rows(&self, ids: &Ids, what: &str) -> R<Vec<Value>> {
        match self.con_get(&ids.host, &format!("{}/{what}", Self::legacy(ids))).await {
            Ok(v) => Ok(v.get("data").and_then(Value::as_array).cloned().unwrap_or_default()),
            Err(e) if hard(&e) => Err(e),
            Err(_) => Ok(vec![]),
        }
    }

    /// Networks, SSIDs and port forwards. A failing sub-list is empty.
    pub async fn inventory(&self, ids: &Ids) -> R<(Vec<NetworkOut>, Vec<WlanOut>, Vec<PortForwardOut>)> {
        let snap = self.snapshot(ids).await?;
        let net_rows = self.legacy_rows(ids, "rest/networkconf").await?;
        let networks: Vec<NetworkOut> = net_rows
            .iter()
            .filter(|n| !s(n, "_id").is_empty() && !s(n, "name").is_empty())
            .map(|n| NetworkOut {
                id: s(n, "_id"),
                name: s(n, "name"),
                enabled: bool_(n, "enabled") != Some(false),
                purpose: s(n, "purpose"),
                vlan: num(n, "vlan"),
                subnet: s(n, "ip_subnet"),
                dhcp: bool_(n, "dhcpd_enabled") == Some(true),
                client_count: snap.by_network.get(&s(n, "name")).copied().unwrap_or(0),
            })
            .collect();
        let name_by_id: HashMap<String, String> = networks.iter().map(|n| (n.id.clone(), n.name.clone())).collect();
        let wlans = self
            .legacy_rows(ids, "rest/wlanconf")
            .await?
            .iter()
            .filter(|w| !s(w, "_id").is_empty() && !s(w, "name").is_empty())
            .map(|w| WlanOut {
                id: s(w, "_id"),
                name: s(w, "name"),
                enabled: bool_(w, "enabled") != Some(false),
                security: s(w, "security"),
                wpa3: bool_(w, "wpa3_support") == Some(true),
                is_guest: bool_(w, "is_guest") == Some(true),
                hidden: bool_(w, "hide_ssid") == Some(true),
                network: name_by_id.get(&s(w, "networkconf_id")).cloned().unwrap_or_default(),
                client_count: snap.by_essid.get(&s(w, "name")).copied().unwrap_or(0),
            })
            .collect();
        let pf = self
            .legacy_rows(ids, "rest/portforward")
            .await?
            .iter()
            .filter(|p| !s(p, "_id").is_empty() && !s(p, "name").is_empty())
            .map(|p| PortForwardOut {
                id: s(p, "_id"),
                name: s(p, "name"),
                enabled: bool_(p, "enabled") != Some(false),
                proto: s(p, "proto"),
                dst_port: s(p, "dst_port"),
                forward_to: s(p, "fwd"),
                forward_port: s(p, "fwd_port"),
            })
            .collect();
        Ok((networks, wlans, pf))
    }

    pub async fn zones(&self, ids: &Ids) -> R<Vec<ZoneOut>> {
        let base = Self::integ(ids);
        let zones = self.list_all(&ids.host, &format!("{base}/firewall/zones")).await?;
        let nets = self.list_all(&ids.host, &format!("{base}/networks")).await?;
        let net_name: HashMap<String, String> = nets.iter().map(|n| (s(n, "id"), s(n, "name"))).collect();
        Ok(zones
            .iter()
            .map(|z| ZoneOut {
                id: s(z, "id"),
                name: s(z, "name"),
                networks: z
                    .get("networkIds")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter_map(|id| net_name.get(id).cloned())
                    .collect(),
                system: z.pointer("/metadata/origin").and_then(Value::as_str) == Some("SYSTEM_DEFINED"),
            })
            .collect())
    }

    pub async fn policies(&self, ids: &Ids) -> R<Vec<PolicyOut>> {
        let base = Self::integ(ids);
        let zones = self.list_all(&ids.host, &format!("{base}/firewall/zones")).await?;
        let zname: HashMap<String, String> = zones.iter().map(|z| (s(z, "id"), s(z, "name"))).collect();
        let rows = self.list_all(&ids.host, &format!("{base}/firewall/policies")).await?;
        Ok(rows
            .iter()
            .map(|p| {
                let name = s(p, "name");
                PolicyOut {
                    id: s(p, "id"),
                    enabled: bool_(p, "enabled") == Some(true),
                    action: p
                        .pointer("/action/type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    from_zone: zname
                        .get(p.pointer("/source/zoneId").and_then(Value::as_str).unwrap_or(""))
                        .cloned()
                        .unwrap_or_default(),
                    to_zone: zname
                        .get(p.pointer("/destination/zoneId").and_then(Value::as_str).unwrap_or(""))
                        .cloned()
                        .unwrap_or_default(),
                    origin: p
                        .pointer("/metadata/origin")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    index: num(p, "index"),
                    description: os(p, "description"),
                    logging_enabled: bool_(p, "loggingEnabled"),
                    managed_binding: name.starts_with(BIND_PREFIX),
                    name,
                }
            })
            .collect())
    }

    pub async fn dhcp(&self, ids: &Ids) -> R<(Vec<DhcpScopeOut>, Vec<FixedIpOut>)> {
        let nets = self.legacy_rows(ids, "rest/networkconf").await?;
        let name_by_id: HashMap<String, String> = nets.iter().map(|n| (s(n, "_id"), s(n, "name"))).collect();
        let scopes = nets
            .iter()
            .filter(|n| s(n, "purpose") != "wan" && !s(n, "name").is_empty())
            .map(|n| DhcpScopeOut {
                network: s(n, "name"),
                vlan: num(n, "vlan"),
                subnet: s(n, "ip_subnet"),
                dhcp_enabled: bool_(n, "dhcpd_enabled") == Some(true),
                range_start: os(n, "dhcpd_start"),
                range_stop: os(n, "dhcpd_stop"),
                lease_seconds: num(n, "dhcpd_leasetime"),
            })
            .collect();
        let fixed = self
            .legacy_rows(ids, "rest/user")
            .await?
            .iter()
            .filter(|u| bool_(u, "use_fixedip") == Some(true) && !s(u, "fixed_ip").is_empty())
            .map(|u| FixedIpOut {
                mac: s(u, "mac"),
                name: os(u, "name").or_else(|| os(u, "hostname")).unwrap_or_default(),
                fixed_ip: s(u, "fixed_ip"),
                network: name_by_id.get(&s(u, "network_id")).cloned().unwrap_or_default(),
            })
            .collect();
        Ok((scopes, fixed))
    }

    // ---- write helpers ----------------------------------------------------------

    /// Resolve a MAC to the console's device id and name. The MAC map of a
    /// host/site is cached; a miss refetches it once.
    pub async fn device_by_mac(&self, ids: &Ids, mac: &str) -> R<(String, String)> {
        let want = norm_mac(mac);
        let key = (ids.host.clone(), ids.site.clone());
        {
            let c = self.caches.lock().await;
            if let Some((t, m)) = c.macs.get(&key)
                && t.elapsed() < MAC_TTL
                && let Some(hit) = m.get(&want)
            {
                return Ok(hit.clone());
            }
        }
        let rows = self
            .list_all(&ids.host, &format!("{}/devices", Self::integ(ids)))
            .await?;
        let map: MacMap = rows
            .iter()
            .map(|d| {
                (
                    norm_mac(&s(d, "macAddress")),
                    (s(d, "id"), os(d, "name").unwrap_or_else(|| s(d, "macAddress"))),
                )
            })
            .collect();
        let hit = map.get(&want).cloned();
        self.caches.lock().await.macs.insert(key, (Instant::now(), map));
        hit.ok_or_else(|| {
            UpErr::Other(format!(
                "No device on {} / {} matches MAC {mac}. Use a MAC from the device list.",
                ids.host_name, ids.site_name
            ))
        })
    }

    async fn forget_macs(&self, ids: &Ids) {
        self.caches
            .lock()
            .await
            .macs
            .remove(&(ids.host.clone(), ids.site.clone()));
    }

    async fn action(&self, ids: &Ids, path: String, body: Value) -> R<()> {
        let r = self.send(Some(&ids.host), Method::POST, &path, &[], Some(&body)).await;
        if matches!(r, Err(UpErr::NotFound(_))) {
            self.forget_macs(ids).await;
        }
        r.map(|_| ())
    }

    pub async fn restart_device(&self, ids: &Ids, device_id: &str) -> R<()> {
        self.action(
            ids,
            format!("{}/devices/{}/actions", Self::integ(ids), enc(device_id)),
            json!({"action": "RESTART"}),
        )
        .await
    }

    pub async fn power_cycle_port(&self, ids: &Ids, device_id: &str, port: u32) -> R<()> {
        self.action(
            ids,
            format!(
                "{}/devices/{}/interfaces/ports/{port}/actions",
                Self::integ(ids),
                enc(device_id)
            ),
            json!({"action": "POWER_CYCLE"}),
        )
        .await
    }

    pub async fn guest_access(&self, ids: &Ids, client_id: &str, authorize: bool, minutes: Option<u32>) -> R<()> {
        let mut body = json!({"action": if authorize { "AUTHORIZE_GUEST_ACCESS" } else { "UNAUTHORIZE_GUEST_ACCESS" }});
        if let (true, Some(m)) = (authorize, minutes) {
            body["timeLimitMinutes"] = json!(m);
        }
        self.action(
            ids,
            format!("{}/clients/{}/actions", Self::integ(ids), enc(client_id)),
            body,
        )
        .await
    }

    pub async fn net_infos(&self, ids: &Ids) -> R<Vec<NetInfo>> {
        let base = Self::integ(ids);
        let list = self.list_all(&ids.host, &format!("{base}/networks")).await?;
        let mut out = Vec::new();
        for n in &list {
            let id = s(n, "id");
            let d = self
                .con_get(&ids.host, &format!("{base}/networks/{}", enc(&id)))
                .await?;
            out.push(NetInfo {
                name: s(n, "name"),
                zone_id: os(&d, "zoneId").or_else(|| os(n, "zoneId")).unwrap_or_default(),
                host_ip: d
                    .pointer("/ipv4Configuration/hostIpAddress")
                    .and_then(Value::as_str)
                    .and_then(|x| x.parse().ok()),
                prefix: d
                    .pointer("/ipv4Configuration/prefixLength")
                    .and_then(Value::as_u64)
                    .map(|p| p as u8),
                id,
            });
        }
        Ok(out)
    }

    /// Resolve both addresses to zones through the networks that own them and
    /// build the `bind:` binding policy. Nothing is changed.
    pub async fn plan_binding(
        &self,
        ids: &Ids,
        client: Ipv4Addr,
        server: Ipv4Addr,
        ports: &[u16],
        label: &str,
    ) -> R<BindingPlan> {
        let name = format!("{BIND_PREFIX}{label}");
        self.plan_binding_with(
            ids,
            &PolicySpec {
                description: "managed: service-binding",
                name: &name,
                src: client,
                dst: server,
                ports,
                proto: Proto::Both,
            },
            None,
        )
        .await
    }

    /// The generic planner: zones come from the networks that own the addresses,
    /// duplicate zone names and same-zone bindings are refused, and `must_touch`
    /// (a zone id) requires one end to be in that zone.
    pub async fn plan_binding_with(
        &self,
        ids: &Ids,
        spec: &PolicySpec<'_>,
        must_touch_zone_name: Option<&str>,
    ) -> R<BindingPlan> {
        let zones = self.zone_refs(ids).await?;
        if let Some(zn) = must_touch_zone_name
            && !zones.iter().any(|z| z.name == zn)
        {
            return Err(UpErr::Other(format!(
                "no \"{zn}\" zone: create the zone and network first"
            )));
        }
        let nets = self.net_infos(ids).await?;
        let src = zone_for_ip(spec.src, &nets, &zones).map_err(UpErr::Other)?;
        let dst = zone_for_ip(spec.dst, &nets, &zones).map_err(UpErr::Other)?;
        if src.id == dst.id {
            return Err(UpErr::Other(
                "Both addresses are in the same zone: no binding is needed.".into(),
            ));
        }
        if let Some(zn) = must_touch_zone_name
            && src.name != zn
            && dst.name != zn
        {
            return Err(UpErr::Other(format!(
                "one end must be in the {zn} zone: this tool only manages its own bindings"
            )));
        }
        let body = policy_body(spec, &src, &dst);
        Ok(BindingPlan {
            name: spec.name.to_string(),
            body,
            src_zone: src,
            dst_zone: dst,
        })
    }

    /// Every zone of the site; two with one name stop the operation.
    async fn zone_refs(&self, ids: &Ids) -> R<Vec<ZoneRef>> {
        let path = format!("{}/firewall/zones", Self::integ(ids));
        let zones: Vec<ZoneRef> = self
            .list_all(&ids.host, &path)
            .await?
            .iter()
            .map(|z| ZoneRef {
                id: s(z, "id"),
                name: s(z, "name"),
            })
            .collect();
        assert_unique_zone_names(&zones).map_err(UpErr::Other)?;
        Ok(zones)
    }

    /// Build the `bind:` policy that lets one address into a whole zone, and name the
    /// networks in it. Nothing is changed; `create_binding` makes it.
    pub async fn plan_zone_access(
        &self,
        ids: &Ids,
        client: Ipv4Addr,
        to_zone: &str,
        label: Option<&str>,
    ) -> R<(BindingPlan, Vec<String>)> {
        let zones = self.zone_refs(ids).await?;
        let dst = inner_zone(to_zone, &zones).map_err(UpErr::Other)?;
        let nets = self.net_infos(ids).await?;
        let src = zone_for_ip(client, &nets, &zones).map_err(UpErr::Other)?;
        if src.id == dst.id {
            return Err(UpErr::Other(format!(
                "{client} is in the {} zone itself: no policy is needed.",
                dst.name
            )));
        }
        let name = match label {
            Some(l) => format!("{BIND_PREFIX}{l}"),
            None => format!("{BIND_PREFIX}{client} -> {} zone", dst.name),
        };
        let inside = nets
            .iter()
            .filter(|n| n.zone_id == dst.id)
            .map(|n| n.name.clone())
            .collect();
        let plan = BindingPlan {
            body: zone_access_body(&name, &src, &dst, client),
            name,
            src_zone: src,
            dst_zone: dst,
        };
        Ok((plan, inside))
    }

    /// Create the planned `bind:` policy; refuses when one of that name exists.
    pub async fn create_binding(&self, ids: &Ids, plan: &BindingPlan) -> R<Option<String>> {
        self.create_binding_with(ids, BIND_PREFIX, plan).await
    }

    /// Create a planned policy whose name carries `prefix`; refuses a name outside
    /// the prefix and a name that already exists.
    pub async fn create_binding_with(&self, ids: &Ids, prefix: &str, plan: &BindingPlan) -> R<Option<String>> {
        if prefix.is_empty() || !plan.name.starts_with(prefix) {
            return Err(UpErr::Other(format!(
                "refusing to create a policy outside the {prefix:?} prefix"
            )));
        }
        if self.policies(ids).await?.iter().any(|p| p.name == plan.name) {
            return Err(UpErr::Other(format!(
                "A policy named \"{}\" already exists on this site.",
                plan.name
            )));
        }
        let v = self
            .send(
                Some(&ids.host),
                Method::POST,
                &format!("{}/firewall/policies", Self::integ(ids)),
                &[],
                Some(&plan.body),
            )
            .await?;
        Ok(os(&v, "id"))
    }

    /// The user-defined `bind: ` policies named exactly `name`.
    pub async fn find_bindings(&self, ids: &Ids, name: &str) -> R<Vec<PolicyOut>> {
        self.find_bindings_with(ids, BIND_PREFIX, name).await
    }

    /// The user-defined policies named exactly `name`, which must carry `prefix`.
    /// System-defined and derived policies are never returned.
    pub async fn find_bindings_with(&self, ids: &Ids, prefix: &str, name: &str) -> R<Vec<PolicyOut>> {
        if prefix.is_empty() || !name.starts_with(prefix) {
            return Err(UpErr::Other(format!(
                "only policies whose name starts with \"{prefix}\" can be changed"
            )));
        }
        Ok(self
            .policies(ids)
            .await?
            .into_iter()
            .filter(|p| p.name == name && p.origin != "SYSTEM_DEFINED" && p.origin != "DERIVED")
            .collect())
    }

    pub async fn delete_policy(&self, ids: &Ids, p: &PolicyOut) -> R<()> {
        self.delete_policy_with(ids, BIND_PREFIX, p).await
    }

    pub async fn delete_policy_with(&self, ids: &Ids, prefix: &str, p: &PolicyOut) -> R<()> {
        // Re-check at the point of deletion: never a policy outside the prefix.
        if prefix.is_empty() || !p.name.starts_with(prefix) || p.id.is_empty() {
            return Err(UpErr::Other(format!(
                "refusing to delete a policy outside the {prefix:?} prefix"
            )));
        }
        self.send(
            Some(&ids.host),
            Method::DELETE,
            &format!("{}/firewall/policies/{}", Self::integ(ids), enc(&p.id)),
            &[],
            None,
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod flight_tests {
    use super::*;

    #[tokio::test]
    async fn a_slow_call_on_one_key_does_not_block_another() {
        let u = Unifi::new(&UnifiCfg::load(&|_| None, false).unwrap(), None).unwrap();
        let slow = u.flight_lock("sites:c1");
        let _held = slow.lock().await; // a slow upstream call on c1
        let other = u.flight_lock("sites:c2");
        let got = tokio::time::timeout(std::time::Duration::from_millis(200), other.lock()).await;
        assert!(got.is_ok(), "another key waited on c1");
        assert!(
            Arc::ptr_eq(&slow, &u.flight_lock("sites:c1")),
            "the same key shares one lock"
        );
        let same = tokio::time::timeout(std::time::Duration::from_millis(100), slow.lock()).await;
        assert!(same.is_err(), "the same key waits");
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;

    fn unifi(local: bool) -> Unifi {
        let get = |k: &str| match k {
            "UNIFI_BASE_URL" => Some("https://console.example".to_string()),
            "UNIFI_LOCAL" if local => Some("true".to_string()),
            "UNIFI_CERT_SHA256" if local => Some("ab".repeat(32)),
            _ => None,
        };
        Unifi::new(&UnifiCfg::load(&get, false).unwrap(), None).unwrap()
    }

    #[test]
    fn local_mode_routes_connector_paths_to_the_console() {
        let u = unifi(true);
        assert_eq!(
            u.route("/v1/connector/consoles/local/network/integration/v1/sites/s1/clients"),
            "/proxy/network/integration/v1/sites/s1/clients"
        );
        assert_eq!(
            u.route("/v1/connector/consoles/local/network/v2/api/site/default/system-log/all"),
            "/proxy/network/v2/api/site/default/system-log/all"
        );
        assert_eq!(
            u.route("/proxy/network/integration/v1/sites"),
            "/proxy/network/integration/v1/sites"
        );
    }

    #[test]
    fn cloud_mode_leaves_paths_alone() {
        let u = unifi(false);
        let p = "/v1/connector/consoles/abc/network/integration/v1/sites";
        assert_eq!(u.route(p), p);
    }
}
