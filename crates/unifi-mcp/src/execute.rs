//! One tool that reads, `unifi_execute`, and one that changes, `unifi_change`:
//! each runs an operation by name.
//!
//! The reads come in two kinds. The named ones (`devices`, `threats`, ...) join
//! and tidy several UniFi calls. `read_path` reads any path of the console's
//! Network application as it is, so a new question needs no new release; what it
//! may ask, and that it only reads, is decided in `unifi_client::raw`, and keys
//! and passwords are hidden there before an answer gets here.
//!
//! The two tools are apart so that allowing the first in a client can never
//! allow a change. `unifi_change` runs gated operations
//! and is listed only where changes are switched on.

use std::sync::Arc;

use rmcp::model::JsonObject;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use unifi_client::raw::ReadPath;

use crate::auth::{Caller, Tier};
use crate::mcp::in_schema;
use crate::state::AppState;
use crate::tools::{self, Out, ToolRes, bad};
use crate::unifi::UpErr;

/// Largest `read_path` answer, in bytes. UniFi's own rows are wordy; `fields` keeps them short.
const MAX_RAW: usize = 40_000;

/// One operation: its name, what it does, the lowest tier, whether it changes anything, its arguments.
pub struct Op {
    pub name: &'static str,
    pub what: &'static str,
    pub tier: Tier,
    pub change: bool,
    schema: fn() -> Arc<JsonObject>,
}

const fn read(name: &'static str, what: &'static str, schema: fn() -> Arc<JsonObject>) -> Op {
    Op {
        name,
        what,
        tier: Tier::Read,
        change: false,
        schema,
    }
}

const fn change(name: &'static str, tier: Tier, what: &'static str, schema: fn() -> Arc<JsonObject>) -> Op {
    Op {
        name,
        what,
        tier,
        change: true,
        schema,
    }
}

pub const OPS: &[Op] = &[
    read(
        "help",
        "What can be asked: every operation, or one with its arguments in full.",
        in_schema::<HelpArgs>,
    ),
    read(
        "status",
        "Is UniFi reachable and the key accepted; counts of consoles, sites and devices.",
        in_schema::<NoArgs>,
    ),
    read(
        "hosts",
        "The consoles the key can see, with their host_id.",
        in_schema::<NoArgs>,
    ),
    read(
        "sites",
        "The sites on every console, with their host_id and site_id.",
        in_schema::<NoArgs>,
    ),
    read(
        "devices",
        "Gateways, switches, access points and cameras: model, address, firmware, online or not.",
        in_schema::<tools::ListDevicesArgs>,
    ),
    read(
        "clients",
        "What is connected now: name, address, wired or wireless, network, VLAN, since when.",
        in_schema::<tools::PageArgs>,
    ),
    read(
        "networks",
        "Networks and VLANs, Wi-Fi names (never passphrases) and port forwards.",
        in_schema::<tools::TargetArgs>,
    ),
    read(
        "firewall_policies",
        "Firewall policies with zones, action and order.",
        in_schema::<tools::ListPoliciesArgs>,
    ),
    read(
        "firewall_zones",
        "Firewall zones and the networks in each.",
        in_schema::<tools::TargetArgs>,
    ),
    read("dhcp", "DHCP ranges and fixed addresses.", in_schema::<tools::PageArgs>),
    read(
        "threats",
        "Intrusion events, newest first: rule, severity, blocked or only seen, who to whom. since_ms for \"anything new?\".",
        in_schema::<tools::ThreatsArgs>,
    ),
    read(
        "read_path",
        "Anything else: any path of the console's Network application, read only. help {\"operation\": \"read_path\"} lists useful ones.",
        in_schema::<ReadPathArgs>,
    ),
    change(
        "restart_device",
        Tier::Write,
        "Restart one device by MAC; it drops for about a minute.",
        in_schema::<tools::RestartArgs>,
    ),
    change(
        "power_cycle_port",
        Tier::Write,
        "Cut and restore power on one PoE port of a switch.",
        in_schema::<tools::PowerCycleArgs>,
    ),
    change(
        "guest_access",
        Tier::Write,
        "Grant one client guest access, or revoke it and disconnect the client.",
        in_schema::<tools::GuestArgs>,
    ),
    change(
        "firewall_binding_add",
        Tier::Admin,
        "Create one one-way ALLOW policy named `bind: <label>` between two private addresses.",
        in_schema::<tools::BindAddArgs>,
    ),
    change(
        "firewall_zone_access_add",
        Tier::Admin,
        "Let one private address reach everything in one zone: one one-way ALLOW policy named `bind: <label>`. firewall_binding_remove takes it back.",
        in_schema::<tools::ZoneAccessArgs>,
    ),
    change(
        "firewall_binding_remove",
        Tier::Admin,
        "Delete the policy named `bind: <label>`; no other policy can be touched.",
        in_schema::<tools::BindRemoveArgs>,
    ),
    change(
        "allow_list_add",
        Tier::Admin,
        "Put one address on the intrusion-prevention allow list: its traffic is no longer checked, for any device.",
        in_schema::<tools::AllowListArgs>,
    ),
    change(
        "allow_list_remove",
        Tier::Admin,
        "Take one address off the intrusion-prevention allow list, so that its traffic is checked again.",
        in_schema::<tools::AllowListArgs>,
    ),
    change(
        "signature_allow_add",
        Tier::Admin,
        "Exempt one device from one intrusion-prevention signature that is wrong about it; all others still check it.",
        in_schema::<tools::SignatureAllowArgs>,
    ),
    change(
        "signature_allow_remove",
        Tier::Admin,
        "Take that exemption back, so that the signature checks the device again.",
        in_schema::<tools::SignatureDisallowArgs>,
    ),
];

fn op(name: &str) -> Option<&'static Op> {
    OPS.iter().find(|o| o.name == name)
}

/// Paths worth knowing. `integration/v1` is documented by Ubiquiti; the others are what the
/// console's own pages use, so they can differ between versions.
const PATHS: &[(&str, &str)] = &[
    ("integration/v1/info", "version of the Network application"),
    (
        "integration/v1/sites/{site}/devices/ID",
        "one device in full: ports, radios, uplink, firmware",
    ),
    (
        "integration/v1/sites/{site}/devices/ID/statistics/latest",
        "its load, memory, uptime and uplink speed",
    ),
    ("integration/v1/sites/{site}/clients/ID", "one connected client"),
    (
        "integration/v1/sites/{site}/networks/ID",
        "one network; add /references for what uses it",
    ),
    (
        "integration/v1/sites/{site}/wifi/broadcasts",
        "Wi-Fi networks and their settings",
    ),
    (
        "integration/v1/sites/{site}/firewall/policies/ID",
        "one firewall policy in full",
    ),
    ("integration/v1/sites/{site}/acl-rules", "switch access rules"),
    ("integration/v1/sites/{site}/dns/policies", "local DNS records"),
    (
        "integration/v1/sites/{site}/traffic-matching-lists",
        "address and port lists used by policies",
    ),
    ("integration/v1/sites/{site}/wans", "internet connections"),
    (
        "integration/v1/sites/{site}/vpn/servers",
        "VPN servers; vpn/site-to-site-tunnels for tunnels",
    ),
    ("integration/v1/sites/{site}/switching/lags", "link aggregation groups"),
    ("integration/v1/pending-devices", "devices waiting to be adopted"),
    ("api/s/{site}/stat/health", "health of internet, LAN, Wi-Fi and VPN"),
    ("api/s/{site}/stat/sysinfo", "console version, uptime and updates"),
    (
        "api/s/{site}/stat/device",
        "live device statistics: use fields, e.g. name, system-stats, port_table.name, port_table.poe_power",
    ),
    (
        "api/s/{site}/stat/sta",
        "connected clients with signal, speed and traffic",
    ),
    ("api/s/{site}/stat/alarm", "alarms"),
    ("api/s/{site}/stat/event", "events"),
    ("api/s/{site}/stat/routing", "active routes"),
    ("api/s/{site}/stat/rogueap", "other access points nearby"),
    (
        "api/s/{site}/stat/report/daily.site",
        "traffic history; body {\"attrs\": [\"time\", \"wan-rx_bytes\", \"wan-tx_bytes\", \"num_sta\"], \"start\": MS, \"end\": MS}; also hourly or 5minutes, and .user or .ap",
    ),
    (
        "api/s/{site}/rest/setting",
        "every site setting, one row per section; use find or fields",
    ),
    ("api/s/{site}/rest/portconf", "switch port profiles"),
    ("api/s/{site}/rest/firewallgroup", "address and port groups"),
    ("api/s/{site}/rest/routing", "static routes"),
    ("api/s/{site}/stat/dynamicdns", "dynamic DNS state"),
    (
        "v2/api/site/{site}/traffic-flows",
        "who talked to whom; body with any of risk, action, source_ip, destination_ip, policy_type (lists), timestampFrom, timestampTo, pageNumber; the last day by default",
    ),
    (
        "v2/api/site/{site}/system-log/all",
        "the console's log; body {\"categories\": [\"SECURITY\"]}, timestampFrom, timestampTo; the last day by default",
    ),
    ("v2/api/site/{site}/trafficrules", "traffic rules"),
    ("v2/api/site/{site}/trafficroutes", "policy-based routes"),
    ("v2/api/site/{site}/static-dns", "local DNS records on older versions"),
    ("v2/api/site/{site}/apgroups", "access point groups"),
];

// ---- arguments ------------------------------------------------------------------

/// `unifi_execute` and `unifi_change` take the same two things.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExecuteArgs {
    /// The operation to run. Start with help when unsure.
    #[schemars(extend("enum" = names(false)))]
    pub operation: String,
    /// The operation's arguments, e.g. {"days": 7} for threats. Leave out for none.
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChangeArgs {
    /// The change to make.
    #[schemars(extend("enum" = names(true)))]
    pub operation: String,
    /// Its arguments: always host_id and site_id, then dry_run: true to preview or confirm: true to run.
    pub arguments: Map<String, Value>,
}

fn names(change: bool) -> Vec<&'static str> {
    OPS.iter().filter(|o| o.change == change).map(|o| o.name).collect()
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct NoArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HelpArgs {
    /// Only this operation, with its arguments in full.
    pub operation: Option<String>,
}

fn d100() -> u32 {
    100
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadPathArgs {
    /// The path, with {site} for the site, e.g. "api/s/{site}/stat/health". Other ids go in as they are.
    pub path: String,
    /// Console id from the hosts operation. Optional when only one console exists.
    pub host_id: Option<String>,
    /// Site id from the sites operation. Optional when the console has one site.
    pub site_id: Option<String>,
    /// Query parameters for UniFi, e.g. {"limit": 200, "offset": 0} on an integration/v1 list, which otherwise sends 25 rows.
    #[serde(default)]
    pub query: Map<String, Value>,
    /// Only for the searches that take one (traffic-flows, system-log/all, stat/report/...).
    pub body: Option<Value>,
    /// Keep only these fields of each row; dots go deeper, also into lists: ["name", "port_table.poe_power"].
    #[serde(default)]
    pub fields: Vec<String>,
    /// Keep only rows that contain this text, in any case.
    pub find: Option<String>,
    /// Maximum rows to return (1 to 500, default 100).
    #[serde(default = "d100")]
    #[schemars(range(min = 1, max = 500))]
    pub limit: u32,
    /// Rows to skip, for paging through what UniFi sent.
    #[serde(default)]
    pub offset: u32,
}

/// The arguments as `T`. A name the operation does not have is an error, not a silent nothing.
fn parse<T: DeserializeOwned>(o: &Op, args: &Map<String, Value>) -> Result<T, Out> {
    let schema = (o.schema)();
    let known: Vec<&str> = schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|p| p.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let takes = if known.is_empty() {
        "no arguments".to_string()
    } else {
        known.join(", ")
    };
    if let Some(k) = args.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(bad(format!("{} has no argument {k:?}. It takes: {takes}.", o.name)));
    }
    serde_json::from_value(Value::Object(args.clone()))
        .map_err(|e| bad(format!("Arguments for {}: {e}. It takes: {takes}.", o.name)))
}

// ---- running ----------------------------------------------------------------------

/// The operation's name when it is one, for metrics: never the caller's own text.
pub fn label(name: &str) -> &'static str {
    op(name).map_or("unknown", |o| o.name)
}

/// Run a read. The caller has passed the read gate.
pub async fn execute(st: &AppState, name: &str, args: &Map<String, Value>) -> ToolRes {
    let Some(o) = op(name) else {
        return Err(bad(format!(
            "There is no operation {:?}. Operations: {}.",
            name.chars().take(60).collect::<String>(),
            names(false).join(", ")
        )));
    };
    if o.change {
        return Err(tools::refused(
            if st.cfg.writes_enabled {
                format!("Not run: unifi_execute only reads. {name} changes the network: use unifi_change.")
            } else {
                format!(
                    "Not run: unifi_execute only reads, and {name} changes the network. Changes are switched off on this server (UNIFI_WRITES_ENABLED is not \"true\")."
                )
            },
            "blocked",
        ));
    }
    match o.name {
        "help" => help(st, &parse(o, args)?),
        "status" => parse::<NoArgs>(o, args).map(|_| tools::status(st))?.await,
        "hosts" => parse::<NoArgs>(o, args).map(|_| tools::hosts(st))?.await,
        "sites" => parse::<NoArgs>(o, args).map(|_| tools::sites(st))?.await,
        "devices" => tools::devices(st, &parse(o, args)?).await,
        "clients" => tools::clients(st, &parse(o, args)?).await,
        "networks" => tools::networks(st, &parse(o, args)?).await,
        "firewall_policies" => tools::policies(st, &parse(o, args)?).await,
        "firewall_zones" => tools::zones(st, &parse(o, args)?).await,
        "dhcp" => tools::dhcp(st, &parse(o, args)?).await,
        "threats" => tools::threats(st, &parse(o, args)?).await,
        "read_path" => read_path(st, &parse(o, args)?).await,
        _ => Err(bad("This operation is not available.")),
    }
}

/// Run a change. Every gate (tier, switch, confirm, rate limit, audit) is in the operation itself.
pub async fn run_change(st: &AppState, c: &Caller, name: &str, args: &Map<String, Value>) -> ToolRes {
    let Some(o) = op(name).filter(|o| o.change) else {
        return Err(bad(format!(
            "There is no such change. Changes: {}. To read, use unifi_execute.",
            names(true).join(", ")
        )));
    };
    // The tier first, so that a refusal says what is missing before it says what is wrong.
    tools::require(st, c, o.name, o.tier)?;
    match o.name {
        "restart_device" => tools::restart_device(st, c, &parse(o, args)?).await,
        "power_cycle_port" => tools::power_cycle_port(st, c, &parse(o, args)?).await,
        "guest_access" => tools::guest_access(st, c, &parse(o, args)?).await,
        "firewall_binding_add" => tools::binding_add(st, c, &parse(o, args)?).await,
        "firewall_zone_access_add" => tools::zone_access_add(st, c, &parse(o, args)?).await,
        "firewall_binding_remove" => tools::binding_remove(st, c, &parse(o, args)?).await,
        "allow_list_add" => tools::allow_list_add(st, c, &parse(o, args)?).await,
        "allow_list_remove" => tools::allow_list_remove(st, c, &parse(o, args)?).await,
        "signature_allow_add" => tools::signature_allow_add(st, c, &parse(o, args)?).await,
        "signature_allow_remove" => tools::signature_allow_remove(st, c, &parse(o, args)?).await,
        _ => Err(bad("This change is not available.")),
    }
}

/// The tool and operation behind an earlier tool name, from when each operation was a tool.
/// They are no longer listed, but a client that remembers one is still served.
pub fn former_tool(name: &str) -> Option<(&'static str, &'static str)> {
    let rest = name.strip_prefix("unifi_")?;
    let o = match rest {
        "api_status" => op("status"),
        _ => match rest.strip_prefix("list_") {
            Some(r) => op(r).filter(|o| !o.change && !matches!(o.name, "help" | "status" | "read_path")),
            None => op(rest).filter(|o| o.change),
        },
    }?;
    Some((if o.change { "unifi_change" } else { "unifi_execute" }, o.name))
}

// ---- help -------------------------------------------------------------------------

fn help(st: &AppState, a: &HelpArgs) -> ToolRes {
    let on = st.cfg.writes_enabled;
    if let Some(name) = a.operation.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        let Some(o) = op(name).filter(|o| on || !o.change) else {
            return Err(bad(format!(
                "There is no operation {:?} here. Operations: {}.",
                name.chars().take(60).collect::<String>(),
                names(false).join(", ")
            )));
        };
        let mut v = json!({"operation": o.name, "what": o.what, "arguments": Value::Object((*(o.schema)()).clone())});
        if o.name == "read_path" {
            v["paths"] = PATHS.iter().map(|(p, w)| json!({"path": p, "what": w})).collect();
            v["note"] = json!(
                "ID is an id from another answer. Paths under integration/v1 are documented by Ubiquiti at developer.ui.com; the others are the console's own and can differ between versions. Other paths of these three families can be read too. Fields that hold keys, passwords or codes come back as [hidden]."
            );
        }
        return Ok(v);
    }
    let brief = |change: bool| -> Vec<Value> {
        OPS.iter()
            .filter(|o| o.change == change)
            .map(|o| {
                let args: Vec<String> = (o.schema)()
                    .get("properties")
                    .and_then(Value::as_object)
                    .map(|p| p.keys().cloned().collect())
                    .unwrap_or_default();
                json!({"operation": o.name, "what": o.what, "arguments": args})
            })
            .collect()
    };
    let mut v = json!({
        "operations": brief(false),
        "more": "help with {\"operation\": NAME} explains the arguments; for read_path it lists useful paths.",
        "changes_enabled": on,
    });
    if on {
        v["changes"] = json!({"tool": "unifi_change", "operations": brief(true)});
    }
    Ok(v)
}

// ---- any path ---------------------------------------------------------------------

#[derive(Serialize)]
struct PathOut {
    path: String,
    /// The rows, when UniFi answered with a list.
    #[serde(skip_serializing_if = "Option::is_none")]
    rows: Option<Vec<Value>>,
    /// The answer, when it is not a list.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<usize>,
    /// Fields whose content was hidden: keys, passwords and codes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hidden_fields: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// The value at a dotted path; a list on the way gives a list of what its entries hold.
fn at(v: &Value, path: &[&str]) -> Option<Value> {
    let Some((head, rest)) = path.split_first() else {
        return Some(v.clone());
    };
    match v {
        Value::Object(m) => at(m.get(*head)?, rest),
        Value::Array(a) => {
            let found: Vec<Value> = a.iter().filter_map(|x| at(x, path)).collect();
            (!found.is_empty()).then_some(Value::Array(found))
        }
        _ => None,
    }
}

fn pick(row: &Value, fields: &[String]) -> Value {
    if fields.is_empty() {
        return row.clone();
    }
    let kept = fields.iter().filter_map(|f| {
        let path: Vec<&str> = f.split('.').collect();
        // A name may itself hold a dot.
        let v = row.get(f).cloned().or_else(|| at(row, &path))?;
        Some((f.clone(), v))
    });
    Value::Object(kept.collect())
}

fn field_names(v: &Value) -> String {
    let names: Vec<&str> = v
        .as_object()
        .map(|m| m.keys().take(80).map(String::as_str).collect())
        .unwrap_or_default();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

fn too_large(sample: &Value) -> Out {
    bad(format!(
        "The answer is too large. Name the `fields` you need. Fields here: {}.",
        field_names(sample)
    ))
}

async fn read_path(st: &AppState, a: &ReadPathArgs) -> ToolRes {
    let path = ReadPath::parse(&a.path).map_err(bad)?;
    if a.fields.len() > 40 || a.fields.iter().any(|f| f.is_empty() || f.len() > 200) {
        return Err(bad("fields takes at most 40 names."));
    }
    let clean = |o: &Option<String>| {
        o.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let (host, ids) = if path.needs_site() {
        let ids = tools::resolve(st, &a.host_id, &a.site_id).await?;
        (ids.host.clone(), Some(ids))
    } else {
        (st.unifi.resolve_host(clean(&a.host_id).as_deref()).await?.0, None)
    };
    let got = st
        .unifi
        .read_path(&host, ids.as_ref(), &path, &a.query, a.body.as_ref())
        .await
        .map_err(|e| match e {
            UpErr::NotFound(_) => bad(format!(
                "This console has nothing at {} (404). An id may be wrong, or its version lacks the path; help {{\"operation\": \"read_path\"}} lists useful ones.",
                a.path.trim()
            )),
            UpErr::KeyRejected(403) => tools::refused("UniFi refused this path (403). The API key may not read it, or api.ui.com passes on only integration/v1 paths.", "denied"),
            e => e.into(),
        })?;

    let mut out = PathOut {
        path: a.path.trim().to_string(),
        rows: None,
        value: None,
        total: None,
        next_offset: None,
        hidden_fields: got.hidden.into_iter().take(40).collect(),
        notes: vec![],
    };
    let mut answer = got.value;
    // Lists come bare, or under `data` with UniFi's own counts beside it.
    let of_unifi = answer.get("totalCount").and_then(Value::as_u64);
    let rows = match &mut answer {
        Value::Array(r) => Some(std::mem::take(r)),
        Value::Object(m) => match m.get_mut("data") {
            Some(Value::Array(r)) => Some(std::mem::take(r)),
            _ => None,
        },
        _ => None,
    };
    let Some(rows) = rows else {
        let v = pick(&answer, &a.fields);
        if v.to_string().len() > MAX_RAW {
            return Err(too_large(&v));
        }
        out.value = Some(v);
        return finish(&out);
    };

    if let Some(all) = of_unifi
        && all > rows.len() as u64
    {
        out.notes.push(format!(
            "UniFi sent {} of {all} rows. For the others, pass query {{\"limit\": 200, \"offset\": N}}.",
            rows.len()
        ));
    }
    if answer.get("has_next").and_then(Value::as_bool) == Some(true)
        || answer
            .get("total_page_count")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 1)
    {
        out.notes
            .push("UniFi has more pages: ask for the next pageNumber in body.".into());
    }
    let find = clean(&a.find).map(|f| f.to_lowercase());
    let rows: Vec<Value> = rows
        .into_iter()
        .filter(|r| find.as_ref().is_none_or(|f| r.to_string().to_lowercase().contains(f)))
        .collect();
    let (offset, limit) = (a.offset as usize, a.limit.clamp(1, 500) as usize);
    let (mut kept, mut size, mut full) = (vec![], 0usize, false);
    for r in rows.iter().skip(offset).take(limit) {
        let p = pick(r, &a.fields);
        size += p.to_string().len() + 1;
        if size > MAX_RAW {
            if kept.is_empty() {
                return Err(too_large(r));
            }
            full = true;
            break;
        }
        kept.push(p);
    }
    if !a.fields.is_empty() && !kept.is_empty() && kept.iter().all(|k| k.as_object().is_some_and(Map::is_empty)) {
        return Err(bad(format!(
            "No row has any of these fields. Fields here: {}.",
            rows.first().map(field_names).unwrap_or_default()
        )));
    }
    let next = offset + kept.len();
    if full {
        out.notes.push(format!(
            "Cut after {} rows to keep the answer short: name `fields`, or go on from next_offset.",
            kept.len()
        ));
    }
    out.total = Some(rows.len());
    out.next_offset = (next < rows.len()).then_some(next);
    out.rows = Some(kept);
    finish(&out)
}

fn finish(out: &PathOut) -> ToolRes {
    let v = serde_json::to_value(out).map_err(|e| bad(format!("could not serialize the result: {e}")))?;
    if v.to_string().len() > tools::MAX_BYTES {
        return Err(bad("The answer is too large. Name the `fields` you need."));
    }
    Ok(v)
}
