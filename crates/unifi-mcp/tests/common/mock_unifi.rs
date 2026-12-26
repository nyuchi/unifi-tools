//! An in-memory fake of the UniFi cloud (api.ui.com): the Site Manager
//! endpoints plus the connector bridge to each console's Integration API and
//! its own legacy API. Several consoles with several sites each. It records
//! every request so tests can prove what was (and was not) sent. All data is
//! fictional (documentation-style addresses and locally administered MACs).
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

pub const KEY: &str = "test-api-key-not-a-secret";
pub const PASSPHRASE: &str = "hunter2-wifi-passphrase";

pub struct SiteData {
    pub id: String,
    pub legacy: String,
    pub display: String,
    pub zones: Vec<Value>,
    pub networks: Vec<Value>,
    pub policies: Vec<Value>,
    pub devices: Vec<Value>,
    pub clients: Vec<Value>,
    pub legacy_sta: Vec<Value>,
    pub legacy_networkconf: Vec<Value>,
    pub legacy_wlanconf: Vec<Value>,
    pub legacy_portforward: Vec<Value>,
    pub legacy_user: Vec<Value>,
    /// Security log rows; `None` is a console without the log (404).
    pub system_log: Option<Vec<Value>>,
    /// Traffic flows; `None` is a console without them (404).
    pub traffic_flows: Option<Vec<Value>>,
    /// The settings section with the allow list; `None` is a console without it.
    pub ips_suppression: Option<Value>,
}

/// How a console takes a change to a setting.
#[derive(Clone, Copy, PartialEq)]
pub enum Settings {
    Saves,
    /// 403: the account behind the key may only read.
    Refuses,
    /// 200 with `rc: error`.
    SaysError,
    /// Says ok and loses the suppressed signatures.
    LosesAlerts,
}

pub struct Console {
    pub id: String,
    pub name: String,
    pub sites: Vec<SiteData>,
}

pub struct MockState {
    pub consoles: Vec<Console>,
    /// Further keys, each with the consoles only it can see (as a key made in a Fabric does).
    pub other_keys: Vec<(String, Vec<String>)>,
    /// (method, path-with-query, body)
    pub calls: Vec<(String, String, String)>,
    pub key: String,
    /// Answer this many connector requests with 429 + Retry-After: 1.
    pub throttle: u32,
    pub next_id: u32,
    /// Answers for other paths under `api/s/{site}/`, on every site.
    pub extra: Vec<(String, Value)>,
    pub settings: Settings,
}

impl MockState {
    pub fn two_by_two() -> Self {
        Self {
            consoles: vec![
                Console {
                    id: "console-a".into(),
                    name: "Home".into(),
                    sites: vec![
                        site("site-a1", "default", "Default", "A1", 10, 20),
                        site("site-a2", "cabin", "Cabin", "A2", 30, 40),
                    ],
                },
                Console {
                    id: "console-b".into(),
                    name: "Office".into(),
                    sites: vec![
                        site("site-b1", "default", "HQ", "B1", 11, 21),
                        site("site-b2", "annex", "Annex", "B2", 31, 41),
                    ],
                },
            ],
            calls: vec![],
            key: KEY.into(),
            other_keys: vec![],
            throttle: 0,
            next_id: 1,
            extra: vec![],
            settings: Settings::Saves,
        }
    }

    /// One console with one site.
    pub fn single() -> Self {
        let mut m = Self::two_by_two();
        m.consoles.truncate(1);
        m.consoles[0].sites.truncate(1);
        m
    }

    pub fn writes(&self) -> Vec<(String, String, String)> {
        self.calls.iter().filter(|(m, _, _)| m != "GET").cloned().collect()
    }

    pub fn site_mut(&mut self, host: &str, site: &str) -> &mut SiteData {
        self.consoles
            .iter_mut()
            .find(|c| c.id == host)
            .and_then(|c| c.sites.iter_mut().find(|s| s.id == site))
            .expect("site")
    }
}

fn site(id: &str, legacy: &str, display: &str, tag: &str, wl: u8, ap: u8) -> SiteData {
    let t = tag.to_ascii_lowercase();
    let mac = |n: u8| format!("02:00:{:02x}:{:02x}:00:{n:02x}", tag.as_bytes()[0], tag.as_bytes()[1]);
    let net = |nid: &str, name: &str, zone: &str, third: u8| json!({"id": nid, "name": name, "zoneId": zone, "ipv4Configuration": {"hostIpAddress": format!("10.99.{third}.1"), "prefixLength": 24}});
    let (zw, za, zg) = (format!("z-{t}-wl"), format!("z-{t}-ap"), format!("z-{t}-gw"));
    let (nw, na) = (format!("n-{t}-wl"), format!("n-{t}-ap"));
    SiteData {
        id: id.into(),
        legacy: legacy.into(),
        display: display.into(),
        zones: vec![
            json!({"id": zw, "name": "Workloads", "networkIds": [nw], "metadata": {"origin": "USER_DEFINED"}}),
            json!({"id": za, "name": "Apps", "networkIds": [na], "metadata": {"origin": "USER_DEFINED"}}),
            json!({"id": zg, "name": "Gateway", "networkIds": [], "metadata": {"origin": "SYSTEM_DEFINED"}}),
        ],
        networks: vec![
            net(&nw, &format!("{tag}_Workloads"), &zw, wl),
            net(&na, &format!("{tag}_Apps"), &za, ap),
        ],
        policies: vec![
            json!({"id": format!("p-{t}-sys"), "name": "Allow Return Traffic", "enabled": true, "index": 1, "action": {"type": "ALLOW"}, "source": {"zoneId": zg}, "destination": {"zoneId": zw}, "metadata": {"origin": "SYSTEM_DEFINED"}}),
            json!({"id": format!("p-{t}-user"), "name": format!("{tag} blocked from Gateway admin"), "enabled": true, "index": 2, "action": {"type": "BLOCK"}, "source": {"zoneId": zw}, "destination": {"zoneId": zg}, "metadata": {"origin": "USER_DEFINED"}}),
            json!({"id": format!("p-{t}-bind"), "name": format!("bind: 10.99.{ap}.10 -> 10.99.{wl}.11:4310"), "description": "managed: service-binding", "enabled": true, "index": 3, "loggingEnabled": true, "action": {"type": "ALLOW", "allowReturnTraffic": true}, "source": {"zoneId": za}, "destination": {"zoneId": zw}, "metadata": {"origin": "USER_DEFINED"}}),
        ],
        devices: vec![
            json!({"id": format!("d-{t}-sw"), "name": format!("{tag}-Switch"), "macAddress": mac(1), "model": "USW-24-PoE", "ipAddress": format!("10.99.{wl}.2")}),
            json!({"id": format!("d-{t}-ap"), "name": format!("{tag}-AP"), "macAddress": mac(2), "model": "U7-Pro", "ipAddress": format!("10.99.{wl}.3")}),
        ],
        clients: vec![
            json!({"id": format!("c-{t}-1"), "name": format!("{tag}-laptop"), "type": "WIRELESS", "ipAddress": format!("10.99.{ap}.50"), "macAddress": mac(0x50), "connectedAt": "2026-12-01T08:00:00Z", "access": {"type": "DEFAULT"}}),
            json!({"id": format!("c-{t}-2"), "name": format!("{tag}-visitor-ipad"), "type": "WIRELESS", "ipAddress": format!("10.99.{ap}.51"), "macAddress": mac(0x51), "connectedAt": "2026-12-02T09:00:00Z", "access": {"type": "GUEST"}}),
        ],
        legacy_sta: vec![
            json!({"mac": mac(0x50), "ip": format!("10.99.{ap}.50"), "network": format!("{tag}_Apps"), "vlan": ap, "essid": format!("{tag}-Home")}),
            json!({"mac": mac(0x51), "ip": format!("10.99.{ap}.51"), "network": format!("{tag}_Apps"), "vlan": ap, "essid": format!("{tag}-Guest")}),
        ],
        legacy_networkconf: vec![
            json!({"_id": format!("ln-{t}-wl"), "name": format!("{tag}_Workloads"), "enabled": true, "purpose": "corporate", "vlan": wl, "ip_subnet": format!("10.99.{wl}.1/24"), "dhcpd_enabled": true, "dhcpd_start": format!("10.99.{wl}.100"), "dhcpd_stop": format!("10.99.{wl}.199"), "dhcpd_leasetime": 86400}),
            json!({"_id": format!("ln-{t}-ap"), "name": format!("{tag}_Apps"), "enabled": true, "purpose": "corporate", "vlan": ap, "ip_subnet": format!("10.99.{ap}.1/24"), "dhcpd_enabled": false}),
            json!({"_id": format!("ln-{t}-wan"), "name": "WAN", "enabled": true, "purpose": "wan"}),
        ],
        legacy_wlanconf: vec![
            json!({"_id": format!("w-{t}-1"), "name": format!("{tag}-Home"), "enabled": true, "security": "wpapsk", "wpa3_support": true, "is_guest": false, "hide_ssid": false, "networkconf_id": format!("ln-{t}-ap"), "x_passphrase": PASSPHRASE}),
            json!({"_id": format!("w-{t}-2"), "name": format!("{tag}-Guest"), "enabled": true, "security": "wpapsk", "is_guest": true, "networkconf_id": format!("ln-{t}-ap"), "x_passphrase": PASSPHRASE}),
        ],
        legacy_portforward: vec![
            json!({"_id": format!("pf-{t}"), "name": format!("{tag} web"), "enabled": true, "proto": "tcp", "dst_port": "443", "fwd": format!("10.99.{wl}.11"), "fwd_port": "443"}),
        ],
        legacy_user: vec![
            json!({"mac": mac(0x60), "name": format!("{tag}-printer"), "use_fixedip": true, "fixed_ip": format!("10.99.{wl}.60"), "network_id": format!("ln-{t}-wl")}),
            json!({"mac": mac(0x61), "name": "roamer", "use_fixedip": false}),
        ],
        system_log: None,
        traffic_flows: None,
        ips_suppression: Some(
            json!({"_id": format!("s-{t}-ips"), "key": "ips_suppression", "site_id": format!("ls-{t}"),
            "alerts": [{"id": 2_100_498, "gid": 1, "type": "all", "category": "emerging-scan", "signature": "ET SCAN made up"}],
            "whitelist": [{"mode": "ip", "value": "198.51.100.7", "direction": "both"}, {"mode": "subnet", "value": "192.0.2.0/28", "direction": "src"}],
            "x_later": "kept-as-it-is"}),
        ),
    }
}

pub type Shared = Arc<Mutex<MockState>>;

fn page(rows: &[Value], q: &str) -> Value {
    let get = |k: &str| {
        q.split('&')
            .find_map(|p| p.strip_prefix(&format!("{k}=")))
            .and_then(|v| v.parse::<usize>().ok())
    };
    let off = get("offset").unwrap_or(0);
    let lim = get("limit").unwrap_or(200);
    json!({"data": rows.iter().skip(off).take(lim).cloned().collect::<Vec<_>>(), "count": rows.len(), "totalCount": rows.len(), "offset": off, "limit": lim})
}

fn reply(status: u16, body: Value) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn handler(State(st): State<Shared>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let body_s = String::from_utf8_lossy(&bytes).into_owned();
    let method = parts.method.to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let mut s = st.lock().unwrap();
    let s = &mut *s;
    s.calls.push((method.clone(), parts.uri.to_string(), body_s.clone()));
    let sent = parts
        .headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let other = s
        .other_keys
        .iter()
        .find(|(k, _)| *k == sent)
        .map(|(_, ids)| ids.clone());
    if sent != s.key && other.is_none() {
        return reply(401, json!({"code": "UNAUTHORIZED", "message": "invalid key"}));
    }
    // The first key sees every console no other key claims.
    let claimed: Vec<String> = s.other_keys.iter().flat_map(|(_, ids)| ids.clone()).collect();
    let sees = |id: &str| match &other {
        Some(ids) => ids.iter().any(|x| x == id),
        None => !claimed.iter().any(|x| x == id),
    };
    let mut seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // A console reached directly serves the same calls under /proxy/network, for itself only.
    let own = s.consoles.first().map(|c| c.id.clone()).unwrap_or_default();
    if seg.starts_with(&["proxy", "network"]) {
        let rest = seg.split_off(1);
        seg = ["v1", "connector", "consoles", own.as_str()]
            .into_iter()
            .chain(rest)
            .collect();
    }
    if seg.len() > 2 && seg[1] == "connector" && s.throttle > 0 {
        s.throttle -= 1;
        let mut r = reply(429, json!({"message": "slow down"}));
        r.headers_mut().insert("retry-after", HeaderValue::from_static("1"));
        return r;
    }
    match seg.as_slice() {
        ["v1", "hosts"] => reply(
            200,
            json!({"data": s.consoles.iter().filter(|c| sees(&c.id)).map(|c| json!({"id": c.id, "reportedState": {"name": c.name}, "ipAddress": "203.0.113.5"})).collect::<Vec<_>>()}),
        ),
        ["v1", "sites"] => reply(
            200,
            json!({"data": s.consoles.iter().filter(|c| sees(&c.id)).flat_map(|c| c.sites.iter().map(move |x| json!({"hostId": c.id, "siteId": x.id, "meta": {"name": x.legacy, "desc": x.display, "timezone": "UTC"}, "statistics": {"counts": {"totalDevice": x.devices.len()}}}))).collect::<Vec<_>>()}),
        ),
        ["v1", "devices"] => reply(
            200,
            json!({"data": s.consoles.iter().filter(|c| sees(&c.id)).map(|c| json!({"hostId": c.id, "hostName": c.name, "devices": c.sites.iter().flat_map(|x| x.devices.iter().map(|d| json!({"id": d["id"], "mac": d["macAddress"], "name": d["name"], "model": d["model"], "ip": d["ipAddress"], "productLine": "network", "status": if d["name"].as_str().unwrap_or("").ends_with("AP") && c.id == "console-b" { "offline" } else { "online" }, "version": "7.0.1", "firmwareStatus": "upToDate"}))).collect::<Vec<_>>()})).collect::<Vec<_>>()}),
        ),
        ["v1", "connector", "consoles", cid, "network", rest @ ..] => {
            if !sees(cid) {
                return reply(403, json!({"message": "not your console"}));
            }
            let Some(ci) = s.consoles.iter().position(|c| c.id == *cid) else {
                return reply(404, json!({}));
            };
            match rest {
                ["integration", "v1", "info"] => reply(200, json!({"applicationVersion": "10.6.106"})),
                ["integration", "v1", "sites"] => {
                    let rows: Vec<Value> = s.consoles[ci]
                        .sites
                        .iter()
                        .map(|x| json!({"id": x.id, "name": x.display}))
                        .collect();
                    reply(200, page(&rows, &query))
                }
                ["integration", "v1", "sites", sid, tail @ ..] => {
                    let Some(si) = s.consoles[ci].sites.iter().position(|x| x.id == *sid) else {
                        return reply(404, json!({}));
                    };
                    let nid = s.next_id;
                    let site = &mut s.consoles[ci].sites[si];
                    match (method.as_str(), tail) {
                        ("GET", ["clients"]) => reply(200, page(&site.clients, &query)),
                        ("GET", ["devices"]) => reply(200, page(&site.devices, &query)),
                        ("GET", ["networks"]) => reply(
                            200,
                            page(
                                &site
                                    .networks
                                    .iter()
                                    .map(|n| json!({"id": n["id"], "name": n["name"]}))
                                    .collect::<Vec<_>>(),
                                &query,
                            ),
                        ),
                        ("GET", ["networks", id]) => site
                            .networks
                            .iter()
                            .find(|n| n["id"] == *id)
                            .map_or_else(|| reply(404, json!({})), |n| reply(200, n.clone())),
                        ("GET", ["firewall", "zones"]) => reply(200, page(&site.zones, &query)),
                        ("GET", ["firewall", "policies"]) => reply(200, page(&site.policies, &query)),
                        ("POST", ["firewall", "policies"]) => {
                            let mut p: Value = serde_json::from_str(&body_s).unwrap_or(json!({}));
                            p["id"] = json!(format!("p-new-{nid}"));
                            p["metadata"] = json!({"origin": "USER_DEFINED"});
                            p["index"] = json!(100 + nid);
                            site.policies.push(p.clone());
                            s.next_id += 1;
                            reply(201, p)
                        }
                        ("DELETE", ["firewall", "policies", id]) => {
                            site.policies.retain(|p| p["id"] != *id);
                            reply(200, json!({}))
                        }
                        ("POST", ["devices", id, "actions"]) if site.devices.iter().any(|d| d["id"] == *id) => {
                            reply(200, json!({}))
                        }
                        ("POST", ["devices", id, "interfaces", "ports", _, "actions"])
                            if site.devices.iter().any(|d| d["id"] == *id) =>
                        {
                            reply(200, json!({}))
                        }
                        ("POST", ["clients", id, "actions"]) if site.clients.iter().any(|d| d["id"] == *id) => {
                            reply(200, json!({}))
                        }
                        _ => reply(404, json!({})),
                    }
                }
                ["api", "s", legacy, what @ ..] => {
                    let settings = s.settings;
                    let Some(site) = s.consoles[ci].sites.iter_mut().find(|x| x.legacy == *legacy) else {
                        return reply(404, json!({}));
                    };
                    if let Some((_, v)) = s.extra.iter().find(|(p, _)| *p == what.join("/")) {
                        return reply(200, v.clone());
                    }
                    match (method.as_str(), what) {
                        ("GET", ["rest", "setting", "ips_suppression"]) => {
                            return reply(200, json!({"data": site.ips_suppression.iter().collect::<Vec<_>>()}));
                        }
                        // Like the console: what is sent replaces the whole section.
                        ("POST", ["set", "setting", "ips_suppression"]) => {
                            let mut new: Value = serde_json::from_str(&body_s).unwrap_or(json!({}));
                            match settings {
                                Settings::Refuses => return reply(403, json!({"meta": {"rc": "error"}})),
                                Settings::SaysError => {
                                    return reply(200, json!({"meta": {"rc": "error", "msg": "api.err.Invalid"}}));
                                }
                                Settings::LosesAlerts => new["alerts"] = json!([]),
                                Settings::Saves => {}
                            }
                            site.ips_suppression = Some(new.clone());
                            return reply(200, json!({"meta": {"rc": "ok"}, "data": [new]}));
                        }
                        ("GET", _) => {}
                        _ => return reply(404, json!({})),
                    }
                    let rows = match what {
                        ["stat", "sta"] => &site.legacy_sta,
                        ["rest", "networkconf"] => &site.legacy_networkconf,
                        ["rest", "wlanconf"] => &site.legacy_wlanconf,
                        ["rest", "portforward"] => &site.legacy_portforward,
                        ["rest", "user"] => &site.legacy_user,
                        _ => return reply(404, json!({})),
                    };
                    reply(200, json!({"data": rows}))
                }
                ["v2", "api", "site", legacy, "system-log", "all"] if method == "POST" => {
                    let Some(log) = s.consoles[ci]
                        .sites
                        .iter()
                        .find(|x| x.legacy == *legacy)
                        .and_then(|x| x.system_log.as_ref())
                    else {
                        return reply(404, json!({}));
                    };
                    let b: Value = serde_json::from_str(&body_s).unwrap_or(json!({}));
                    let n = |k: &str| b[k].as_i64().unwrap_or(0);
                    let rows: Vec<Value> = log
                        .iter()
                        .filter(|r| {
                            (n("timestampFrom")..=n("timestampTo")).contains(&r["timestamp"].as_i64().unwrap_or(0))
                        })
                        .cloned()
                        .collect();
                    let size = n("pageSize").max(1) as usize;
                    let out: Vec<Value> = rows
                        .iter()
                        .skip(n("pageNumber") as usize * size)
                        .take(size)
                        .cloned()
                        .collect();
                    reply(200, json!({"data": out, "total_page_count": rows.len().div_ceil(size)}))
                }
                ["v2", "api", "site", legacy, "traffic-flows"] if method == "POST" => {
                    let Some(flows) = s.consoles[ci]
                        .sites
                        .iter()
                        .find(|x| x.legacy == *legacy)
                        .and_then(|x| x.traffic_flows.as_ref())
                    else {
                        return reply(404, json!({}));
                    };
                    let b: Value = serde_json::from_str(&body_s).unwrap_or(json!({}));
                    // Like the console: every filter must be there as an array.
                    if !b["risk"].is_array() || !b["except_for"].is_array() {
                        return reply(400, json!({}));
                    }
                    let n = |k: &str| b[k].as_i64().unwrap_or(0);
                    let (size, page) = (n("pageSize").max(1) as usize, n("pageNumber") as usize);
                    let rows: Vec<&Value> = flows
                        .iter()
                        .filter(|r| (n("timestampFrom")..=n("timestampTo")).contains(&r["time"].as_i64().unwrap_or(0)))
                        .collect();
                    let out: Vec<Value> = rows.iter().skip(page * size).take(size).map(|r| (*r).clone()).collect();
                    reply(
                        200,
                        json!({"data": out, "page_number": page, "has_next": rows.len() > (page + 1) * size}),
                    )
                }
                _ => reply(404, json!({})),
            }
        }
        _ => reply(404, json!({})),
    }
}

pub struct Mock {
    pub addr: std::net::SocketAddr,
    pub state: Shared,
}

impl Mock {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    pub fn calls(&self) -> Vec<(String, String, String)> {
        self.state.lock().unwrap().calls.clone()
    }
    pub fn writes(&self) -> Vec<(String, String, String)> {
        self.state.lock().unwrap().writes()
    }
}

pub async fn start_mock(state: MockState) -> Mock {
    let shared: Shared = Arc::new(Mutex::new(state));
    let app = Router::new().fallback(handler).with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Mock { addr, state: shared }
}
