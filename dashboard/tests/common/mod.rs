//! A fake UniFi cloud and console bridge, plus helpers to build the dashboard
//! against it. No real key and no network beyond loopback.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tower::ServiceExt;
use unifi_client::env::Env;
use unifi_dashboard::{AppState, DashConfig, router};
use unifi_history::Store;
use unifi_history::store::now_ms;
use unifi_history::tick::Tick;

pub const KEY: &str = "test-key-not-a-secret";

pub struct Mock {
    online: bool,
    /// Make the security-log endpoint fail with a 500 while set.
    pub fail_log: std::sync::atomic::AtomicBool,
    calls: std::sync::Mutex<std::collections::HashMap<String, usize>>,
}

impl Mock {
    /// Requests received for a path, authenticated or not.
    pub fn count(&self, path: &str) -> usize {
        self.calls.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    pub fn total(&self) -> usize {
        self.calls.lock().unwrap().values().sum()
    }
}

async fn handle(State(m): State<Arc<Mock>>, req: Request) -> Response {
    let online = m.online;
    *m.calls.lock().unwrap().entry(req.uri().path().to_string()).or_default() += 1;
    let key = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key != KEY {
        return (StatusCode::UNAUTHORIZED, "no").into_response();
    }
    let path = req.uri().path().to_string();
    let which = if path.contains("/consoles/c2/") { 2 } else { 1 };
    let now = now_ms();
    let body: Value = if path == "/v1/hosts" {
        json!({"data":[{"id":"c1","reportedState":{"name":"Home"}},{"id":"c2","reportedState":{"name":"Cabin"}}]})
    } else if path == "/v1/sites" {
        json!({"data":[
            {"siteId":"s1","hostId":"c1","meta":{"name":"default","desc":"Home"}},
            {"siteId":"s2","hostId":"c2","meta":{"name":"default","desc":"Cabin"}}]})
    } else if path == "/v1/devices" {
        json!({"data":[
            {"hostId":"c1","hostName":"Home","devices":[
                {"name":"Living room AP","mac":"AA:BB:CC:00:00:01","ip":"10.99.1.10","status":"online","model":"U7 Pro","version":"8.0.1"},
                {"name":"Office switch","mac":"AA:BB:CC:00:00:02","ip":"10.99.1.11","status":if online {"online"} else {"offline"},"model":"USW Lite 8","version":"7.1.3"},
                {"name":"Old camera","mac":"AA:BB:CC:00:00:09","ip":"10.99.1.19","status":"offline","model":"G3","version":"4.0"}]},
            {"hostId":"c2","hostName":"Cabin","devices":[
                {"name":"Cabin AP","mac":"AA:BB:CC:00:00:21","ip":"10.99.2.10","status":"online","model":"U6 Lite","version":"6.5"}]}]})
    } else if path.ends_with("/network/integration/v1/sites") {
        if which == 2 {
            json!({"data":[{"id":"s2","name":"Cabin"}]})
        } else {
            json!({"data":[{"id":"s1","name":"Home"}]})
        }
    } else if path.ends_with("/clients") {
        if which == 2 {
            json!({"data":[{"id":"9","name":"Cabin tablet","type":"WIRELESS","macAddress":"99:99:99:99:99:99","ipAddress":"10.99.2.50"}]})
        } else {
            json!({"data":[
                {"id":"1","name":"Phone","type":"WIRELESS","macAddress":"11:11:11:11:11:11","ipAddress":"10.99.1.50"},
                {"id":"2","name":"Desktop","type":"WIRED","macAddress":"22:22:22:22:22:22","ipAddress":"10.99.1.51"},
                {"id":"3","name":"Evil <script>alert(1)</script>","type":"WIRELESS","macAddress":"33:33:33:33:33:33","ipAddress":"10.99.1.52"}]})
        }
    } else if path.ends_with("/stat/sta") {
        json!({"data":[{"mac":"11:11:11:11:11:11","network":"LAN","ip":"10.99.1.50"},{"mac":"22:22:22:22:22:22","network":"LAN","ip":"10.99.1.51"}]})
    } else if path.ends_with("/stat/device") {
        json!({"data":[
            {"mac":"aa:bb:cc:00:00:03","name":"Gateway","type":"ugw","model":"UDM","version":"4.1","uptime":400000,"num_sta":9,"system-stats":{"cpu":"12.5","mem":"40"},
             "wan1":{"ip":"203.0.113.2","speed":1000,"up":true,"rx_bytes-r":1250000,"tx_bytes-r":250000}},
            {"mac":"aa:bb:cc:00:00:01","name":"Living room AP","type":"uap","model":"U7 Pro","version":"8.0.1","uptime":86400,"num_sta":6,"system-stats":{"cpu":"20","mem":"55"}}]})
    } else if path.ends_with("/networks") {
        json!({"data":[{"id":"n1","name":"LAN","vlanId":1,"management":"GATEWAY"},{"id":"n2","name":"Cameras","vlanId":20,"management":"GATEWAY"}]})
    } else if path.ends_with("/firewall/zones") {
        json!({"data":[{"id":"z1","name":"Internal","networkIds":["n1"],"metadata":{"origin":"SYSTEM_DEFINED"}},{"id":"z2","name":"Cameras","networkIds":["n2"],"metadata":{"origin":"USER_DEFINED"}}]})
    } else if path.ends_with("/firewall/policies") {
        json!({"data":[
            {"id":"p1","name":"bind: phone to printer","enabled":true,"action":{"type":"ALLOW"},"source":{"zoneId":"z1"},"destination":{"zoneId":"z2"},"metadata":{"origin":"USER_DEFINED"}},
            {"id":"p2","name":"mon: monitor to switch","enabled":false,"action":{"type":"ALLOW"},"source":{"zoneId":"z1"},"destination":{"zoneId":"z2"},"metadata":{"origin":"USER_DEFINED"}},
            {"id":"p3","name":"Block cameras to internet","enabled":true,"action":{"type":"BLOCK"},"source":{"zoneId":"z2"},"destination":{"zoneId":"z1"},"metadata":{"origin":"USER_DEFINED"}},
            {"id":"p4","name":"Allow return traffic","enabled":true,"action":{"type":"ALLOW"},"source":{"zoneId":"z1"},"destination":{"zoneId":"z1"},"metadata":{"origin":"SYSTEM_DEFINED"}}]})
    } else if path.ends_with("/system-log/all") {
        if m.fail_log.load(std::sync::atomic::Ordering::SeqCst) {
            return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
        }
        json!({"total_page_count":1,"data":[
            {"id":"e1","timestamp":now-3_600_000,"event":"THREAT_DETECTED","key":"THREAT","subcategory":"SECURITY_INTRUSION_PREVENTION","severity":"high",
             "parameters":{"SRC":{"ip":"198.51.100.7"},"DST":{"ip":"10.99.1.50"}}},
            {"id":"e2","timestamp":now-90_000_000,"event":"BLOCKED_BY_FIREWALL","key":"TRAFFIC_BLOCKED","subcategory":"SECURITY_FIREWALL","severity":"low",
             "parameters":{"SRC":{"ip":"10.99.1.52"},"DST":{"ip":"203.0.113.9"}}}]})
    } else if path.ends_with("/rest/networkconf") {
        json!({"data":[{"_id":"n1","name":"LAN","vlan":1,"ip_subnet":"10.99.1.1/24","dhcpd_enabled":true,"purpose":"corporate"},{"_id":"n2","name":"Cameras","vlan":20,"ip_subnet":"10.99.20.1/24","dhcpd_enabled":true,"purpose":"corporate"}]})
    } else if path.ends_with("/rest/wlanconf") || path.ends_with("/rest/portforward") {
        json!({"data":[]})
    } else if path.contains("/rest/portconf") {
        json!({"data":[{"_id":"pc1","name":"All"}]})
    } else {
        return (StatusCode::NOT_FOUND, "nf").into_response();
    };
    axum::Json(body).into_response()
}

/// A mock upstream; returns its base URL. `switch_online` toggles one device's state.
pub async fn upstream(switch_online: bool) -> String {
    upstream_ctl(switch_online).await.0
}

/// Like `upstream`, with a handle to make parts of it fail.
pub async fn upstream_ctl(switch_online: bool) -> (String, Arc<Mock>) {
    let mock = Arc::new(Mock {
        online: switch_online,
        fail_log: std::sync::atomic::AtomicBool::new(false),
        calls: Default::default(),
    });
    let app = Router::new().fallback(handle).with_state(mock.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, mock)
}

pub fn data_dir(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("dash-ui-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Forty hours of ticks every four minutes so every chart has a line.
pub fn seed_history(dir: &std::path::Path) {
    let store = Store::new(dir);
    let now = now_ms();
    for i in (0..600).rev() {
        let at = now - i * 4 * 60_000;
        let wave = ((i % 24) as f64) / 24.0;
        let t = Tick {
            t: time::OffsetDateTime::from_unix_timestamp(at / 1000)
                .unwrap()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
            wan_ok: Some(i % 37 != 0),
            latency_ms: Some(40 + (wave * 60.0) as u64),
            devices_online: Some(if i % 50 == 0 { 3 } else { 4 }),
            devices_total: Some(4),
            clients: Some(20 + (wave * 10.0) as u32),
            wifi: Some(14 + (wave * 6.0) as u32),
            wired: Some(6 + (wave * 4.0) as u32),
            wan_rx: Some(200_000.0 + wave * 2_000_000.0),
            wan_tx: Some(50_000.0 + wave * 400_000.0),
            cpu: Some(8.0 + wave * 30.0),
            ..Tick::default()
        };
        store.append(&t).unwrap();
    }
}

pub fn config(extra: &[(&str, &str)], base: &str, dir: &std::path::Path) -> DashConfig {
    unifi_client::tls::install_crypto_provider();
    let dir_s = dir.to_string_lossy().into_owned();
    let mut pairs = vec![
        ("UNIFI_BASE_URL", base),
        ("UNIFI_API_KEY", KEY),
        ("UNIFI_DEFAULT_HOST_ID", "c1"),
        ("DASHBOARD_ALLOWED_HOSTS", "dash.example.org,localhost,127.0.0.1"),
        ("DATA_DIR", dir_s.as_str()),
        ("IGNORED_MACS", "aa:bb:cc:00:00:09"),
    ];
    pairs.extend_from_slice(extra);
    DashConfig::load(&Env::from_pairs(&pairs)).unwrap()
}

pub fn lan_app(base: &str, dir: &std::path::Path) -> Router {
    router(
        Arc::new(AppState::new(config(&[("DASHBOARD_LAN_ONLY", "true")], base, dir)).unwrap()),
        None,
        None,
    )
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Resp {
    pub fn header(&self, k: &str) -> &str {
        self.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
    }
    pub fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect()
    }
}

pub async fn send(app: &Router, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "dash.example.org");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::from(body.unwrap_or("").to_string())).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        "10.99.0.2".parse::<IpAddr>().unwrap(),
        5555,
    )));
    let res = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = axum::body::to_bytes(body, 4 << 20).await.unwrap();
    Resp {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

pub async fn get(app: &Router, path: &str) -> Resp {
    send(app, "GET", path, &[], None).await
}
