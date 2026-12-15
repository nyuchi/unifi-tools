//! The poller against a fake UniFi cloud: records a full tick, alerts only on
//! transitions, and turns a rejected key into one clear alert. No real key.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use unifi_client::env::Env;
use unifi_poller::{Poller, PollerCfg, State as PState};

struct Mock {
    key: String,
    device_status: Mutex<String>,
}

async fn handle(State(m): State<Arc<Mock>>, req: Request) -> Response {
    let key = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key != m.key {
        return (StatusCode::UNAUTHORIZED, "no").into_response();
    }
    let path = req.uri().path().to_string();
    let status = m.device_status.lock().unwrap().clone();
    let body: Value = if path == "/v1/hosts" {
        json!({"data":[{"id":"c1","latestBackupTime":"2020-01-01T00:00:00Z"}]})
    } else if path == "/v1/sites" {
        json!({"data":[{"siteId":"s1","hostId":"c1","meta":{"name":"default"}}]})
    } else if path == "/v1/devices" {
        json!({"data":[{"hostId":"c1","hostName":"Home","devices":[
            {"name":"AP","mac":"AA:BB:CC:00:00:01","ip":"10.99.1.10","status":status,"model":"U7"},
            {"name":"Switch","mac":"AA:BB:CC:00:00:02","ip":"10.99.1.11","status":"online","model":"USW"}]}]})
    } else if path.ends_with("/network/integration/v1/sites") {
        json!({"data":[{"id":"s1","name":"Default"}]})
    } else if path.ends_with("/clients") {
        json!({"data":[
            {"id":"1","name":"a","type":"WIRELESS","macAddress":"11:11:11:11:11:11","ipAddress":"10.99.1.50"},
            {"id":"2","name":"b","type":"WIRED","macAddress":"22:22:22:22:22:22","ipAddress":"10.99.1.51"}]})
    } else if path.ends_with("/stat/sta") {
        json!({"data":[{"mac":"11:11:11:11:11:11","network":"LAN","ip":"10.99.1.50"},{"mac":"22:22:22:22:22:22","network":"LAN","ip":"10.99.1.51"}]})
    } else if path.ends_with("/stat/device") {
        json!({"data":[{"mac":"aa:bb:cc:00:00:03","name":"Gateway","type":"ugw","system-stats":{"cpu":"12.5","mem":"40"},
            "wan1":{"ip":"203.0.113.2","speed":1000,"up":true,"rx_bytes-r":125000,"tx_bytes-r":25000}}]})
    } else {
        return (StatusCode::NOT_FOUND, "nf").into_response();
    };
    axum::Json(body).into_response()
}

async fn start(key: &str) -> (String, Arc<Mock>) {
    let m = Arc::new(Mock {
        key: key.into(),
        device_status: Mutex::new("online".into()),
    });
    let app = Router::new().fallback(handle).with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, m)
}

fn poller(base: &str, key: &str, dir: &std::path::Path) -> Poller {
    unifi_client::tls::install_crypto_provider();
    let env = Env::from_pairs(&[
        ("UNIFI_BASE_URL", base),
        ("UNIFI_API_KEY", key),
        ("DATA_DIR", dir.to_str().unwrap()),
        ("PROBES", ""),
    ]);
    Poller::new(PollerCfg::load(&env).unwrap()).unwrap()
}

fn tmp(n: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("unifi-poller-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[tokio::test]
async fn records_a_full_tick_and_alerts_only_on_transitions() {
    let (base, mock) = start("test-key-not-a-secret").await;
    let dir = tmp("full");
    let p = poller(&base, "test-key-not-a-secret", &dir);
    let mut st = PState::default();

    let (t, alerts) = p.tick(&mut st, 1_700_000_000_000).await;
    assert_eq!(t.wan_ok, Some(true));
    assert_eq!(t.devices_total, Some(2));
    assert_eq!(t.devices_online, Some(2));
    assert_eq!(t.clients, Some(2));
    assert_eq!((t.wifi, t.wired), (Some(1), Some(1)));
    assert_eq!(t.by_net.as_ref().unwrap()["LAN"], 2);
    assert_eq!(t.wan_rx, Some(125000.0));
    assert_eq!(t.cpu, Some(12.5));
    assert!(t.dev.as_ref().unwrap().contains_key("aabbcc000001"));
    // The first tick has no previous state: only the stale backup alert fires.
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(alerts[0].contains("backup is stale"));

    let (_, again) = p.tick(&mut st, 1_700_000_030_000).await;
    assert!(again.is_empty(), "steady state is quiet: {again:?}");

    *mock.device_status.lock().unwrap() = "offline".into();
    let (_, down) = p.tick(&mut st, 1_700_000_060_000).await;
    assert_eq!(down.len(), 1);
    assert!(
        down[0].contains("device AP") && down[0].contains("online → offline"),
        "{down:?}"
    );
    let (_, still) = p.tick(&mut st, 1_700_000_090_000).await;
    assert!(still.is_empty());

    // State round trip and the history file.
    st.save(&p.state_path()).unwrap();
    assert_eq!(PState::load(&p.state_path()), st);
    let mut day = String::new();
    p.run_once(&mut day).await;
    assert_eq!(p.store.read_history(10, unifi_history::store::now_ms()).len(), 1);
}

#[tokio::test]
async fn a_rejected_key_is_one_clear_alert_and_never_leaks_the_key() {
    let (base, _m) = start("the-real-key").await;
    let dir = tmp("badkey");
    let secret = "wrong-key-should-never-be-printed";
    let p = poller(&base, secret, &dir);
    let mut st = PState::default();
    let (t, alerts) = p.tick(&mut st, 1_700_000_000_000).await;
    assert_eq!(t.wan_ok, Some(false));
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].contains("key rejected") && alerts[0].contains("rotate it at unifi.ui.com"),
        "{alerts:?}"
    );
    assert!(!alerts[0].contains(secret));
    let (_, repeat) = p.tick(&mut st, 1_700_000_030_000).await;
    assert!(repeat.is_empty(), "no alert storm while the key stays rejected");
}

#[test]
fn services_and_webhook_config() {
    let s = unifi_poller::parse_services("Portal|https://p.example, https://q.example ,|x,Bad|");
    assert_eq!(s.len(), 3);
    assert_eq!(s[0].name, "Portal");
    assert_eq!(s[1].name, "https://q.example");
    let bad = Env::from_pairs(&[("ALERT_WEBHOOK_URL", "http://127.0.0.1@evil.example/hook")]);
    assert!(PollerCfg::load(&bad).is_err());
}

#[tokio::test]
async fn the_tick_renders_as_prometheus_text() {
    let (base, _m) = start("test-key-not-a-secret").await;
    let dir = tmp("metrics");
    let p = poller(&base, "test-key-not-a-secret", &dir);
    let (t, _) = p.tick(&mut PState::default(), 1_700_000_000_000).await;
    let text = unifi_poller::render_metrics(&t);
    assert!(text.contains("unifi_api_up 1\n"), "{text}");
    assert!(text.contains("unifi_devices_online 2\n") && text.contains("unifi_clients 2\n"));
    assert!(
        text.contains("unifi_wan_rx_bytes_per_second 125000\n")
            && text.contains("# TYPE unifi_gateway_cpu_percent gauge")
    );
    assert!(
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .all(|l| l.starts_with("unifi_"))
    );
}
