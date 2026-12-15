//! The operator commands against a fake UniFi cloud. No real key, no real network.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use unifi_client::env::Env;
use unifi_ops::common::{Ctx, NO_KEY};
use unifi_ops::{checks, net};

const KEY: &str = "test-key-not-a-secret";

struct Mock {
    zones: Mutex<Vec<Value>>,
    policies: Mutex<Vec<Value>>,
    calls: Mutex<Vec<(String, String, String)>>,
}

async fn handle(State(m): State<Arc<Mock>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let (method, path) = (parts.method.to_string(), parts.uri.path().to_string());
    m.calls.lock().unwrap().push((
        method.clone(),
        path.clone(),
        String::from_utf8_lossy(&bytes).into_owned(),
    ));
    if parts.headers.get("x-api-key").and_then(|v| v.to_str().ok()) != Some(KEY) {
        return (StatusCode::UNAUTHORIZED, "no").into_response();
    }
    let ok = |v: Value| axum::Json(v).into_response();
    let site = "/v1/connector/consoles/c1/network/integration/v1/sites/s1";
    if path == "/v1/hosts" {
        return ok(json!({"data": [{"id": "c1"}]}));
    }
    if path == "/v1/sites" {
        return ok(json!({"data": [{"siteId": "s1", "hostId": "c1", "meta": {"name": "default"}}]}));
    }
    if path == "/v1/devices" {
        return ok(
            json!({"data": [{"hostId": "c1", "hostName": "Home", "devices": [{"name": "AP", "mac": "aa:bb:cc:00:00:01", "status": "online"}]}]}),
        );
    }
    if path == "/v1/connector/consoles/c1/network/integration/v1/sites" {
        return ok(json!({"data": [{"id": "s1", "name": "Default"}]}));
    }
    if path == format!("{site}/networks") {
        return ok(
            json!({"data": [{"id": "n-apps", "name": "Apps", "zoneId": "z-apps"}, {"id": "n-wl", "name": "Workloads", "zoneId": "z-wl"}]}),
        );
    }
    if path == format!("{site}/networks/n-apps") {
        return ok(
            json!({"zoneId": "z-apps", "ipv4Configuration": {"hostIpAddress": "10.99.20.1", "prefixLength": 24}}),
        );
    }
    if path == format!("{site}/networks/n-wl") {
        return ok(json!({"zoneId": "z-wl", "ipv4Configuration": {"hostIpAddress": "10.99.10.1", "prefixLength": 24}}));
    }
    if path == format!("{site}/firewall/zones") {
        return ok(json!({"data": m.zones.lock().unwrap().clone()}));
    }
    if path == format!("{site}/firewall/policies") {
        if method == "POST" {
            let mut v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            v["id"] = json!(format!("p{}", m.policies.lock().unwrap().len() + 1));
            v["metadata"] = json!({"origin": "USER_DEFINED"});
            m.policies.lock().unwrap().push(v.clone());
            return (StatusCode::CREATED, axum::Json(v)).into_response();
        }
        return ok(json!({"data": m.policies.lock().unwrap().clone()}));
    }
    if let Some(id) = path.strip_prefix(&format!("{site}/firewall/policies/"))
        && method == "DELETE"
    {
        m.policies.lock().unwrap().retain(|p| p["id"] != id);
        return ok(Value::Null);
    }
    (StatusCode::NOT_FOUND, "nf").into_response()
}

async fn start(dup_zone: bool) -> (String, Arc<Mock>) {
    let mut zones = vec![
        json!({"id": "z-apps", "name": "Apps"}),
        json!({"id": "z-wl", "name": "Workloads"}),
    ];
    if dup_zone {
        zones.push(json!({"id": "z-apps-2", "name": "Apps"}));
    }
    let m = Arc::new(Mock {
        zones: Mutex::new(zones),
        policies: Mutex::new(vec![]),
        calls: Mutex::new(vec![]),
    });
    let app = Router::new().fallback(handle).with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, m)
}

fn ctx(base: &str, key: &str) -> Ctx {
    unifi_client::tls::install_crypto_provider();
    Ctx::with_env(Env::from_pairs(&[("UNIFI_BASE_URL", base), ("UNIFI_API_KEY", key)])).unwrap()
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn posts(m: &Mock) -> Vec<Value> {
    m.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.0 == "POST")
        .map(|c| serde_json::from_str(&c.2).unwrap())
        .collect()
}

#[tokio::test]
async fn bind_dry_run_changes_nothing_and_add_uses_the_zone_of_the_owning_network() {
    let (base, m) = start(false).await;
    let c = ctx(&base, KEY);
    net::bind(
        &c,
        &strs(&["add", "10.99.20.20", "10.99.10.30", "5432", "shop -> postgres"]),
        true,
    )
    .await
    .unwrap();
    assert!(posts(&m).is_empty(), "a dry run sends no POST");
    net::bind(
        &c,
        &strs(&["add", "10.99.20.20", "10.99.10.30", "5432,5433", "shop -> postgres"]),
        false,
    )
    .await
    .unwrap();
    let p = posts(&m);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["name"], "bind: shop -> postgres");
    assert_eq!(p[0]["source"]["zoneId"], "z-apps");
    assert_eq!(p[0]["destination"]["zoneId"], "z-wl");
    assert_eq!(p[0]["action"]["allowReturnTraffic"], true);
    assert_eq!(
        p[0]["destination"]["trafficFilter"]["portFilter"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn bind_refuses_the_same_zone_and_bad_ports() {
    let (base, m) = start(false).await;
    let c = ctx(&base, KEY);
    let e = net::bind(&c, &strs(&["add", "10.99.20.20", "10.99.20.30", "80"]), false)
        .await
        .unwrap_err();
    assert!(e.msg.contains("same zone"));
    let e = net::bind(&c, &strs(&["add", "10.99.20.20", "10.99.10.30", "80;81"]), false)
        .await
        .unwrap_err();
    assert!(e.msg.contains("ports must be numbers"));
    assert!(posts(&m).is_empty());
}

#[tokio::test]
async fn bind_remove_deletes_only_bind_policies() {
    let (base, m) = start(false).await;
    {
        let mut p = m.policies.lock().unwrap();
        p.push(json!({"id": "p1", "name": "bind: a", "metadata": {"origin": "USER_DEFINED"}, "source": {"zoneId": "z-apps"}, "destination": {"zoneId": "z-wl"}}));
        p.push(json!({"id": "p2", "name": "keep me", "metadata": {"origin": "USER_DEFINED"}, "source": {"zoneId": "z-apps"}, "destination": {"zoneId": "z-wl"}}));
    }
    let c = ctx(&base, KEY);
    assert!(
        net::bind(&c, &strs(&["remove", "keep me"]), false).await.is_err(),
        "not a bind: policy"
    );
    net::bind(&c, &strs(&["remove", "a"]), false).await.unwrap();
    let left: Vec<String> = m
        .policies
        .lock()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(left, vec!["keep me"]);
}

#[tokio::test]
async fn duplicate_zone_names_stop_every_firewall_command() {
    let (base, m) = start(true).await;
    let c = ctx(&base, KEY);
    let e = net::bind(&c, &strs(&["list"]), false).await.unwrap_err();
    assert_eq!(e.code, 2);
    assert!(
        e.msg.contains("REFUSING TO RUN") && e.msg.contains("Apps x2"),
        "{}",
        e.msg
    );
    assert!(posts(&m).is_empty());
}

#[test]
fn the_example_baseline_builds_its_policies_and_a_missing_zone_is_an_error() {
    let b: net::Baseline = serde_json::from_str(include_str!("../../../examples/baseline.example.json")).unwrap();
    let z: std::collections::HashMap<String, String> = ["Workloads", "Apps", "Gateway", "Trusted", "Servers"]
        .iter()
        .map(|n| (n.to_string(), format!("id-{n}")))
        .collect();
    let want = net::baseline_wanted(&z, &b).unwrap();
    assert_eq!(want.len(), b.policies.len());
    let gw = want
        .iter()
        .find(|p| p["name"] == "Apps to Gateway (DNS, DHCP, NTP)")
        .unwrap();
    assert_eq!(gw["action"]["allowReturnTraffic"], false);
    assert_eq!(gw["ipProtocolScope"]["ipVersion"], "IPV4_AND_IPV6");
    let blocked = want
        .iter()
        .find(|p| p["name"] == "Apps blocked from Gateway admin")
        .unwrap();
    assert_eq!(blocked["action"]["type"], "BLOCK");
    assert!(
        net::baseline_wanted(&std::collections::HashMap::new(), &b).is_err(),
        "a missing zone is an error, never a guess"
    );
    assert!(!b.vlans.is_empty());
}

#[test]
fn vlan_body_matches_the_script() {
    let b = net::vlan_body("Apps-Net", 20, "z1", "10.99.20");
    assert_eq!(b["vlanId"], 20);
    assert_eq!(b["ipv4Configuration"]["hostIpAddress"], "10.99.20.1");
    assert_eq!(
        b["ipv4Configuration"]["dhcpConfiguration"]["ipAddressRange"]["stop"],
        "10.99.20.250"
    );
}

#[tokio::test]
async fn a_rejected_key_gives_the_clear_rotate_message_and_never_the_key() {
    let (base, _m) = start(false).await;
    let secret = "wrong-key-never-print-me";
    let c = ctx(&base, secret);
    let e = net::bind(&c, &strs(&["list"]), false).await.unwrap_err();
    assert!(
        e.msg.contains("key rejected") && e.msg.contains("rotate it at unifi.ui.com"),
        "{}",
        e.msg
    );
    assert!(!e.msg.contains(secret));
    let e = checks::test_connection(&c).await.unwrap_err();
    assert!(e.msg.contains("rotate it at unifi.ui.com"), "{}", e.msg);
    assert!(!e.msg.contains(secret));
    let e = checks::connapi(&c, "GET", "rest/user", None).await.unwrap_err();
    assert!(e.msg.contains("rotate it at unifi.ui.com"));
}

#[tokio::test]
async fn test_connection_passes_with_a_good_key() {
    let (base, _m) = start(false).await;
    checks::test_connection(&ctx(&base, KEY)).await.unwrap();
}

#[test]
fn a_missing_key_is_reported_before_any_request() {
    unifi_client::tls::install_crypto_provider();
    let e = Ctx::with_env(Env::from_pairs(&[("UNIFI_BASE_URL", "https://api.ui.com")]))
        .err()
        .unwrap();
    assert_eq!(e.msg, NO_KEY);
}

#[test]
fn history_housekeeping_runs() {
    let d = std::env::temp_dir().join(format!("ops-history-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    unifi_ops::history::run(&d, "stats", 90).unwrap();
    assert!(unifi_ops::history::run(&d, "nope", 90).is_err());
}
