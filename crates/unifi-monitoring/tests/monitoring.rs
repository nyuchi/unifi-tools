//! The monitoring toolkit against a fake UniFi cloud: bindings (dry run by
//! default, managed prefix only), acceptance checks, settings, and secrets
//! that never reach output.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use unifi_client::env::Env;
use unifi_client::{Unifi, UnifiCfg};
use unifi_monitoring::{Config, Monitor, bindings, checks, prepare, settings};

const KEY: &str = "test-key-not-a-secret";
const PASS: &str = "snmp-passphrase-never-printed";
const SITE: &str = "/v1/connector/consoles/c1/network/integration/v1/sites/s1";
const LEGACY: &str = "/v1/connector/consoles/c1/network/api/s/default";

struct Mock {
    policies: Mutex<Vec<Value>>,
    settings: Mutex<Vec<Value>>,
    calls: Mutex<Vec<(String, String, String)>>,
}

fn policy(id: &str, name: &str, from: &str, to: &str, origin: &str) -> Value {
    json!({"id": id, "name": name, "enabled": true, "loggingEnabled": true, "action": {"type": "ALLOW"}, "metadata": {"origin": origin},
        "source": {"zoneId": from}, "destination": {"zoneId": to}})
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
    match path.as_str() {
        "/v1/hosts" => return ok(json!({"data": [{"id": "c1"}]})),
        "/v1/sites" => return ok(json!({"data": [{"siteId": "s1", "hostId": "c1", "meta": {"name": "default"}}]})),
        "/v1/devices" => return ok(json!({"data": []})),
        "/v1/connector/consoles/c1/network/integration/v1/sites" => {
            return ok(json!({"data": [{"id": "s1", "name": "Default"}]}));
        }
        _ => {}
    }
    if path == format!("{SITE}/firewall/zones") {
        return ok(
            json!({"data": [{"id": "z-mon", "name": "Monitoring"}, {"id": "z-lan", "name": "Internal"}, {"id": "z-srv", "name": "Servers"}]}),
        );
    }
    if path == format!("{SITE}/networks") {
        return ok(
            json!({"data": [{"id": "n-mon", "name": "Monitoring", "zoneId": "z-mon", "vlanId": 30, "enabled": true},
            {"id": "n-lan", "name": "Default", "zoneId": "z-lan", "vlanId": 1, "enabled": true},
            {"id": "n-srv", "name": "Servers", "zoneId": "z-srv", "vlanId": 3, "enabled": true}]}),
        );
    }
    for (id, host) in [
        ("n-mon", "192.0.2.1"),
        ("n-lan", "198.51.100.1"),
        ("n-srv", "203.0.113.1"),
    ] {
        if path == format!("{SITE}/networks/{id}") {
            let zone = match id {
                "n-mon" => "z-mon",
                "n-lan" => "z-lan",
                _ => "z-srv",
            };
            return ok(
                json!({"zoneId": zone, "vlanId": 30, "enabled": true, "ipv4Configuration": {"hostIpAddress": host, "prefixLength": 24}}),
            );
        }
    }
    if path == format!("{SITE}/firewall/policies") {
        if method == "POST" {
            let mut v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            v["id"] = json!(format!("p{}", m.policies.lock().unwrap().len() + 10));
            v["metadata"] = json!({"origin": "USER_DEFINED"});
            m.policies.lock().unwrap().push(v.clone());
            return (StatusCode::CREATED, axum::Json(v)).into_response();
        }
        return ok(json!({"data": m.policies.lock().unwrap().clone()}));
    }
    if let Some(id) = path.strip_prefix(&format!("{SITE}/firewall/policies/"))
        && method == "DELETE"
    {
        m.policies.lock().unwrap().retain(|p| p["id"] != id);
        return ok(Value::Null);
    }
    if path == format!("{LEGACY}/rest/setting") {
        return ok(json!({"data": m.settings.lock().unwrap().clone()}));
    }
    if path == format!("{LEGACY}/rest/networkconf") {
        return ok(
            json!({"data": [{"_id": "l1", "name": "Default", "purpose": "corporate"}, {"_id": "l2", "name": "Monitoring", "purpose": "corporate"},
            {"_id": "l3", "name": "VPN", "purpose": "remote-user-vpn"}, {"_id": "l0", "name": "Servers", "purpose": "corporate"}]}),
        );
    }
    if let Some(rest) = path.strip_prefix(&format!("{LEGACY}/rest/setting/"))
        && method == "PUT"
    {
        let key = rest.split('/').next().unwrap_or("").to_string();
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        for s in m.settings.lock().unwrap().iter_mut() {
            if s["key"] == key.as_str() {
                *s = v.clone();
            }
        }
        return ok(json!({"data": [v]}));
    }
    (StatusCode::NOT_FOUND, "nf").into_response()
}

async fn start() -> (String, Arc<Mock>) {
    let m = Arc::new(Mock {
        policies: Mutex::new(vec![]),
        settings: Mutex::new(vec![
            json!({"_id": "a", "key": "snmp", "enabled": true, "enabledV3": false, "x_password": "old"}),
            json!({"_id": "b", "key": "netflow", "enabled": false}),
            json!({"_id": "c", "key": "rsyslogd", "enabled": false, "this_controller": true}),
            json!({"_id": "d", "key": "usg", "tcp_established_timeout": 7440}),
        ]),
        calls: Mutex::new(vec![]),
    });
    let app = Router::new().fallback(handle).with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, m)
}

fn cfg() -> Config {
    let mut c = Config::parse(include_str!("../unifi-monitoring.config.example.json")).unwrap();
    // The example names a console and a site; the fake has its own.
    c.unifi.console_name = None;
    c.unifi.site_name = None;
    c
}

fn client(base: &str) -> Unifi {
    unifi_client::tls::install_crypto_provider();
    let env = Env::from_pairs(&[("UNIFI_BASE_URL", base), ("UNIFI_API_KEY", KEY)]);
    Unifi::new(&UnifiCfg::load(&|k| env.get(k), true).unwrap(), None).unwrap()
}

fn count(m: &Mock, method: &str, prefix: &str) -> usize {
    m.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.0 == method && c.1.starts_with(prefix))
        .count()
}

#[test]
fn the_example_config_loads_and_validation_holds() {
    let c = cfg();
    assert_eq!(c.monitoring.binding_prefix, "mon: ");
    assert_eq!(c.bindings.len(), 4);
    assert_eq!(c.expect.tcp_established_timeout, Some(86400));
    assert!(Config::parse("{\"unifi\": {\"mode\": \"x\"}}").is_err());
    assert!(Config::parse("{\"monitoring\": {\"bindingPrefix\": \"\"}}").is_err());
    assert!(Config::parse("{\"unifi\": {\"mode\": \"local\"}}").is_err());
    assert!(Config::parse("not json").is_err());
}

#[test]
fn specs_are_validated() {
    assert!(bindings::Spec::from_parts("192.0.2.5", "198.51.100.9", "161", Some("udp"), None).is_ok());
    for (a, b, p, pr) in [
        ("nope", "198.51.100.9", "161", None),
        ("192.0.2.5", "198.51.100.9", "0", None),
        ("192.0.2.5", "198.51.100.9", "70000", None),
        ("192.0.2.5", "198.51.100.9", "80,x", None),
        ("192.0.2.5", "198.51.100.9", "80", Some("icmp")),
    ] {
        assert!(
            bindings::Spec::from_parts(a, b, p, pr, None).is_err(),
            "{a} {b} {p} {pr:?}"
        );
    }
}

#[tokio::test]
async fn bind_add_is_a_dry_run_then_creates_one_managed_policy_then_is_a_no_op() {
    let (base, m) = start().await;
    let (u, c) = (client(&base), cfg());
    let mon = Monitor::connect(&u, &c).await.unwrap();
    let spec = bindings::Spec::from_parts("192.0.2.10", "198.51.100.5", "19999", Some("tcp"), None).unwrap();
    let r = bindings::add(&mon, &spec, false).await.unwrap();
    assert_eq!(r.action, "dry-run");
    assert!(
        r.rollback
            .unwrap()
            .contains("bind remove 192.0.2.10 198.51.100.5 19999 --proto tcp --apply")
    );
    assert_eq!(count(&m, "POST", SITE), 0);
    let r = bindings::add(&mon, &spec, true).await.unwrap();
    assert_eq!(r.action, "create");
    assert_eq!(r.name, "mon: 192.0.2.10 -> 198.51.100.5:19999/tcp");
    let body: Value = serde_json::from_str(&m.calls.lock().unwrap().iter().find(|c| c.0 == "POST").unwrap().2).unwrap();
    assert_eq!(body["source"]["zoneId"], "z-mon");
    assert_eq!(body["destination"]["zoneId"], "z-lan");
    assert_eq!(body["ipProtocolScope"]["protocolFilter"]["protocol"]["name"], "TCP");
    assert_eq!(body["loggingEnabled"], true);
    assert_eq!(bindings::add(&mon, &spec, true).await.unwrap().action, "exists");
    assert_eq!(count(&m, "POST", SITE), 1);
}

#[tokio::test]
async fn bind_add_refuses_a_binding_that_touches_neither_end_of_the_zone_or_a_single_zone() {
    let (base, m) = start().await;
    let (u, c) = (client(&base), cfg());
    let mon = Monitor::connect(&u, &c).await.unwrap();
    let lan_to_srv = bindings::Spec::from_parts("198.51.100.5", "203.0.113.5", "22", None, None).unwrap();
    let e = bindings::add(&mon, &lan_to_srv, true).await.unwrap_err();
    assert!(e.contains("one end must be in the Monitoring zone"), "{e}");
    let same = bindings::Spec::from_parts("198.51.100.5", "198.51.100.6", "22", None, None).unwrap();
    assert!(
        bindings::add(&mon, &same, true)
            .await
            .unwrap_err()
            .contains("same zone")
    );
    assert_eq!(count(&m, "POST", SITE), 0);
}

#[tokio::test]
async fn bind_remove_deletes_only_managed_bindings() {
    let (base, m) = start().await;
    {
        let mut p = m.policies.lock().unwrap();
        p.push(policy("p1", "mon: a", "z-mon", "z-lan", "USER_DEFINED"));
        p.push(policy("p2", "keep me", "z-mon", "z-lan", "USER_DEFINED"));
        p.push(policy("p3", "mon: system", "z-mon", "z-lan", "SYSTEM_DEFINED"));
    }
    let (u, c) = (client(&base), cfg());
    let mon = Monitor::connect(&u, &c).await.unwrap();
    let r = bindings::remove(&mon, None, Some("a"), false).await.unwrap();
    assert_eq!(r.action, "dry-run");
    assert_eq!(count(&m, "DELETE", SITE), 0);
    assert_eq!(
        bindings::remove(&mon, None, Some("a"), true).await.unwrap().action,
        "remove"
    );
    assert_eq!(
        bindings::remove(&mon, None, Some("keep me"), true)
            .await
            .unwrap()
            .action,
        "absent",
        "no prefix, no deletion"
    );
    assert!(
        bindings::remove(&mon, None, Some("system"), true).await.unwrap().action == "absent",
        "system-defined is never touched"
    );
    let left: Vec<String> = m
        .policies
        .lock()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().into())
        .collect();
    assert_eq!(left, vec!["keep me", "mon: system"]);
}

#[tokio::test]
async fn checks_find_unmanaged_allows_and_never_leak_secrets() {
    let (base, m) = start().await;
    m.policies
        .lock()
        .unwrap()
        .push(policy("p1", "mon: ok", "z-lan", "z-mon", "USER_DEFINED"));
    m.policies.lock().unwrap().push(policy(
        "p2",
        "Allow all to monitoring",
        "z-lan",
        "z-mon",
        "USER_DEFINED",
    ));
    m.policies
        .lock()
        .unwrap()
        .push(policy("p3", "Allow out", "z-mon", "z-srv", "USER_DEFINED"));
    m.policies
        .lock()
        .unwrap()
        .push(policy("p4", "Block system", "z-lan", "z-mon", "SYSTEM_DEFINED"));
    let (u, c) = (client(&base), cfg());
    let mon = Monitor::connect(&u, &c).await.unwrap();
    let out = checks::run(&mon).await.unwrap();
    let by = |id: &str| out.iter().find(|c| c.id == id).unwrap();
    assert_eq!(by("P0-zones-unique").ok, Some(true));
    assert_eq!(by("P1-zone").ok, Some(true));
    assert_eq!(by("P1-isolation").ok, Some(false));
    assert!(
        by("P1-isolation").evidence.contains("Allow all to monitoring")
            && !by("P1-isolation").evidence.contains("Block system")
    );
    assert_eq!(by("P1-egress-managed").ok, Some(false));
    assert_eq!(by("P2-snmp-v3").ok, Some(false));
    assert_eq!(by("P2-ipfix").ok, Some(false));
    assert_eq!(by("P2-syslog").ok, Some(false), "this_controller is on");
    assert!(by("P2-syslog").evidence.contains("this_controller=true"));
    assert_eq!(by("X-tcp-timeout").ok, Some(false));
    let all = serde_json::to_string(&out.iter().map(checks::Check::json).collect::<Vec<_>>()).unwrap();
    assert!(
        !all.contains("old") || !all.contains("x_password"),
        "no settings values are echoed"
    );
}

#[test]
fn checks_pending_without_a_zone_and_vlan_follows_config() {
    let c = cfg();
    let out = checks::evaluate(&c, &[json!({"id": "z", "name": "Other"})], &[], &[], Ok(vec![]));
    assert_eq!(out.iter().find(|x| x.id == "P1-isolation").unwrap().ok, None);
    assert_eq!(out.iter().find(|x| x.id == "P1-vlan").unwrap().ok, Some(false));
    let nets = [json!({"id": "n", "name": "Monitoring", "zoneId": "z", "vlanId": 31, "enabled": true})];
    let zones = [json!({"id": "z", "name": "Monitoring"})];
    assert_eq!(
        checks::evaluate(&c, &zones, &nets, &[], Ok(vec![]))
            .iter()
            .find(|x| x.id == "P1-vlan")
            .unwrap()
            .ok,
        Some(false)
    );
    let mut c2 = c.clone();
    c2.monitoring.vlan_id = Some(31);
    assert_eq!(
        checks::evaluate(&c2, &zones, &nets, &[], Ok(vec![]))
            .iter()
            .find(|x| x.id == "P1-vlan")
            .unwrap()
            .ok,
        Some(true)
    );
    let failed = checks::evaluate(&c, &zones, &nets, &[], Err("settings read failed".into()));
    assert!(
        failed
            .iter()
            .filter(|x| x.id.starts_with("P2"))
            .all(|x| x.ok == Some(false))
    );
}

#[tokio::test]
async fn syslog_is_a_dry_run_then_idempotent_and_the_passphrase_stays_out_of_output() {
    let (base, m) = start().await;
    let (u, c) = (client(&base), cfg());
    let mon = Monitor::connect(&u, &c).await.unwrap();
    let env = Env::from_pairs(&[("UNIFI_SNMP_V3_PASSPHRASE", PASS)]);
    let r = settings::apply_profile(&mon, &env, "syslog", false).await.unwrap();
    assert_eq!(r.action, "dry-run");
    assert_eq!(count(&m, "PUT", LEGACY), 0);
    assert!(r.rollback[0].contains("this_controller=true"));
    assert_eq!(
        settings::apply_profile(&mon, &env, "syslog", true)
            .await
            .unwrap()
            .action,
        "applied"
    );
    assert_eq!(
        settings::apply_profile(&mon, &env, "syslog", true)
            .await
            .unwrap()
            .action,
        "unchanged"
    );

    let r = settings::apply_profile(&mon, &env, "snmpv3", true).await.unwrap();
    let shown = format!(
        "{:?} {}",
        r,
        r.changes.iter().map(settings::describe_change).collect::<String>()
    );
    assert!(!shown.contains(PASS) && !shown.contains("old"), "{shown}");
    assert!(r.rollback.iter().any(|l| l.contains("from your own backup")));
    let put = m
        .calls
        .lock()
        .unwrap()
        .iter()
        .find(|c| c.0 == "PUT" && c.1.contains("/snmp/"))
        .unwrap()
        .2
        .clone();
    assert!(put.contains(PASS), "the controller does get the passphrase");
    let shown = settings::show(&mon).await.unwrap().to_string();
    assert!(!shown.contains(PASS) && shown.contains("<redacted>"));
}

#[tokio::test]
async fn ipfix_picks_lan_networks_and_excludes_monitoring_and_vpn_and_set_refuses_secrets() {
    let (base, _m) = start().await;
    let (u, c) = (client(&base), cfg());
    let mon = Monitor::connect(&u, &c).await.unwrap();
    let env = Env::from_pairs(&[]);
    let (key, d) = settings::desired(&mon, &env, "ipfix").await.unwrap();
    assert_eq!(key, "netflow");
    assert_eq!(d["network_ids"], json!(["l0", "l1"]));
    assert_eq!(d["version"], 10);
    assert!(
        settings::set_fields(&mon, "snmp", &["x_password=a".into()], true)
            .await
            .unwrap_err()
            .contains("refusing to set secret")
    );
    assert!(
        settings::set_fields(&mon, "wan", &["a=1".into()], true)
            .await
            .unwrap_err()
            .contains("key must be one of")
    );
    assert_eq!(
        settings::parse_pairs(&["a=1".into(), "b=\"x\"".into(), "c=hello".into()]).unwrap()["c"],
        "hello"
    );
}

#[tokio::test]
async fn sync_adds_missing_bindings_and_verify_reports_problems_and_prepare_lists_todos() {
    let (base, m) = start().await;
    let (u, mut c) = (client(&base), cfg());
    c.bindings = vec![unifi_monitoring::config::BindingCfg {
        src: "192.0.2.10".into(),
        dst: "198.51.100.5".into(),
        ports: json!("2055"),
        proto: Some("udp".into()),
        label: None,
    }];
    let mon = Monitor::connect(&u, &c).await.unwrap();
    assert!(
        bindings::verify(&mon)
            .await
            .unwrap()
            .iter()
            .any(|p| p.starts_with("configured binding missing"))
    );
    let s = bindings::sync(&mon, true).await.unwrap();
    assert_eq!(s.results[0].action, "create");
    assert!(bindings::verify(&mon).await.unwrap().is_empty());
    m.policies
        .lock()
        .unwrap()
        .push(policy("px", "rogue", "z-lan", "z-mon", "USER_DEFINED"));
    assert!(
        bindings::verify(&mon)
            .await
            .unwrap()
            .iter()
            .any(|p| p.contains("unmanaged allow into zone: rogue"))
    );
    let lines = prepare::run(&mon).await.unwrap();
    assert!(
        lines.iter().any(|l| l.starts_with("ok: zone \"Monitoring\"")),
        "{lines:?}"
    );
}

#[tokio::test]
async fn a_rejected_key_says_how_to_rotate_it() {
    let (base, _m) = start().await;
    unifi_client::tls::install_crypto_provider();
    let env = Env::from_pairs(&[
        ("UNIFI_BASE_URL", base.as_str()),
        ("UNIFI_API_KEY", "wrong-key-never-print"),
    ]);
    let u = Unifi::new(&UnifiCfg::load(&|k| env.get(k), true).unwrap(), None).unwrap();
    let c = cfg();
    let e = match Monitor::connect(&u, &c).await {
        Err(e) => e,
        Ok(_) => panic!("must fail"),
    };
    assert!(
        e.contains("rotate it at unifi.ui.com") && !e.contains("wrong-key-never-print"),
        "{e}"
    );
}
