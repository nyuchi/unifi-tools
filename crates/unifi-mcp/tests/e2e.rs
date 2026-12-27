//! End to end: the real server on a real port, spoken to with the official
//! rmcp client over Streamable HTTP, against a fake UniFi cloud with two
//! consoles of two sites each. No live UniFi call is made anywhere.
//!
//! Most calls here use the earlier tool names (`unifi_list_devices`, ...), which run the
//! operations of `unifi_execute` and `unifi_change`: they prove that nothing was lost.
//! `tests/execute.rs` covers the two tools themselves.

mod common;

use common::*;
use serde_json::{Value, json};
use unifi_mcp::tools::TOOLS;

const A: &str = "console-a";
const A1: &str = "site-a1";
const A2: &str = "site-a2";
const B: &str = "console-b";
const B1: &str = "site-b1";

fn t(c: &str, s: &str) -> Value {
    json!({"host_id": c, "site_id": s})
}

fn with(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

// ---- listing and annotations ------------------------------------------------------

#[tokio::test]
async fn lists_two_tools_and_the_one_that_changes_only_when_changes_are_on() {
    for (opts, want) in [
        (Opts::default(), vec!["unifi_execute", "unifi_show_panel"]),
        (
            Opts::writes(),
            vec!["unifi_change", "unifi_execute", "unifi_show_panel"],
        ),
    ] {
        let h = start(opts).await;
        // The listing follows the switch, not the caller.
        for who in [READER, ADMIN] {
            let tools = as_user(&h, who).await.list_all_tools().await.expect("tools/list");
            let mut names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
            names.sort();
            assert_eq!(names, want);
            for tool in &tools {
                let v = serde_json::to_value(tool).unwrap();
                let write = TOOLS.iter().find(|(n, _, _)| *n == tool.name.as_ref()).unwrap().2;
                assert!(v["title"].is_string(), "{} has no title", tool.name);
                assert_eq!(v["outputSchema"]["type"], "object", "{}", tool.name);
                assert_eq!(v["annotations"]["readOnlyHint"], json!(!write), "{}", tool.name);
                assert_eq!(v["annotations"]["destructiveHint"], json!(write), "{}", tool.name);
                assert_eq!(v["annotations"]["openWorldHint"], json!(true), "{}", tool.name);
            }
        }
    }
}

// ---- authentication -----------------------------------------------------------------

async fn post_init(h: &Harness, auth: Option<(&str, String)>) -> reqwest::Response {
    let mut r = reqwest::Client::new()
        .post(&h.mcp_url)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
    if let Some((k, v)) = auth {
        r = r.header(k, v);
    }
    r.send().await.unwrap()
}

#[tokio::test]
async fn rejects_missing_and_invalid_tokens_with_the_oauth_challenge() {
    let h = start(Opts::default()).await;
    let none = post_init(&h, None).await;
    assert_eq!(none.status(), 401);
    let ch = none.headers()["www-authenticate"].to_str().unwrap().to_string();
    assert!(ch.starts_with("Bearer resource_metadata=\""), "{ch}");
    assert!(ch.contains("/.well-known/oauth-protected-resource"));

    let k = keys();
    let good = access_claims(Some(READER), AUD, TEAM, unix() + 600);
    let bad: Vec<(&str, String)> = vec![
        (
            "wrong audience",
            k.0.sign(&access_claims(Some(READER), "someone-elses-app", TEAM, unix() + 600)),
        ),
        (
            "wrong issuer",
            k.0.sign(&access_claims(
                Some(READER),
                AUD,
                "https://evil.cloudflareaccess.com",
                unix() + 600,
            )),
        ),
        (
            "expired",
            k.0.sign(&access_claims(Some(READER), AUD, TEAM, unix() - 3600)),
        ),
        ("signed by another key", {
            let mut rogue = TestKey {
                kid: k.0.kid.clone(),
                encoding: k.1.encoding.clone(),
                n: String::new(),
                e: String::new(),
            };
            rogue.kid = k.0.kid.clone();
            rogue.sign(&good)
        }),
        ("unknown kid", {
            let mut other = TestKey {
                kid: "nope".into(),
                encoding: k.0.encoding.clone(),
                n: String::new(),
                e: String::new(),
            };
            other.kid = "nope".into();
            other.sign(&good)
        }),
        ("alg none", {
            let hdr = b64url(br#"{"alg":"none","typ":"JWT","kid":"access-key-1"}"#);
            let pl = b64url(good.to_string().as_bytes());
            format!("{hdr}.{pl}.")
        }),
        ("HS256", {
            let mut hd = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
            hd.kid = Some("access-key-1".into());
            jsonwebtoken::encode(&hd, &good, &jsonwebtoken::EncodingKey::from_secret(b"secret")).unwrap()
        }),
        ("garbage", "not.a.jwt".to_string()),
    ];
    for (why, tok) in bad {
        for hdr in ["cf-access-jwt-assertion", "authorization"] {
            let v = if hdr == "authorization" {
                format!("Bearer {tok}")
            } else {
                tok.clone()
            };
            let r = post_init(&h, Some((hdr, v))).await;
            assert_eq!(r.status(), 401, "{why} via {hdr}");
        }
    }
    assert_eq!(
        post_init(&h, Some(("authorization", "Basic abc".into())))
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn accepts_the_access_header_and_the_bearer_form() {
    let h = start(Opts::default()).await;
    let tok = token(READER);
    for client in [
        connect(&h.mcp_url, None, &[("cf-access-jwt-assertion", &tok)]).await,
        connect(&h.mcp_url, Some(&tok), &[]).await,
    ] {
        assert_eq!(client.list_all_tools().await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn public_endpoints_describe_the_server_without_secrets() {
    let h = start(Opts::default()).await;
    let http = reqwest::Client::new();
    let meta: Value = http
        .get(format!("{}/.well-known/oauth-protected-resource", h.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["resource"], h.mcp_url);
    assert_eq!(meta["authorization_servers"][0], TEAM);
    let path: Value = http
        .get(format!("{}/.well-known/oauth-protected-resource/mcp", h.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(path["resource"], h.mcp_url);
    let about = http
        .get(format!("{}/about", h.base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let about_v: Value = serde_json::from_str(&about).unwrap();
    assert_eq!(about_v["tools"].as_array().unwrap().len(), 2);
    assert_eq!(about_v["writes_enabled"], false);
    assert!(!about.contains(KEY));
    assert_eq!(
        http.get(format!("{}/healthz", h.base))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "ok"
    );
    assert_eq!(http.get(format!("{}/nope", h.base)).send().await.unwrap().status(), 404);
}

#[tokio::test]
async fn an_unconfigured_server_fails_closed() {
    unifi_mcp::tls::install_crypto_provider();
    let cfg =
        unifi_mcp::config::Config::load(&|k| (k == "MCP_RESOURCE_URL").then(|| "http://127.0.0.1:1/mcp".to_string()))
            .unwrap();
    let st = std::sync::Arc::new(
        unifi_mcp::state::AppState::new(cfg, std::sync::Arc::new(unifi_mcp::metrics::Metrics::default())).unwrap(),
    );
    let app = unifi_mcp::server::router(st, None, tokio_util::sync::CancellationToken::new());
    let addr = serve(app).await;
    let r = reqwest::Client::new()
        .post(format!("http://{addr}/mcp"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503);
}

// ---- the upstream key ----------------------------------------------------------------

#[tokio::test]
async fn starts_and_lists_tools_without_a_key_and_says_what_to_do() {
    let h = start(Opts::default().key(KeyMode::Missing)).await;
    let c = as_user(&h, READER).await;
    assert_eq!(c.list_all_tools().await.unwrap().len(), 2);
    let r = call(&c, "unifi_api_status", json!({})).await;
    assert!(r.is_error);
    assert!(
        r.text.contains("UNIFI_API_KEY_FILE") && r.text.contains("unifi.ui.com"),
        "{}",
        r.text
    );
    assert!(h.mock.calls().is_empty(), "nothing is sent upstream without a key");
}

#[tokio::test]
async fn a_rejected_key_gives_the_rotate_message_on_every_tool() {
    let h = start(Opts::default().key(KeyMode::Wrong)).await;
    let c = as_user(&h, READER).await;
    for (tool, args) in [
        ("unifi_api_status", json!({})),
        ("unifi_list_hosts", json!({})),
        ("unifi_list_sites", json!({})),
        ("unifi_list_devices", json!({})),
        ("unifi_list_clients", t(A, A1)),
    ] {
        let r = call(&c, tool, args).await;
        assert!(r.is_error, "{tool}");
        assert!(
            r.text.contains("upstream key rejected") && r.text.contains("rotate it at unifi.ui.com"),
            "{tool}: {}",
            r.text
        );
        assert!(!r.text.contains("rejected-key"));
    }
}

// ---- reads across two consoles with two sites each ------------------------------------

#[tokio::test]
async fn status_hosts_and_sites_enumerate_every_console_and_site() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;
    let s = call(&c, "unifi_api_status", json!({})).await;
    assert!(!s.is_error, "{}", s.text);
    assert_eq!(s.structured["host_count"], 2);
    assert_eq!(s.structured["site_count"], 4);
    assert_eq!(s.structured["device_count"], 8);
    assert_eq!(s.structured["online_devices"], 6);
    let hosts = call(&c, "unifi_list_hosts", json!({})).await;
    let names: Vec<&str> = hosts.structured["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Home", "Office"]);
    let sites = call(&c, "unifi_list_sites", json!({})).await;
    assert_eq!(sites.structured["count"], 4);
    let pairs: Vec<(String, String)> = sites.structured["sites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["host_id"].as_str().unwrap().into(), x["id"].as_str().unwrap().into()))
        .collect();
    assert!(pairs.contains(&(A.into(), A2.into())) && pairs.contains(&(B.into(), B1.into())));
}

#[tokio::test]
async fn ambiguous_reads_list_the_choices_instead_of_picking_one() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;
    let r = call(&c, "unifi_list_clients", json!({})).await;
    assert!(r.is_error);
    assert!(
        r.text.contains("Several consoles are linked")
            && r.text.contains("console-a (Home)")
            && r.text.contains("console-b (Office)"),
        "{}",
        r.text
    );
    let r = call(&c, "unifi_list_zones_placeholder", json!({})).await;
    assert!(r.is_error);
    let r = call(&c, "unifi_list_firewall_zones", json!({"host_id": A})).await;
    assert!(r.is_error);
    assert!(
        r.text.contains("has several sites")
            && r.text.contains("site-a1 (Default)")
            && r.text.contains("site-a2 (Cabin)"),
        "{}",
        r.text
    );
    let r = call(&c, "unifi_list_firewall_zones", json!({"host_id": "console-zzz"})).await;
    assert!(r.is_error && r.text.contains("Unknown host_id"), "{}", r.text);
    let r = call(&c, "unifi_list_firewall_zones", t(A, "site-b1")).await;
    assert!(r.is_error && r.text.contains("Unknown site_id"), "{}", r.text);
    // Nothing was guessed: no connector read of data happened for the failures above.
    assert!(h.mock.calls().iter().all(|(_, p, _)| !p.contains("/firewall/zones")));
}

#[tokio::test]
async fn one_console_with_one_site_needs_no_ids() {
    let h = start(Opts::default().mock(MockState::single())).await;
    let c = as_user(&h, READER).await;
    let r = call(&c, "unifi_list_clients", json!({})).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(r.structured["total"], 2);
}

#[tokio::test]
async fn env_defaults_resolve_only_what_is_ambiguous() {
    let h = start(
        Opts::default()
            .env("UNIFI_DEFAULT_HOST_ID", B)
            .env("UNIFI_DEFAULT_SITE_ID", "site-b2"),
    )
    .await;
    let c = as_user(&h, READER).await;
    let r = call(&c, "unifi_list_clients", json!({})).await;
    assert!(!r.is_error, "{}", r.text);
    assert!(r.structured["clients"][0]["name"].as_str().unwrap().starts_with("B2-"));
    // A default that is not on the named console does not apply.
    let r = call(&c, "unifi_list_clients", json!({"host_id": A})).await;
    assert!(r.is_error && r.text.contains("has several sites"), "{}", r.text);
}

#[tokio::test]
async fn devices_clients_networks_zones_policies_and_dhcp() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;

    let all = call(&c, "unifi_list_devices", json!({})).await;
    assert_eq!(all.structured["total"], 8);
    let page = call(&c, "unifi_list_devices", json!({"limit": 3, "offset": 0})).await;
    assert_eq!(page.structured["count"], 3);
    assert_eq!(page.structured["has_more"], true);
    assert_eq!(page.structured["next_offset"], 3);
    let b = call(&c, "unifi_list_devices", json!({"host_id": B})).await;
    assert_eq!(b.structured["total"], 4);
    assert!(
        b.structured["devices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["host_id"] == B)
    );
    let too_big = call(&c, "unifi_list_devices", json!({"limit": 5000})).await;
    assert!(too_big.is_error || too_big.structured["count"].as_u64().unwrap() <= 200);

    let cl = call(&c, "unifi_list_clients", t(A, A1)).await;
    assert_eq!(cl.structured["total"], 2);
    assert_eq!(cl.structured["clients"][0]["network"], "A1_Apps");
    assert_eq!(cl.structured["clients"][0]["vlan"], 20);
    let cl2 = call(&c, "unifi_list_clients", t(A, A2)).await;
    assert!(
        cl2.structured["clients"][0]["name"]
            .as_str()
            .unwrap()
            .starts_with("A2-")
    );

    let net = call(&c, "unifi_list_networks", t(A, A1)).await;
    assert!(!net.is_error, "{}", net.text);
    assert_eq!(net.structured["networks"].as_array().unwrap().len(), 3);
    assert_eq!(net.structured["wlans"].as_array().unwrap().len(), 2);
    assert_eq!(net.structured["port_forwards"][0]["forward_to"], "10.99.10.11");
    assert_eq!(net.structured["wlans"][1]["is_guest"], true);
    // No Wi-Fi passphrase, ever: not in the structured result, not in the text.
    assert!(!net.text.contains(mock_unifi::PASSPHRASE) && !net.structured.to_string().contains(mock_unifi::PASSPHRASE));
    assert!(!net.text.contains("passphrase"));

    let z = call(&c, "unifi_list_firewall_zones", t(B, B1)).await;
    assert_eq!(z.structured["count"], 3);
    assert!(
        z.structured["zones"]
            .as_array()
            .unwrap()
            .iter()
            .any(|z| z["name"] == "Gateway" && z["system"] == true)
    );

    let p = call(&c, "unifi_list_firewall_policies", t(A, A1)).await;
    assert_eq!(p.structured["total"], 2);
    assert_eq!(p.structured["system_policies_omitted"], 1);
    let p = call(
        &c,
        "unifi_list_firewall_policies",
        with(t(A, A1), json!({"include_system": true})),
    )
    .await;
    assert_eq!(p.structured["total"], 3);
    let p = call(
        &c,
        "unifi_list_firewall_policies",
        with(t(A, A1), json!({"bindings_only": true})),
    )
    .await;
    assert_eq!(p.structured["total"], 1);
    assert_eq!(p.structured["policies"][0]["managed_binding"], true);
    assert_eq!(p.structured["policies"][0]["from_zone"], "Apps");

    let d = call(&c, "unifi_list_dhcp", t(B, "site-b2")).await;
    assert!(!d.is_error, "{}", d.text);
    assert_eq!(
        d.structured["scopes"].as_array().unwrap().len(),
        2,
        "WAN is not a DHCP scope"
    );
    assert_eq!(d.structured["fixed_ip_total"], 1);
    assert_eq!(d.structured["fixed_ips"][0]["fixed_ip"], "10.99.31.60");
    assert_eq!(d.structured["fixed_ips"][0]["network"], "B2_Workloads");
    assert_eq!(d.structured["scopes"][0]["range_start"], "10.99.31.100");

    // The API key never reaches any output.
    for r in [&all, &cl, &net, &z, &p, &d] {
        assert!(!r.text.contains(KEY));
    }
}

// ---- security events ----------------------------------------------------------------------

#[tokio::test]
async fn threats_name_the_rule_severity_action_and_parties() {
    let now = unix() * 1000;
    let mut m = MockState::two_by_two();
    m.site_mut(A, A1).system_log = Some(vec![
        json!({"id": "t1", "timestamp": now - 3_600_000, "event": "THREAT_BLOCKED", "key": "THREAT_BLOCKED", "subcategory": "SECURITY_INTRUSION_PREVENTION", "severity": "high",
            "parameters": {"SRC_IP": {"id": "198.51.100.7", "name": "198.51.100.7"}, "DST_CLIENT": {"id": "02:00:00:00:00:09", "hostname": "nas", "ip": "10.99.10.9"},
                "TRIGGER": {"name": "Test signature"}, "CATEGORY": {"id": "scan", "name": "Scan"}, "SIGNATURE_ID": 1234, "FLAGS": [1, 2]}}),
        json!({"id": "t2", "timestamp": now - 7_200_000, "event": "THREAT_DETECTED", "key": "THREAT", "subcategory": "SECURITY_INTRUSION_PREVENTION", "severity": "low",
            "parameters": {"SRC_CLIENT": {"id": "02:00:00:00:00:0a", "name": "phone", "ip": "10.99.20.8"}, "DST_IP": {"id": "203.0.113.9"}}}),
        json!({"id": "f1", "timestamp": now - 60_000, "event": "BLOCKED_BY_FIREWALL", "key": "TRAFFIC_BLOCKED", "subcategory": "SECURITY_FIREWALL", "severity": "low", "parameters": {}}),
        json!({"id": "old", "timestamp": now - 20 * 86_400_000, "event": "THREAT_BLOCKED", "key": "THREAT", "subcategory": "SECURITY_INTRUSION_PREVENTION", "severity": "high", "parameters": {}}),
    ]);
    m.site_mut(B, "site-b2").system_log = Some(vec![]);
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;

    let r = call(&c, "unifi_list_threats", t(A, A1)).await;
    assert!(!r.is_error, "{}", r.text);
    let v = &r.structured;
    assert_eq!(v["total"], 2, "intrusion events of the last week only: {v}");
    let e = &v["events"][0];
    assert_eq!(e["id"], "t1", "newest first");
    assert_eq!(e["action"], "blocked");
    assert_eq!(e["severity"], "HIGH");
    assert_eq!(e["rule"], "Test signature");
    assert_eq!(e["scope"], "inbound");
    assert_eq!(e["source"]["ip"], "198.51.100.7");
    assert_eq!(e["destination"]["name"], "nas");
    assert_eq!(e["destination"]["local"], true);
    assert_eq!(e["details"], json!({"CATEGORY": "Scan", "SIGNATURE_ID": "1234"}));
    assert_eq!(v["events"][1]["action"], "detected");
    assert_eq!(v["events"][1]["rule"], Value::Null);
    assert_eq!(v["by_action"], json!({"blocked": 1, "detected": 1}));
    assert_eq!(v["newest_ms"], now - 3_600_000);
    assert_eq!(v["truncated"], false);

    // Asking again from the newest event brings nothing; the firewall block is opt-in.
    let r = call(
        &c,
        "unifi_list_threats",
        with(t(A, A1), json!({"since_ms": v["newest_ms"]})),
    )
    .await;
    assert_eq!(
        (&r.structured["total"], &r.structured["newest_ms"]),
        (&json!(0), &Value::Null)
    );
    let r = call(
        &c,
        "unifi_list_threats",
        with(t(A, A1), json!({"include_firewall": true, "days": 30})),
    )
    .await;
    assert_eq!(r.structured["total"], 4);

    // Quiet is not the same as unreadable.
    let quiet = call(&c, "unifi_list_threats", t(B, "site-b2")).await;
    assert!(!quiet.is_error && quiet.structured["total"] == 0, "{}", quiet.text);
    let none = call(&c, "unifi_list_threats", t(A, "site-a2")).await;
    assert!(
        none.is_error && none.text.contains("could not be read"),
        "{}",
        none.text
    );
    assert!(
        h.mock
            .writes()
            .iter()
            .all(|(_, p, _)| p.contains("/system-log/all") || p.contains("/traffic-flows"))
    );
}

#[tokio::test]
async fn threats_take_the_rule_from_the_traffic_flows() {
    let now = unix() * 1000;
    let day = now - 86_400_000;
    // The log entry is written minutes after the detection its INITIATOR_ID dates.
    let id = |ms: i64| format!("{:08x}2829b069e1166df0", ms / 1000);
    let ev = |n: &str, t: i64, detected: i64, src: Value, dst: Value| {
        let mut p =
            json!({"INITIATOR_ID": {"id": id(detected)}, "DEVICE": {"id": "02:00:00:00:00:fe", "name": "Gateway"}});
        p.as_object_mut().unwrap().extend(src.as_object().unwrap().clone());
        p.as_object_mut().unwrap().extend(dst.as_object().unwrap().clone());
        json!({"id": n, "timestamp": t, "event": "THREAT_BLOCKED", "key": "THREAT_BLOCKED_V3", "subcategory": "SECURITY_INTRUSION_PREVENTION", "severity": "HIGH", "parameters": p})
    };
    let flow = |n: &str, t: i64, action: &str, risk: &str, src: Value, dst: Value, policies: Value| json!({"id": n, "time": t, "action": action, "risk": risk, "source": src, "destination": dst, "policies": policies});
    let rule = |name: &str| json!([{"type": "FIREWALL", "internal_type": "CONNTRACK"}, {"type": "INTRUSION_PREVENTION", "internal_type": "SIGNATURE", "name": name, "ips_category": "EMERGING_DNS"}]);
    let phone = json!({"client_name": "phone", "ip": "10.99.20.8", "mac": "02:00:00:00:00:0A", "port": 53224});
    let resolver = json!({"client_name": "", "host_name": "", "ip": "203.0.113.53", "mac": "", "port": 53});

    let mut m = MockState::two_by_two();
    m.site_mut(A, A1).system_log = Some(vec![
        // The reply was flagged, so the log's source is the flow's destination.
        ev(
            "reply",
            now - 3_600_000,
            now - 3_600_000 - 240_000,
            json!({"SRC_IP": {"id": "203.0.113.53", "name": "203.0.113.53"}}),
            json!({"DST_CLIENT": {"id": "02:00:00:00:00:0a", "hostname": "phone"}}),
        ),
        ev(
            "nameless",
            day,
            day,
            json!({"SRC_IP": {"id": "198.51.100.7"}}),
            json!({"DST_CLIENT": {"id": "02:00:00:00:00:09", "hostname": "nas"}}),
        ),
    ]);
    m.site_mut(A, A1).traffic_flows = Some(vec![
        flow(
            "f1",
            now - 3_600_000 - 239_500,
            "blocked",
            "high",
            phone.clone(),
            resolver.clone(),
            rule("Rule for this one"),
        ),
        // The same incident a few minutes on: neither its rule nor a second event.
        flow(
            "f2",
            now - 3_600_000 - 60_000,
            "blocked",
            "high",
            phone.clone(),
            resolver.clone(),
            rule("A later rule"),
        ),
        // Never written to the log.
        flow(
            "f3",
            now - 7_200_000,
            "allowed",
            "medium",
            json!({"client_name": "monitor", "ip": "10.99.30.11", "mac": "02:00:00:00:00:0b"}),
            json!({"ip": "10.99.1.251", "mac": "02:00:00:00:00:0c", "client_name": "switch"}),
            rule("Default community string"),
        ),
        // An ordinary flow, as a console that ignores the filter would send.
        flow(
            "f4",
            day,
            "blocked",
            "low",
            json!({"ip": "198.51.100.7"}),
            json!({"ip": "10.99.10.9", "mac": "02:00:00:00:00:09"}),
            json!([{"type": "FIREWALL", "name": "Block it"}]),
        ),
    ]);
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;
    let r = call(&c, "unifi_list_threats", t(A, A1)).await;
    assert!(!r.is_error, "{}", r.text);
    let v = &r.structured;
    let ids: Vec<&str> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["reply", "f3", "nameless"], "{v}");
    assert_eq!(v["rules_note"], Value::Null);

    let e = &v["events"][0];
    assert_eq!(
        (&e["rule"], &e["rule_from"]),
        (&json!("Rule for this one"), &json!("flow"))
    );
    assert_eq!(
        (&e["category"], &e["recorded_in"]),
        (&json!("EMERGING_DNS"), &json!("security_log"))
    );

    let e = &v["events"][1];
    assert_eq!(
        (&e["rule"], &e["recorded_in"]),
        (&json!("Default community string"), &json!("traffic_flows"))
    );
    assert_eq!(
        (&e["action"], &e["severity"], &e["scope"]),
        (&json!("detected"), &json!("MEDIUM"), &json!("internal"))
    );
    assert_eq!(
        (&e["source"]["name"], &e["destination"]["name"]),
        (&json!("monitor"), &json!("switch"))
    );

    // A firewall rule on a flow is not the intrusion rule.
    assert_eq!(
        (&v["events"][2]["rule"], &v["events"][2]["rule_from"]),
        (&Value::Null, &Value::Null)
    );

    // The panel names the rule as well.
    let p = call(
        &c,
        "unifi_show_panel",
        json!({"panel": "threats", "host_id": A, "site_id": A1}),
    )
    .await;
    assert!(p.text.contains("Rule for this one · Blocked"), "{}", p.text);
    assert!(p.text.contains("Default community string"), "{}", p.text);
}

#[tokio::test]
async fn threats_without_flows_are_still_listed_and_say_why_rules_are_missing() {
    let now = unix() * 1000;
    let mut m = MockState::single();
    m.site_mut(A, A1).system_log = Some(vec![
        json!({"id": "t1", "timestamp": now - 1000, "event": "THREAT_BLOCKED", "key": "THREAT", "severity": "high", "parameters": {}}),
    ]);
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;
    let r = call(&c, "unifi_list_threats", json!({})).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(r.structured["total"], 1);
    assert!(
        r.structured["rules_note"].as_str().unwrap().contains("traffic flows"),
        "{}",
        r.text
    );
}

#[tokio::test]
async fn threats_say_when_the_log_was_cut() {
    let now = unix() * 1000;
    let mut m = MockState::single();
    m.site_mut(A, A1).system_log = Some(
        (0..1005i64)
            .map(|i| json!({"id": format!("t{i}"), "timestamp": now - i * 1000, "event": "THREAT_BLOCKED", "key": "THREAT", "severity": "low", "parameters": {}}))
            .collect(),
    );
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;
    let r = call(&c, "unifi_list_threats", json!({"limit": 5})).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(r.structured["truncated"], true);
    assert_eq!(r.structured["total"], 1000);
    assert_eq!(
        (&r.structured["count"], &r.structured["next_offset"]),
        (&json!(5), &json!(5))
    );
}

// ---- permission tiers ------------------------------------------------------------------

#[tokio::test]
async fn tiers_are_server_side_and_refusals_name_the_missing_permission() {
    let h = start(Opts::writes()).await;
    let reader = as_user(&h, READER).await;
    let writer = as_user(&h, "OTHER@example.org").await; // listed as Other@Example.org: case-insensitive
    let admin = as_user(&h, ADMIN).await;

    let args = with(t(A, A1), json!({"mac": "02:00:41:31:00:01", "confirm": true}));
    let r = call(&reader, "unifi_restart_device", args.clone()).await;
    assert!(
        r.is_error && r.text.contains("unifi:write") && r.text.contains("You hold read"),
        "{}",
        r.text
    );
    let bind = with(
        t(A, A1),
        json!({"client_ip": "10.99.20.10", "server_ip": "10.99.10.12", "ports": [22], "confirm": true}),
    );
    let r = call(&writer, "unifi_firewall_binding_add", bind.clone()).await;
    assert!(
        r.is_error && r.text.contains("unifi:admin") && r.text.contains("You hold write"),
        "{}",
        r.text
    );
    let r = call(
        &writer,
        "unifi_firewall_binding_remove",
        with(t(A, A1), json!({"label": "x", "confirm": true})),
    )
    .await;
    assert!(r.is_error && r.text.contains("unifi:admin"));
    // The write tier may restart; admin is cumulative and may too.
    for c in [&writer, &admin] {
        let r = call(c, "unifi_restart_device", args.clone()).await;
        assert!(!r.is_error, "{}", r.text);
    }
    assert!(
        h.mock
            .writes()
            .iter()
            .all(|(m, p, _)| m == "POST" && p.contains("console-a"))
    );

    // A token without an email (a service token) is read only, whatever it is called.
    let svc = keys().0.sign(&access_claims(None, AUD, TEAM, unix() + 600));
    let sc = connect(&h.mcp_url, Some(&svc), &[]).await;
    assert!(!call(&sc, "unifi_list_hosts", json!({})).await.is_error);
    let r = call(&sc, "unifi_restart_device", args).await;
    assert!(r.is_error && r.text.contains("unifi:write"));
}

// ---- writes: switch, confirm, dry run, explicit ids ---------------------------------------

#[tokio::test]
async fn writes_are_blocked_unless_the_switch_is_on_but_dry_run_previews() {
    let h = start(Opts::default()).await; // UNIFI_WRITES_ENABLED unset
    let admin = as_user(&h, ADMIN).await;
    let tools: Vec<(&str, Value)> = vec![
        ("unifi_restart_device", json!({"mac": "02:00:41:31:00:01"})),
        ("unifi_power_cycle_port", json!({"mac": "02:00:41:31:00:01", "port": 4})),
        ("unifi_guest_access", json!({"client_id": "c-a1-2", "authorize": true})),
        (
            "unifi_firewall_binding_add",
            json!({"client_ip": "10.99.20.10", "server_ip": "10.99.10.12", "ports": [22]}),
        ),
        (
            "unifi_firewall_binding_remove",
            json!({"label": "10.99.20.10 -> 10.99.10.11:4310"}),
        ),
        ("unifi_allow_list_add", json!({"address": "203.0.113.9"})),
        ("unifi_allow_list_remove", json!({"address": "198.51.100.7"})),
        (
            "unifi_signature_allow_add",
            json!({"address": "10.99.20.10", "signature_id": 5, "signature": "made up", "category": "emerging-scan"}),
        ),
        (
            "unifi_firewall_zone_access_add",
            json!({"client_ip": "10.99.20.10", "to_zone": "Workloads"}),
        ),
    ];
    for (tool, a) in &tools {
        let r = call(&admin, tool, with(with(t(A, A1), a.clone()), json!({"confirm": true}))).await;
        assert!(
            r.is_error && r.text.contains("read-only mode") && r.text.contains("UNIFI_WRITES_ENABLED"),
            "{tool}: {}",
            r.text
        );
        let r = call(&admin, tool, with(with(t(A, A1), a.clone()), json!({"dry_run": true}))).await;
        assert!(!r.is_error, "{tool} dry run: {}", r.text);
        assert_eq!(r.structured["dry_run"], true);
    }
    assert!(
        h.mock.writes().is_empty(),
        "no write request ever reached UniFi: {:?}",
        h.mock.writes()
    );
    assert!(
        h.audit_lines().is_empty(),
        "dry runs and blocked calls make no change and no audit intent"
    );
}

#[tokio::test]
async fn writes_need_confirm_and_explicit_host_and_site() {
    let h = start(Opts::writes()).await;
    let admin = as_user(&h, ADMIN).await;
    let mac = json!({"mac": "02:00:41:31:00:01"});
    // No confirm.
    let r = call(&admin, "unifi_restart_device", with(t(A, A1), mac.clone())).await;
    assert!(r.is_error && r.text.contains("confirm: true"), "{}", r.text);
    // Missing host_id / site_id: refused, even when a default exists.
    let h2 = start(
        Opts::writes()
            .env("UNIFI_DEFAULT_HOST_ID", A)
            .env("UNIFI_DEFAULT_SITE_ID", A1),
    )
    .await;
    let admin2 = as_user(&h2, ADMIN).await;
    for args in [
        with(mac.clone(), json!({"confirm": true})),
        with(mac.clone(), json!({"confirm": true, "host_id": A})),
        with(mac.clone(), json!({"confirm": true, "host_id": "", "site_id": ""})),
    ] {
        let r = call(&admin2, "unifi_restart_device", args).await;
        assert!(r.is_error, "{}", r.text);
        assert!(!r.text.contains("is restarting"));
    }
    assert!(h.mock.writes().is_empty() && h2.mock.writes().is_empty());
    // A MAC from another site is not found on this one.
    let r = call(
        &admin,
        "unifi_restart_device",
        with(t(A, A2), json!({"mac": "02:00:41:31:00:01", "confirm": true})),
    )
    .await;
    assert!(r.is_error && r.text.contains("matches MAC"), "{}", r.text);
    // Bad MAC is a validation error.
    let r = call(
        &admin,
        "unifi_restart_device",
        with(t(A, A1), json!({"mac": "nope", "confirm": true})),
    )
    .await;
    assert!(r.is_error);
    assert!(h.mock.writes().is_empty());
}

#[tokio::test]
async fn restart_power_cycle_and_guest_hit_the_named_console_and_site_and_are_audited() {
    let h = start(Opts::writes()).await;
    let writer = as_user(&h, WRITER).await;
    let r = call(
        &writer,
        "unifi_restart_device",
        with(t(B, B1), json!({"mac": "02:00:42:31:00:01", "confirm": true})),
    )
    .await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(r.structured["host_id"], B);
    assert_eq!(r.structured["site_id"], B1);
    assert_eq!(r.structured["dry_run"], false);
    let r = call(
        &writer,
        "unifi_power_cycle_port",
        with(
            t(A, A2),
            json!({"mac": "02:00:41:32:00:01", "port": 7, "confirm": true}),
        ),
    )
    .await;
    assert!(!r.is_error, "{}", r.text);
    let r = call(
        &writer,
        "unifi_guest_access",
        with(
            t(A, A1),
            json!({"client_id": "c-a1-2", "authorize": true, "time_limit_minutes": 120, "confirm": true}),
        ),
    )
    .await;
    assert!(!r.is_error, "{}", r.text);
    let r = call(
        &writer,
        "unifi_guest_access",
        with(
            t(A, A1),
            json!({"client_id": "c-a1-2", "authorize": false, "time_limit_minutes": 5, "confirm": true}),
        ),
    )
    .await;
    assert!(!r.is_error, "{}", r.text);

    let w = h.mock.writes();
    let base = |c: &str, s: &str| format!("/v1/connector/consoles/{c}/network/integration/v1/sites/{s}");
    assert_eq!(w.len(), 4, "{w:?}");
    assert_eq!(w[0].1, format!("{}/devices/d-b1-sw/actions", base(B, B1)));
    assert_eq!(
        serde_json::from_str::<Value>(&w[0].2).unwrap(),
        json!({"action": "RESTART"})
    );
    assert_eq!(
        w[1].1,
        format!("{}/devices/d-a2-sw/interfaces/ports/7/actions", base(A, A2))
    );
    assert_eq!(
        serde_json::from_str::<Value>(&w[1].2).unwrap(),
        json!({"action": "POWER_CYCLE"})
    );
    assert_eq!(w[2].1, format!("{}/clients/c-a1-2/actions", base(A, A1)));
    assert_eq!(
        serde_json::from_str::<Value>(&w[2].2).unwrap(),
        json!({"action": "AUTHORIZE_GUEST_ACCESS", "timeLimitMinutes": 120})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&w[3].2).unwrap(),
        json!({"action": "UNAUTHORIZE_GUEST_ACCESS"})
    );

    // The result line is written just after the reply goes out, so wait for it.
    let mut lines = h.audit_lines();
    for _ in 0..100 {
        if lines.len() >= 8 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        lines = h.audit_lines();
    }
    assert_eq!(lines.len(), 8, "an attempt and a result per write: {lines:?}");
    assert_eq!(lines[0]["event"], "attempt");
    assert_eq!(lines[0]["who"], WRITER);
    assert_eq!(lines[0]["detail"]["email"], WRITER);
    assert_eq!(lines[0]["detail"]["host_id"], B);
    assert_eq!(lines[0]["detail"]["site_id"], B1);
    assert_eq!(lines[1]["event"], "ok");
    assert_eq!(lines[1]["detail"]["host_id"], B);
    assert!(lines.iter().all(|l| l["tool"].is_string() && l["ts"].is_string()));
    assert!(!std::fs::read_to_string(&h.audit_file).unwrap().contains(KEY));
}

#[tokio::test]
async fn the_mac_to_device_map_is_cached_per_console_and_site() {
    let h = start(Opts::writes()).await;
    let w = as_user(&h, WRITER).await;
    for _ in 0..3 {
        let r = call(
            &w,
            "unifi_restart_device",
            with(t(A, A1), json!({"mac": "02:00:41:31:00:02", "confirm": true})),
        )
        .await;
        assert!(!r.is_error, "{}", r.text);
    }
    let lists = h
        .mock
        .calls()
        .iter()
        .filter(|(m, p, _)| m == "GET" && p.contains("/sites/site-a1/devices?"))
        .count();
    assert_eq!(lists, 1, "one device-list fetch for three restarts");
    let r = call(
        &w,
        "unifi_restart_device",
        with(t(A, A2), json!({"mac": "02:00:41:32:00:02", "confirm": true})),
    )
    .await;
    assert!(!r.is_error);
    let lists2 = h
        .mock
        .calls()
        .iter()
        .filter(|(m, p, _)| m == "GET" && p.contains("/devices?limit"))
        .count();
    assert_eq!(lists2, 2, "another site has its own cache entry");
}

#[tokio::test]
async fn a_write_is_refused_when_the_audit_file_cannot_be_written() {
    let dir = temp_dir("noaudit");
    let h = start(Opts::writes().env(
        "UNIFI_AUDIT_FILE",
        dir.join("missing-dir/audit.jsonl").to_str().unwrap(),
    ))
    .await;
    let a = as_user(&h, ADMIN).await;
    let r = call(
        &a,
        "unifi_restart_device",
        with(t(A, A1), json!({"mac": "02:00:41:31:00:01", "confirm": true})),
    )
    .await;
    assert!(r.is_error && r.text.contains("could not be audited"), "{}", r.text);
    assert!(h.mock.writes().is_empty());
}

// ---- firewall bindings -----------------------------------------------------------------------

#[tokio::test]
async fn binding_add_previews_creates_in_the_right_site_and_only_bind_policies() {
    let h = start(Opts::writes()).await;
    let a = as_user(&h, ADMIN).await;
    let args = with(
        t(A, A1),
        json!({"client_ip": "10.99.20.10", "server_ip": "10.99.10.12", "ports": [4310, 22, 22]}),
    );

    let dry = call(
        &a,
        "unifi_firewall_binding_add",
        with(args.clone(), json!({"dry_run": true})),
    )
    .await;
    assert!(!dry.is_error, "{}", dry.text);
    assert_eq!(
        dry.structured["plan"]["name"],
        "bind: 10.99.20.10 -> 10.99.10.12:22,4310"
    );
    assert_eq!(dry.structured["plan"]["from_zone"], "Apps");
    assert_eq!(dry.structured["plan"]["to_zone"], "Workloads");
    assert!(h.mock.writes().is_empty());

    let done = call(
        &a,
        "unifi_firewall_binding_add",
        with(args.clone(), json!({"confirm": true})),
    )
    .await;
    assert!(!done.is_error, "{}", done.text);
    let w = h.mock.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0, "POST");
    assert_eq!(
        w[0].1,
        "/v1/connector/consoles/console-a/network/integration/v1/sites/site-a1/firewall/policies"
    );
    let body: Value = serde_json::from_str(&w[0].2).unwrap();
    assert_eq!(body["name"], "bind: 10.99.20.10 -> 10.99.10.12:22,4310");
    assert_eq!(body["action"], json!({"type": "ALLOW", "allowReturnTraffic": true}));
    assert_eq!(body["source"]["zoneId"], "z-a1-ap");
    assert_eq!(body["destination"]["zoneId"], "z-a1-wl");
    assert_eq!(
        body["destination"]["trafficFilter"]["portFilter"]["items"],
        json!([{"type": "PORT_NUMBER", "value": 22}, {"type": "PORT_NUMBER", "value": 4310}])
    );
    {
        let s = h.mock.state.lock().unwrap();
        assert_eq!(s.consoles[0].sites[0].policies.len(), 4);
        assert_eq!(s.consoles[0].sites[1].policies.len(), 3, "the other site is untouched");
        assert_eq!(
            s.consoles[1].sites[0].policies.len(),
            3,
            "the other console is untouched"
        );
    }
    // The same name again is refused.
    let again = call(&a, "unifi_firewall_binding_add", with(args, json!({"confirm": true}))).await;
    assert!(
        again.is_error && again.text.contains("already exists"),
        "{}",
        again.text
    );
    assert_eq!(h.mock.writes().len(), 1);
}

#[tokio::test]
async fn binding_add_validates_addresses_ports_and_labels() {
    let h = start(Opts::writes()).await;
    let a = as_user(&h, ADMIN).await;
    let base = |extra: Value| {
        with(
            with(
                t(A, A1),
                json!({"client_ip": "10.99.20.10", "server_ip": "10.99.10.12", "ports": [22], "confirm": true}),
            ),
            extra,
        )
    };
    for (why, args) in [
        ("public address", base(json!({"server_ip": "8.8.8.8"}))),
        ("not an ip", base(json!({"client_ip": "nope"}))),
        ("same address", base(json!({"server_ip": "10.99.20.10"}))),
        ("same zone", base(json!({"server_ip": "10.99.20.99"}))),
        ("no network", base(json!({"server_ip": "10.99.99.1"}))),
        ("zero port", base(json!({"ports": [0]}))),
        ("no ports", base(json!({"ports": []}))),
        ("too many ports", base(json!({"ports": (1..=17).collect::<Vec<u16>>()}))),
        ("bad label", base(json!({"label": "x\"; drop"}))),
        ("long label", base(json!({"label": "a".repeat(81)}))),
    ] {
        let r = call(&a, "unifi_firewall_binding_add", args).await;
        assert!(r.is_error, "{why}: {}", r.text);
    }
    assert!(h.mock.writes().is_empty());
}

#[tokio::test]
async fn binding_remove_only_ever_touches_bind_policies() {
    let h = start(Opts::writes()).await;
    let a = as_user(&h, ADMIN).await;
    // A user policy that is not a binding cannot be removed, by label or by its full name.
    for label in [
        "A1 blocked from Gateway admin",
        "bind: A1 blocked from Gateway admin",
        "Allow Return Traffic",
    ] {
        let r = call(
            &a,
            "unifi_firewall_binding_remove",
            with(t(A, A1), json!({"label": label, "confirm": true})),
        )
        .await;
        assert!(r.is_error && r.text.contains("No binding named"), "{label}: {}", r.text);
    }
    assert!(h.mock.writes().is_empty());
    // The binding itself: with and without the prefix; dry run first.
    let name = "10.99.20.10 -> 10.99.10.11:4310";
    let dry = call(
        &a,
        "unifi_firewall_binding_remove",
        with(t(A, A1), json!({"label": name, "dry_run": true})),
    )
    .await;
    assert!(!dry.is_error, "{}", dry.text);
    assert_eq!(dry.structured["plan"]["removes"][0]["id"], "p-a1-bind");
    assert!(h.mock.writes().is_empty());
    let r = call(
        &a,
        "unifi_firewall_binding_remove",
        with(t(A, A1), json!({"label": format!("bind: {name}"), "confirm": true})),
    )
    .await;
    assert!(!r.is_error, "{}", r.text);
    let w = h.mock.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0, "DELETE");
    assert!(
        w[0].1
            .ends_with("/console-a/network/integration/v1/sites/site-a1/firewall/policies/p-a1-bind"),
        "{}",
        w[0].1
    );
    {
        let s = h.mock.state.lock().unwrap();
        let names: Vec<String> = s.consoles[0].sites[0]
            .policies
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names.len(), 2);
        assert!(
            names.iter().any(|n| n == "A1 blocked from Gateway admin"),
            "non-binding policies remain"
        );
        assert_eq!(s.consoles[0].sites[1].policies.len(), 3);
    }
    // The same binding name on another site is not removed by naming this site.
    let r = call(
        &a,
        "unifi_firewall_binding_remove",
        with(t(A, A1), json!({"label": name, "confirm": true})),
    )
    .await;
    assert!(r.is_error);
    assert_eq!(h.mock.writes().len(), 1);
    let audit = h.audit_lines();
    assert!(audit.iter().any(|l| l["tool"] == "unifi_firewall_binding_remove"
        && l["event"] == "ok"
        && l["detail"]["site_id"] == A1
        && l["detail"]["email"] == ADMIN));
}

// ---- rate limits -------------------------------------------------------------------------------

#[tokio::test]
async fn write_calls_are_rate_limited_per_caller() {
    let h = start(Opts::writes().env("RATE_LIMIT_WRITE_PER_MIN", "2")).await;
    let w = as_user(&h, WRITER).await;
    let call_once = || {
        call(
            &w,
            "unifi_restart_device",
            with(t(A, A1), json!({"mac": "02:00:41:31:00:01", "confirm": true})),
        )
    };
    assert!(!call_once().await.is_error);
    assert!(!call_once().await.is_error);
    let third = call_once().await;
    assert!(
        third.is_error && third.text.contains("rate limit") && third.text.contains("write calls per minute"),
        "{}",
        third.text
    );
    assert_eq!(h.mock.writes().len(), 2);
    // Reads by the same caller are not blocked by the write limit.
    assert!(!call(&w, "unifi_list_hosts", json!({})).await.is_error);
}

#[tokio::test]
async fn all_calls_are_rate_limited_per_caller() {
    let h = start(Opts::default().env("RATE_LIMIT_USER_PER_MIN", "3")).await;
    let r = as_user(&h, READER).await;
    for _ in 0..3 {
        assert!(!call(&r, "unifi_list_hosts", json!({})).await.is_error);
    }
    let blocked = call(&r, "unifi_list_hosts", json!({})).await;
    assert!(
        blocked.is_error && blocked.text.contains("rate limit"),
        "{}",
        blocked.text
    );
    // Another caller has a window of their own.
    let other = as_user(&h, ADMIN).await;
    assert!(!call(&other, "unifi_list_hosts", json!({})).await.is_error);
}

#[tokio::test]
async fn a_short_429_is_retried_and_a_persistent_one_reports_retry_after() {
    let h = start(Opts::default()).await;
    let r = as_user(&h, READER).await;
    h.mock.state.lock().unwrap().throttle = 1;
    let ok = call(&r, "unifi_list_firewall_zones", t(A, A1)).await;
    assert!(!ok.is_error, "{}", ok.text);
    h.mock.state.lock().unwrap().throttle = 50;
    let bad = call(&r, "unifi_list_clients", t(B, B1)).await;
    assert!(
        bad.is_error && bad.text.contains("rate limit") && bad.text.contains("Retry after 1 seconds"),
        "{}",
        bad.text
    );
}

#[tokio::test]
async fn each_console_has_its_own_request_window() {
    let h = start(Opts::default().env("UNIFI_CONSOLE_RPM", "3")).await;
    let r = as_user(&h, READER).await;
    // Console A: the site list, clients and stat/sta use all three.
    assert!(!call(&r, "unifi_list_clients", t(A, A1)).await.is_error);
    let a = call(&r, "unifi_list_clients", t(A, A2)).await; // needs a fourth request in the same minute
    assert!(
        a.is_error && a.text.contains("rate limit") && a.text.contains("Retry after"),
        "{}",
        a.text
    );
    // Console B has a window of its own and is unaffected.
    let b = call(&r, "unifi_list_clients", t(B, B1)).await;
    assert!(!b.is_error, "{}", b.text);
}
