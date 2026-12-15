//! Fuzz-style checks: every parser that touches API data, configuration or a
//! token file is fed non-ASCII, empty, very long and malformed input and must
//! not panic. (A panic in a handler is also caught per request, but a parser
//! must not rely on that.)

use serde_json::{Value, json};

fn nasty() -> Vec<String> {
    let long = "a".repeat(200_000);
    let mut v: Vec<String> = [
        "",
        " ",
        "\t\n",
        "\0",
        "é",
        "ｆｃ00::1",
        "fcé:",
        "fc",
        "f",
        "[",
        "]",
        "[]",
        "::",
        ":::",
        "::ffff:",
        "999.999.999.999",
        "1.2.3",
        "1.2.3.4.5",
        "\u{202e}fc00::1",
        "\u{1F600}",
        "a=b",
        "=",
        "==",
        "a=",
        "=a",
        ",",
        ",,",
        "|",
        "||",
        ";",
        ";;",
        "Name|",
        "|x",
        "x|y|",
        "1,2,x",
        "99999999999999999999",
        "-1",
        "0x10",
        "http://",
        "https://",
        "http://[::1",
        "http://é",
        "https://user@",
        "%",
        "%zz",
        "💥💥💥",
        "{\"a\":",
        "[1,2",
        "null",
        "true",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.push(long.clone());
    v.push(format!("{long}{long}"));
    v.push("é".repeat(100_000));
    v
}

#[test]
fn text_parsers_never_panic() {
    for s in nasty() {
        let _ = unifi_client::net::is_private_address(&s);
        let _ = unifi_client::unifi::norm_mac(&s);
        let _ = unifi_client::unifi::enc(&s);
        let _ = unifi_client::config::trim_url(&s, "x");
        let _ = unifi_client::config::is_loopback_host(&s);
        let _ = unifi_client::env::parse_dotenv(&s);
        let _ = unifi_history::probes::parse(&s);
        let _ = unifi_history::bucket::parse_ms(&s);
        let _ = unifi_history::norm_mac(&s);
        let _ = unifi_history::Store::new(std::env::temp_dir()).read_day(&s.chars().take(20).collect::<String>());
        let _ = unifi_poller::parse_services(&s);
        let _ = bundu_static_tokens::TokenStore::parse(&s);
        let _ = bundu_static_tokens::hash_token(&s);
        let _ = unifi_monitoring::Config::parse(&s);
        let _ = unifi_monitoring::settings::parse_pairs(std::slice::from_ref(&s));
        let _ = unifi_monitoring::settings::is_secret_field(&s);
        let _ = unifi_monitoring::bindings::Spec::from_parts(&s, &s, &s, Some(&s), Some(&s));
        let _ = unifi_ops::common::parse_ports(&s);
        let _ = serde_json::from_str::<unifi_history::Tick>(&s);
        let _ = unifi_ops::net::Baseline::load(std::path::Path::new(&s.chars().take(30).collect::<String>()));
    }
}

#[test]
fn json_from_the_api_never_panics() {
    let weird: Vec<Value> = vec![
        Value::Null,
        json!([]),
        json!({}),
        json!({"parameters": null}),
        json!({"parameters": {"SRC_IP": "not an object", "DST_CLIENT": {"id": 5, "ip": ["x"], "hostname": {"a": 1}}}}),
        json!({"parameters": {"SRC_IP": {"id": "fcé:", "name": "é"}, "DST_IP": {"id": "[::1", "name": null}}, "timestamp": "NaN", "severity": 5, "event": [], "key": {}}),
        json!({"timestamp": u64::MAX, "severity": "é".repeat(1000)}),
        json!({"timestamp": -1, "subcategory": 12}),
    ];
    for w in &weird {
        let e = unifi_client::extras::normalize_threat(w);
        let _ = serde_json::to_string(&e).unwrap();
    }
    // Threat summaries over extreme timestamps.
    let evs: Vec<_> = weird.iter().map(unifi_client::extras::normalize_threat).collect();
    for now in [0i64, 1, i64::MAX / 4, 1_700_000_000_000] {
        let _ = unifi_history::threats::summarize(&evs, now, 14);
    }
    // Checks and plans over hostile settings, zones and policies.
    let cfg = unifi_monitoring::Config::parse("{}").unwrap();
    let rows: Vec<Value> = weird.clone();
    let _ = unifi_monitoring::checks::evaluate(&cfg, &rows, &rows, &rows, Ok(rows.clone()));
    let _ = unifi_monitoring::checks::evaluate(&cfg, &rows, &rows, &rows, Err("é".into()));
    let _ = unifi_monitoring::prepare::plan(&cfg, &rows, &rows);
    let _ = unifi_monitoring::bindings::isolation_findings(&rows, "z", "mon: ");
    // Ticks and bucketing over hostile values.
    let t: unifi_history::Tick =
        serde_json::from_value(json!({"t": "é", "wanOk": null, "services": {"é": {"ok": true}}})).unwrap();
    let _ = unifi_history::bucketize(&[t], 6, 5, i64::MAX / 4);
    let _ = unifi_history::bucketize(&[], 168, 60, 0);
}
