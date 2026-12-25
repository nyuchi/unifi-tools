//! The visual panels: what a client that draws them is told, what one that does not still gets,
//! and that names from the network can never become markup.

mod common;

use common::{MockState, Opts, READER, as_user, start, unix};
use mzizi_tokens::Roles;
use rmcp::model::{CallToolRequestParams, ReadResourceRequestParams};
use serde_json::{Value, json};
use unifi_mcp::panels;
use unifi_mcp::unifi::{ClientOut, DeviceOut};

const A: &str = "console-a";
const A1: &str = "site-a1";
const NOW: &str = "2026-01-15T09:30:00Z";

async fn show(c: &common::Client, args: Value) -> Value {
    let mut p = CallToolRequestParams::new("unifi_show_panel");
    if let Value::Object(m) = args {
        p = p.with_arguments(m);
    }
    serde_json::to_value(c.call_tool(p).await.expect("call")).unwrap()
}

fn html(r: &Value) -> &str {
    r["_meta"][panels::META_KEY].as_str().expect("a panel")
}

fn client(name: &str, kind: &str, network: &str) -> ClientOut {
    ClientOut {
        id: "c".into(),
        name: name.into(),
        kind: kind.into(),
        ip: "10.99.20.5".into(),
        mac: "02:00:00:00:00:05".into(),
        connected_at: "2026-01-14T18:05:00Z".into(),
        access: "DEFAULT".into(),
        network: network.into(),
        vlan: None,
    }
}

fn device(name: &str, state: &str) -> DeviceOut {
    DeviceOut {
        host_id: "h".into(),
        name: name.into(),
        model: "U7 Pro".into(),
        mac: "02:00:00:00:00:01".into(),
        ip: "10.99.1.2".into(),
        state: state.into(),
        version: "7.4.1".into(),
        firmware: "upToDate".into(),
        product_line: "network".into(),
        host: "Example".into(),
        network: String::new(),
        vlan: None,
    }
}

// ---- what a client is told --------------------------------------------------------

#[tokio::test]
async fn the_server_declares_the_extension_the_tool_names_the_page_and_the_page_loads_nothing() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;

    let info = serde_json::to_value(c.peer_info().expect("server info")).unwrap();
    assert!(
        info["capabilities"]["extensions"][panels::EXTENSION].is_object(),
        "{info}"
    );
    assert!(info["capabilities"]["resources"].is_object());

    // Only the panel tool draws. A list tool called in the middle of other work must not.
    for tool in c.list_all_tools().await.unwrap() {
        let v = serde_json::to_value(&tool).unwrap();
        if tool.name == "unifi_show_panel" {
            assert_eq!(v["_meta"]["ui"]["resourceUri"], panels::URI);
            assert_eq!(v["_meta"]["ui"]["visibility"], json!(["model", "app"]));
        } else {
            assert!(v["_meta"]["ui"].is_null(), "{} would draw a panel", tool.name);
        }
    }

    let listed = c.list_all_resources().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].uri, panels::URI);

    let page = c
        .read_resource(ReadResourceRequestParams::new(panels::URI))
        .await
        .unwrap();
    let page = serde_json::to_value(page).unwrap();
    let one = &page["contents"][0];
    assert_eq!(one["mimeType"], "text/html;profile=mcp-app");
    assert_eq!(
        one["_meta"]["ui"]["csp"],
        json!({"connectDomains": [], "resourceDomains": []})
    );
    let text = one["text"].as_str().unwrap();
    for outside in [
        "http://",
        "https://",
        "src=",
        "@import",
        "url(",
        "fetch(",
        "localStorage",
    ] {
        assert!(!text.contains(outside), "the page reaches outside: {outside}");
    }
    assert!(text.contains(panels::META_KEY) && text.contains("unifi_show_panel"));
    // Nothing from the network is in the page, which hosts may cache.
    assert!(!text.contains("10.99.") && !text.contains("A1"));

    let missing = c
        .read_resource(ReadResourceRequestParams::new("ui://unifi/other.html"))
        .await;
    assert!(missing.is_err());
}

#[tokio::test]
async fn every_panel_answers_in_words_as_data_and_as_a_drawing() {
    let now = unix() * 1000;
    let mut m = MockState::two_by_two();
    m.site_mut(A, A1).system_log = Some(vec![
        json!({"id": "t1", "timestamp": now - 3_600_000, "event": "THREAT_DETECTED", "key": "THREAT", "subcategory": "SECURITY_INTRUSION_PREVENTION", "severity": "high",
            "parameters": {"SRC_IP": {"id": "198.51.100.7", "name": "198.51.100.7"}, "DST_CLIENT": {"id": "02:00:00:00:00:09", "hostname": "nas", "ip": "10.99.10.9"}, "TRIGGER": {"name": "Test signature"}}}),
    ]);
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;
    let at = |panel: &str| json!({"panel": panel, "host_id": A, "site_id": A1});

    let r = show(&c, at("threats")).await;
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("1 intrusion event in the last 7 days: 1 seen but not blocked."),
        "{text}"
    );
    assert!(
        text.contains("Test signature · Seen, not blocked · High severity · 198.51.100.7 to nas (10.99.10.9)"),
        "{text}"
    );
    assert_eq!(r["structuredContent"]["panel"], "threats");
    assert!(html(&r).contains("Test signature") && html(&r).contains("Seen, not blocked"));

    let r = show(&c, at("clients")).await;
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("2 devices are connected: 2 Wi-Fi.")
    );
    assert!(html(&r).contains("A1-laptop") && html(&r).contains("1 guest"));

    // Devices needs no site, and covers every console.
    let r = show(&c, json!({"panel": "devices"})).await;
    assert_eq!(r["structuredContent"]["summary"], "6 of 8 devices are online.");
    assert!(html(&r).contains("Office"), "several consoles: each device says which");

    // The model and other clients never see the markup outside _meta.
    assert!(!r["content"].to_string().contains("<li") && !r["structuredContent"].to_string().contains("<li"));

    // A site whose log cannot be read is an error, not a quiet panel.
    let r = show(&c, json!({"panel": "threats", "host_id": A, "site_id": "site-a2"})).await;
    assert_eq!(r["isError"], true);
    assert!(r["_meta"][panels::META_KEY].is_null());
    // Two consoles and none named: the choices, as in the list tools.
    let r = show(&c, json!({"panel": "clients"})).await;
    assert_eq!(r["isError"], true);
}

// ---- what a panel says --------------------------------------------------------------

#[test]
fn names_from_the_network_never_become_markup() {
    let evil = "<img src=x onerror=alert(1)>\"'</li><script>alert(2)</script>";
    let mut d = device(evil, "offline");
    d.model = evil.into();
    d.version = evil.into();
    let mut c = client(evil, evil, evil);
    c.ip = evil.into();
    c.connected_at = evil.into();
    let t = json!({"total": 1, "truncated": false, "by_action": {"blocked": 1}, "by_severity": {evil: 1},
        "events": [{"time": evil, "event": evil, "action": "blocked", "severity": evil, "rule": evil, "scope": evil,
            "source": {"name": evil, "ip": evil}, "destination": {"name": evil, "ip": null}}]});
    for p in [
        panels::devices(&[d], NOW),
        panels::clients(&[c], NOW),
        panels::threats(&t, 7, NOW),
    ] {
        let low = p.html.to_lowercase();
        assert!(!low.contains("<img") && !low.contains("<script"), "{}", p.title);
        assert!(!low.contains("=x onerror=alert(1)>"), "{}", p.title);
        assert!(low.contains("&#60;img"), "{}: the name is shown as text", p.title);
    }
}

#[test]
fn odd_answers_never_panic_and_never_read_as_quiet() {
    for v in [
        Value::Null,
        json!([]),
        json!({"events": 3}),
        json!({"total": 2, "events": [null, {"time": "é"}]}),
    ] {
        let p = panels::threats(&v, 1, "é");
        assert!(!p.html.is_empty());
    }
    let p = panels::threats(&json!({"total": 2, "by_action": {"unknown": 2}, "events": []}), 7, NOW);
    assert!(p.summary.contains("2 with no outcome given"), "{}", p.summary);
    // A severity the console words its own way, in another script, is shown and does not panic.
    let p = panels::threats(&json!({"total": 1, "by_severity": {"ÉLEVÉ": 1}, "events": []}), 7, NOW);
    assert!(p.html.contains("severity"));
}

#[test]
fn what_needs_a_look_comes_first() {
    let p = panels::devices(
        &[
            device("Fine", "online"),
            device("Gone", "offline"),
            device("Busy", "updating"),
        ],
        NOW,
    );
    assert_eq!(p.summary, "1 of 3 devices are online.");
    assert_eq!(p.attention, ["Gone: offline", "Busy: updating"]);
    let (gone, fine) = (p.html.find("Gone").unwrap(), p.html.find("Fine").unwrap());
    assert!(gone < fine);

    let e = |action: &str, severity: &str, rule: &str| {
        json!({"time": NOW, "event": "THREAT", "action": action, "severity": severity, "rule": rule, "scope": "inbound",
            "source": {"name": "198.51.100.7", "ip": "198.51.100.7"}, "destination": {"name": "nas", "ip": "10.99.10.9"}})
    };
    let v = json!({"total": 4, "truncated": true, "by_action": {"blocked": 3, "detected": 1}, "by_severity": {"HIGH": 1, "LOW": 3},
        "events": [e("blocked", "LOW", "Scan"), e("blocked", "LOW", "Scan"), e("blocked", "HIGH", "Exploit"), e("detected", "LOW", "Lookup")]});
    let p = panels::threats(&v, 7, NOW);
    assert!(p.summary.starts_with("At least 4 intrusion events"), "{}", p.summary);
    let at = |s: &str| p.html.find(s).unwrap_or_else(|| panic!("{s} missing"));
    assert!(
        at("Lookup") < at("Exploit") && at("Exploit") < at("Scan"),
        "through first, then severity"
    );
    assert_eq!(p.html.matches(">Scan<").count(), 1, "repeats are one row");
    assert!(p.html.contains("2 times, last "));
    assert!(p.html.contains("older events are missing"));
}

#[test]
fn a_crowded_network_is_folded_counted_and_cut() {
    let few = panels::clients(&[client("Phone", "WIRELESS", "Home")], NOW);
    assert!(few.html.contains("<details open"));
    let mut many: Vec<ClientOut> = (0..150)
        .map(|i| client(&format!("Phone {i}"), "WIRELESS", "Home"))
        .collect();
    many.push(client("Lamp", "WIRED", ""));
    let p = panels::clients(&many, NOW);
    assert_eq!(p.summary, "151 devices are connected: 150 Wi-Fi, 1 wired.");
    assert!(
        !p.html.contains("<details open"),
        "folded, so the panel stays short on a phone"
    );
    assert_eq!(p.html.matches("<li").count(), panels::MAX_ROWS);
    assert!(p.html.contains("Showing 100 of 151"));
    // Claude moves results over about 150,000 characters out of a panel's reach.
    assert!(p.html.len() < 90_000, "{}", p.html.len());
    assert_eq!(panels::clients(&[], NOW).summary, "Nothing is connected right now.");
}

#[test]
fn the_page_follows_light_and_dark_and_holds_the_touch_floor() {
    let page = panels::page();
    let roles = Roles::mzizi();
    for (theme, c) in [("light", &roles.light), ("dark", &roles.dark)] {
        let rule = page.split(&format!(":root[data-theme={theme}]")).nth(1).expect(theme);
        let rule = rule.split('}').next().unwrap();
        assert!(rule.contains(&format!("--surface:{};", c.surface)), "{theme}");
        assert!(rule.contains(&format!("--text:{};", c.text_primary)), "{theme}");
    }
    assert!(page.contains("@media (prefers-color-scheme:dark)"));
    assert!(page.contains(&format!("min-height:{}px", Roles::SPACING_TOUCH)));
    assert!(page.contains("name=\"viewport\" content=\"width=device-width"));
}
