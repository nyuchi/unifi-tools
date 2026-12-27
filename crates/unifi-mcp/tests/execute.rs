//! `unifi_execute` reads anything and changes nothing; `unifi_change` is the only way to change.

mod common;

use common::*;
use serde_json::{Value, json};
use unifi_mcp::execute::OPS;

const A: &str = "console-a";
const A1: &str = "site-a1";
const FLOWS: &str = "v2/api/site/{site}/traffic-flows";

async fn ask(c: &Client, operation: &str, arguments: Value) -> Res {
    call(
        c,
        "unifi_execute",
        json!({"operation": operation, "arguments": arguments}),
    )
    .await
}

async fn change(c: &Client, operation: &str, arguments: Value) -> Res {
    call(
        c,
        "unifi_change",
        json!({"operation": operation, "arguments": arguments}),
    )
    .await
}

/// Base64 of "-----BEGIN MADE-UP PRIVATE KEY-----", how the console keeps the RADIUS server's certificate.
const ENCODED_KEY: &str = "LS0tLS1CRUdJTiBNQURFLVVQIFBSSVZBVEUgS0VZLS0tLS0=";

/// One console, one site, and a few more paths.
fn one() -> MockState {
    let mut m = MockState::single();
    m.extra = vec![
        (
            "stat/health".into(),
            json!({"meta": {"rc": "ok"}, "data": [{"subsystem": "wan", "status": "ok"}, {"subsystem": "vpn", "status": "unknown"}]}),
        ),
        (
            "stat/device".into(),
            json!({"data": [{"name": "Switch", "system-stats": {"cpu": "4.1"}, "x_authkey": "0123456789abcdef",
                "port_table": [{"name": "Port 1", "poe_power": "3.2"}, {"name": "Port 2"}, {"name": "Port 3", "poe_power": "0"}]}]}),
        ),
        (
            "rest/setting".into(),
            json!({"data": [
                {"key": "mgmt", "x_ssh_username": "admin", "x_ssh_password": "s3cret-ssh", "x_ssh_enabled": true, "auto_upgrade": false},
                {"key": "snmp", "community": "s3cret-snmp", "enabled": true},
                {"key": "country", "code": 702},
                {"key": "radius", "enabled": true, "server_identity": ENCODED_KEY}]}),
        ),
        (
            "stat/event".into(),
            json!({"data": (0..700).map(|i| json!({"n": i, "msg": format!("{i} {}", "x".repeat(150))})).collect::<Vec<_>>()}),
        ),
        (
            "stat/huge".into(),
            json!({"data": [{"name": "one", "blob": "y".repeat(60_000)}]}),
        ),
    ];
    m
}

// ---- finding out what can be asked -------------------------------------------------------

#[tokio::test]
async fn help_lists_every_read_explains_each_and_mentions_changes_only_when_they_are_on() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;
    let r = ask(&c, "help", json!({})).await;
    assert!(!r.is_error, "{}", r.text);
    let listed: Vec<&str> = r.structured["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["operation"].as_str().unwrap())
        .collect();
    let reads: Vec<&str> = OPS.iter().filter(|o| !o.change).map(|o| o.name).collect();
    assert_eq!(listed, reads);
    assert_eq!(r.structured["changes_enabled"], false);
    assert!(r.structured.get("changes").is_none());
    assert!(r.text.len() < 5_000, "short enough to read first: {}", r.text.len());

    for o in &reads {
        let r = ask(&c, "help", json!({"operation": o})).await;
        assert!(!r.is_error, "{o}: {}", r.text);
        assert_eq!(r.structured["arguments"]["type"], "object", "{o}");
    }
    let r = ask(&c, "help", json!({"operation": "read_path"})).await;
    let paths = r.structured["paths"].as_array().unwrap();
    assert!(paths.iter().any(|p| p["path"] == "api/s/{site}/stat/health"));
    for p in paths {
        let p = p["path"].as_str().unwrap();
        unifi_client::raw::ReadPath::parse(p).unwrap_or_else(|e| panic!("help names a path that is refused: {p}: {e}"));
    }
    assert!(ask(&c, "help", json!({"operation": "restart_device"})).await.is_error);
    assert!(h.mock.calls().is_empty(), "help asks UniFi nothing");

    let on = start(Opts::writes()).await;
    let c = as_user(&on, READER).await;
    let r = ask(&c, "help", json!({})).await;
    assert_eq!(r.structured["changes"]["tool"], "unifi_change");
    assert_eq!(r.structured["changes"]["operations"].as_array().unwrap().len(), 10);
    assert!(!ask(&c, "help", json!({"operation": "restart_device"})).await.is_error);
}

#[tokio::test]
async fn mistakes_are_named_not_ignored() {
    let h = start(Opts::default().mock(one())).await;
    let c = as_user(&h, READER).await;
    let r = ask(&c, "list_everything", json!({})).await;
    assert!(
        r.is_error && r.text.contains("no operation") && r.text.contains("read_path"),
        "{}",
        r.text
    );
    let r = ask(&c, "threats", json!({"day": 3})).await;
    assert!(
        r.is_error && r.text.contains("\"day\"") && r.text.contains("days"),
        "{}",
        r.text
    );
    let r = ask(&c, "status", json!({"host_id": A})).await;
    assert!(r.is_error && r.text.contains("no arguments"), "{}", r.text);
    let r = ask(&c, "clients", json!({"limit": "many"})).await;
    assert!(r.is_error && r.text.contains("Arguments for clients"), "{}", r.text);
    // Leaving the arguments out altogether is fine.
    let r = call(&c, "unifi_execute", json!({"operation": "clients"})).await;
    assert_eq!(r.structured["total"], 2, "{}", r.text);
}

#[tokio::test]
async fn a_named_operation_gives_what_its_tool_gave() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;
    let site = json!({"host_id": A, "site_id": A1});
    for (tool, operation, args) in [
        ("unifi_list_hosts", "hosts", json!({})),
        ("unifi_list_sites", "sites", json!({})),
        ("unifi_list_devices", "devices", json!({"limit": 3})),
        ("unifi_list_clients", "clients", site.clone()),
        ("unifi_list_networks", "networks", site.clone()),
        ("unifi_list_firewall_policies", "firewall_policies", site.clone()),
        ("unifi_list_firewall_zones", "firewall_zones", site.clone()),
        ("unifi_list_dhcp", "dhcp", site.clone()),
    ] {
        let (old, new) = (call(&c, tool, args.clone()).await, ask(&c, operation, args).await);
        assert!(!new.is_error, "{operation}: {}", new.text);
        assert_eq!(old.structured, new.structured, "{operation}");
    }
    let r = ask(&c, "status", json!({})).await;
    assert_eq!(r.structured["site_count"], 4);
    // Metrics count the operation, and never the caller's own text.
    ask(&c, "made\"up", json!({})).await;
    let m = h.state.metrics.render();
    assert!(m.contains("tool=\"unifi_execute/dhcp\",outcome=\"ok\""), "{m}");
    assert!(
        m.contains("tool=\"unifi_execute/unknown\"") && !m.contains("made"),
        "{m}"
    );
}

// ---- it cannot change anything -----------------------------------------------------------

#[tokio::test]
async fn execute_never_changes_anything_whoever_asks_and_whatever_the_switch_says() {
    for opts in [Opts::default(), Opts::writes()] {
        let on = opts.writes;
        let h = start(opts).await;
        let c = as_user(&h, ADMIN).await;
        for o in OPS.iter().filter(|o| o.change) {
            let args = json!({"host_id": A, "site_id": A1, "mac": "02:00:41:31:00:01", "port": 4, "client_id": "c-a1-2",
                "authorize": true, "label": "10.99.20.10 -> 10.99.10.11:4310", "client_ip": "10.99.20.10",
                "server_ip": "10.99.10.12", "ports": [22], "address": "203.0.113.9", "confirm": true});
            let r = ask(&c, o.name, args).await;
            assert!(r.is_error && r.text.contains("only reads"), "{}: {}", o.name, r.text);
            assert_eq!(r.text.contains("switched off"), !on, "{}", r.text);
        }
        // The same calls UniFi would act on, asked for as paths.
        let post = json!({"action": "RESTART"});
        for args in [
            json!({"path": "integration/v1/sites/{site}/devices/d-a1-sw/actions", "body": post}),
            json!({"path": "integration/v1/sites/{site}/firewall/policies", "body": {"name": "open"}}),
            json!({"path": "api/s/{site}/cmd/devmgr", "body": {"cmd": "restart", "mac": "02:00:41:31:00:01"}}),
            json!({"path": "api/s/{site}/cmd/devmgr"}),
            json!({"path": "api/s/{site}/rest/wlanconf/w-a1-1", "body": {"enabled": false}}),
            json!({"path": "api/s/{site}/stat/sta", "query": {"_method": "DELETE"}}),
            json!({"path": "api/s/{site}/stat/sta", "query": {"json": "{}"}}),
            json!({"path": "https://203.0.113.9/integration/v1/info"}),
            json!({"path": "integration/v1/../../../../v1/hosts"}),
            json!({"path": "api/s/cabin/stat/sta"}),
        ] {
            let mut a = args.clone();
            a["host_id"] = json!(A);
            a["site_id"] = json!(A1);
            let r = ask(&c, "read_path", a).await;
            assert!(r.is_error, "{args}: {}", r.text);
        }
        // A method cannot even be named.
        let r = ask(
            &c,
            "read_path",
            json!({"path": "api/s/{site}/stat/sta", "method": "DELETE"}),
        )
        .await;
        assert!(r.is_error && r.text.contains("no argument"), "{}", r.text);
        assert!(h.mock.writes().is_empty(), "{:?}", h.mock.writes());
        assert!(h.audit_lines().is_empty());
    }
}

#[tokio::test]
async fn change_keeps_every_gate() {
    let args = |extra: Value| {
        let mut a = json!({"host_id": A, "site_id": A1, "mac": "02:00:41:31:00:01"});
        a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        a
    };
    // Switched off: not listed, and refused all the same when called.
    let off = start(Opts::default()).await;
    let admin = as_user(&off, ADMIN).await;
    let r = change(&admin, "restart_device", args(json!({"confirm": true}))).await;
    assert!(r.is_error && r.text.contains("read-only mode"), "{}", r.text);
    let r = change(&admin, "restart_device", args(json!({"dry_run": true}))).await;
    assert_eq!(r.structured["dry_run"], true, "{}", r.text);
    assert!(off.mock.writes().is_empty());

    let h = start(Opts::writes()).await;
    let r = change(
        &as_user(&h, READER).await,
        "restart_device",
        args(json!({"confirm": true})),
    )
    .await;
    assert!(r.is_error && r.text.contains("unifi:write"), "{}", r.text);
    let writer = as_user(&h, WRITER).await;
    // The tier is said before a missing argument is.
    let r = change(&writer, "firewall_binding_add", json!({})).await;
    assert!(r.is_error && r.text.contains("unifi:admin"), "{}", r.text);
    let r = change(&writer, "restart_device", args(json!({}))).await;
    assert!(r.is_error && r.text.contains("confirm: true"), "{}", r.text);
    let r = change(
        &writer,
        "restart_device",
        json!({"mac": "02:00:41:31:00:01", "confirm": true}),
    )
    .await;
    assert!(r.is_error && r.text.contains("host_id"), "{}", r.text);
    let r = change(&writer, "devices", json!({})).await;
    assert!(r.is_error && r.text.contains("no such change"), "{}", r.text);
    assert!(h.mock.writes().is_empty());

    let r = change(&writer, "restart_device", args(json!({"confirm": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(h.mock.writes().len(), 1);
    assert_eq!(h.audit_lines()[0]["event"], "attempt");
}

// ---- any path ----------------------------------------------------------------------------

#[tokio::test]
async fn read_path_reads_any_path_of_the_one_console() {
    let h = start(Opts::default().mock(one())).await;
    let c = as_user(&h, READER).await;
    let r = ask(&c, "read_path", json!({"path": "api/s/{site}/stat/health"})).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(r.structured["total"], 2);
    assert_eq!(r.structured["rows"][0], json!({"subsystem": "wan", "status": "ok"}));
    // A path of the whole console, and one that is no list.
    let r = ask(&c, "read_path", json!({"path": "/proxy/network/integration/v1/info"})).await;
    assert_eq!(r.structured["value"]["applicationVersion"], "10.6.106", "{}", r.text);
    // UniFi's own paging is passed through, and what is missing is said.
    let r = ask(
        &c,
        "read_path",
        json!({"path": "integration/v1/sites/{site}/clients", "query": {"limit": 1}}),
    )
    .await;
    assert_eq!(r.structured["rows"].as_array().unwrap().len(), 1);
    assert!(
        r.structured["notes"][0].as_str().unwrap().contains("1 of 2 rows"),
        "{}",
        r.text
    );
    let r = ask(&c, "read_path", json!({"path": "api/s/{site}/stat/nothing"})).await;
    assert!(
        r.is_error && r.text.contains("404") && r.text.contains("read_path"),
        "{}",
        r.text
    );
    assert!(h.mock.calls().iter().all(|(m, _, _)| m == "GET"));
}

#[tokio::test]
async fn several_consoles_still_have_to_be_told_apart() {
    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;
    for path in ["integration/v1/info", "api/s/{site}/stat/sta"] {
        let r = ask(&c, "read_path", json!({"path": path})).await;
        assert!(r.is_error && r.text.contains("Several consoles"), "{path}: {}", r.text);
    }
    let r = ask(
        &c,
        "read_path",
        json!({"path": "api/s/{site}/stat/sta", "host_id": "console-b", "site_id": "site-b2"}),
    )
    .await;
    assert_eq!(r.structured["rows"][0]["network"], "B2_Apps", "{}", r.text);
}

#[tokio::test]
async fn keys_and_passwords_never_leave() {
    let h = start(Opts::default().mock(one())).await;
    let c = as_user(&h, READER).await;
    for (path, field, secret) in [
        ("rest/wlanconf", "x_passphrase", mock_unifi::PASSPHRASE),
        ("rest/setting", "x_ssh_password", "s3cret-ssh"),
        ("rest/setting", "community", "s3cret-snmp"),
        ("rest/setting", "server_identity", ENCODED_KEY),
        ("stat/device", "x_authkey", "0123456789abcdef"),
    ] {
        let path = format!("api/s/{{site}}/{path}");
        // Not whole, not by naming the field, and not by asking which row holds it.
        for args in [
            json!({"path": path}),
            json!({"path": path, "fields": [field, "name", "key"]}),
            json!({"path": path, "find": &secret[..6]}),
        ] {
            let r = ask(&c, "read_path", args.clone()).await;
            assert!(!r.is_error, "{args}: {}", r.text);
            let all = format!("{} {}", r.text, r.structured);
            assert!(!all.contains(secret) && !all.contains(KEY), "{args}: {all}");
            assert!(
                r.structured["hidden_fields"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(field)),
                "{args}: {all}"
            );
            if args.get("find").is_some() {
                assert_eq!(r.structured["total"], 0, "a search must not confirm a secret: {all}");
            }
        }
    }
    let r = ask(&c, "read_path", json!({"path": "api/s/{site}/rest/setting"})).await;
    assert_eq!(r.structured["rows"][0]["x_ssh_enabled"], true, "a switch is no secret");
    assert_eq!(r.structured["rows"][2]["code"], 702);
}

#[tokio::test]
async fn a_key_typed_into_a_name_or_a_note_does_not_leave_by_the_other_operations_or_the_panels() {
    let mut m = MockState::single();
    let site = &mut m.consoles[0].sites[0];
    site.policies[1]["description"] = json!(format!("key {ENCODED_KEY}"));
    site.devices[0]["name"] = json!(ENCODED_KEY);
    site.clients[0]["name"] = json!(ENCODED_KEY);
    site.legacy_portforward[0]["name"] = json!(ENCODED_KEY);
    site.legacy_user[0]["name"] = json!(ENCODED_KEY);
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;
    let mut hidden = 0;
    for (tool, args) in [
        ("unifi_list_firewall_policies", json!({})),
        ("unifi_list_devices", json!({})),
        ("unifi_list_clients", json!({})),
        ("unifi_list_networks", json!({})),
        ("unifi_list_dhcp", json!({})),
        ("unifi_show_panel", json!({"panel": "devices"})),
        ("unifi_show_panel", json!({"panel": "clients"})),
    ] {
        let r = c
            .call_tool(rmcp::model::CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone()))
            .await
            .unwrap();
        // Everything that is sent, the drawing included.
        let all = serde_json::to_string(&r).unwrap();
        assert!(!all.contains(ENCODED_KEY), "{tool} {args}: {all}");
        hidden += usize::from(all.contains("[hidden]"));
    }
    assert_eq!(hidden, 7, "each had one to hide");
}

#[tokio::test]
async fn fields_and_find_narrow_and_long_answers_are_cut_not_dumped() {
    let h = start(Opts::default().mock(one())).await;
    let c = as_user(&h, READER).await;
    let r = ask(
        &c,
        "read_path",
        json!({"path": "api/s/{site}/stat/device", "fields": ["name", "system-stats.cpu", "port_table.poe_power"]}),
    )
    .await;
    assert_eq!(
        r.structured["rows"],
        json!([{"name": "Switch", "system-stats.cpu": "4.1", "port_table.poe_power": ["3.2", "0"]}]),
        "{}",
        r.text
    );
    let r = ask(
        &c,
        "read_path",
        json!({"path": "api/s/{site}/stat/health", "find": "VPN"}),
    )
    .await;
    assert_eq!(
        (&r.structured["total"], &r.structured["rows"][0]["subsystem"]),
        (&json!(1), &json!("vpn"))
    );
    let r = ask(
        &c,
        "read_path",
        json!({"path": "api/s/{site}/stat/health", "fields": ["nope"]}),
    )
    .await;
    assert!(r.is_error && r.text.contains("subsystem"), "{}", r.text);

    // Page by page, every row once.
    let (mut seen, mut offset) = (vec![], json!(0));
    while !offset.is_null() {
        let r = ask(
            &c,
            "read_path",
            json!({"path": "api/s/{site}/stat/event", "limit": 500, "offset": offset}),
        )
        .await;
        assert!(!r.is_error, "{}", r.text);
        assert!(
            r.structured.to_string().len() < 45_000,
            "{}",
            r.structured.to_string().len()
        );
        seen.extend(
            r.structured["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["n"].as_u64().unwrap()),
        );
        offset = r.structured["next_offset"].clone();
    }
    assert_eq!(seen, (0..700).collect::<Vec<u64>>());

    // One row too long to send: say which fields there are.
    let r = ask(&c, "read_path", json!({"path": "api/s/{site}/stat/huge"})).await;
    assert!(
        r.is_error && r.text.contains("too large") && r.text.contains("blob"),
        "{}",
        r.text
    );
}

#[tokio::test]
async fn a_search_is_sent_with_what_unifi_insists_on() {
    let now = unix() * 1000;
    let mut m = one();
    m.site_mut(A, A1).traffic_flows = Some(vec![
        json!({"id": "f1", "time": now - 1000, "action": "blocked", "source": {"ip": "192.0.2.7"}}),
        json!({"id": "f2", "time": now - 3 * 86_400_000, "action": "allowed", "source": {"ip": "192.0.2.8"}}),
    ]);
    let h = start(Opts::default().mock(m)).await;
    let c = as_user(&h, READER).await;
    let r = ask(&c, "read_path", json!({"path": FLOWS})).await;
    assert_eq!(r.structured["total"], 1, "the last day by default: {}", r.text);
    let r = ask(
        &c,
        "read_path",
        json!({"path": FLOWS, "body": {"timestampFrom": now - 7 * 86_400_000, "pageSize": 1}, "fields": ["id", "source.ip"]}),
    )
    .await;
    assert_eq!(
        r.structured["rows"],
        json!([{"id": "f1", "source.ip": "192.0.2.7"}]),
        "{}",
        r.text
    );
    assert!(
        r.structured["notes"][0].as_str().unwrap().contains("pageNumber"),
        "{}",
        r.text
    );
    let sent = h.mock.writes();
    assert!(
        sent.iter()
            .all(|(m, p, _)| m == "POST" && p.ends_with("/traffic-flows"))
    );
}

#[tokio::test]
async fn read_path_is_rate_limited_like_every_read() {
    let h = start(Opts::default().mock(one()).env("RATE_LIMIT_USER_PER_MIN", "2")).await;
    let c = as_user(&h, READER).await;
    let args = json!({"path": "api/s/{site}/stat/health"});
    assert!(!ask(&c, "read_path", args.clone()).await.is_error);
    assert!(!ask(&c, "help", json!({})).await.is_error);
    let r = ask(&c, "read_path", args).await;
    assert!(r.is_error && r.text.contains("rate limit"), "{}", r.text);
}

// ---- the allow list ----------------------------------------------------------------------

fn allow(address: &str, extra: Value) -> Value {
    let mut a = json!({"host_id": A, "site_id": A1, "address": address});
    a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    a
}

/// The audit file, once it holds `n` lines: the last one can land just after the reply.
async fn audited(h: &Harness, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        if h.audit_lines().len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    h.audit_lines()
}

fn section(h: &Harness, console: usize, site: usize) -> Value {
    h.mock.state.lock().unwrap().consoles[console].sites[site]
        .ips_suppression
        .clone()
        .unwrap()
}

#[tokio::test]
async fn the_allow_list_is_previewed_changed_read_back_and_undone() {
    let h = start(Opts::writes()).await;
    let c = as_user(&h, ADMIN).await;
    let (before, others) = (section(&h, 0, 0), (section(&h, 0, 1), section(&h, 1, 0)));

    let r = change(&c, "allow_list_add", allow("203.0.113.9", json!({"dry_run": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    let entry = json!({"mode": "ip", "value": "203.0.113.9", "direction": "both"});
    assert_eq!(r.structured["dry_run"], true);
    assert_eq!(r.structured["plan"]["entry"], json!([entry]));
    assert_eq!(r.structured["plan"]["list_before"], before["whitelist"]);
    assert_eq!(r.structured["plan"]["list_after"].as_array().unwrap().len(), 3);
    assert!(h.mock.writes().is_empty() && h.audit_lines().is_empty());

    let r = change(&c, "allow_list_add", allow("203.0.113.9", json!({"confirm": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(r.structured["dry_run"], false);
    let w = h.mock.writes();
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(
        (w[0].0.as_str(), w[0].1.as_str()),
        (
            "POST",
            "/v1/connector/consoles/console-a/network/api/s/default/set/setting/ips_suppression"
        )
    );
    // The one entry is new; the others, the signatures and an unknown field are as they were.
    let mut want = before.clone();
    want["whitelist"].as_array_mut().unwrap().push(entry.clone());
    assert_eq!(section(&h, 0, 0), want);
    assert_eq!(
        (section(&h, 0, 1), section(&h, 1, 0)),
        others,
        "no other site is touched"
    );
    let lines = audited(&h, 2).await;
    assert_eq!(
        (&lines[0]["event"], &lines[1]["event"]),
        (&json!("attempt"), &json!("ok"))
    );
    assert_eq!(lines[0]["detail"]["address"], "203.0.113.9");
    assert_eq!(lines[1]["detail"]["changed"], json!([entry]));
    // A field that may hold a secret goes back to UniFi whole and is never shown.
    assert!(!format!("{} {}", r.text, r.structured).contains("kept-as-it-is"));

    // Twice is not an entry more.
    let again = change(&c, "allow_list_add", allow("203.0.113.9", json!({"confirm": true}))).await;
    assert!(
        again.is_error && again.text.contains("already on the allow list"),
        "{}",
        again.text
    );
    assert_eq!(h.mock.writes().len(), 1);

    // The undo is in the answer, ready to run.
    let undo = &r.structured["plan"]["undo"];
    let mut args = undo["arguments"].clone();
    args["confirm"] = json!(true);
    let r = change(&c, undo["operation"].as_str().unwrap(), args).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(section(&h, 0, 0), before);
}

#[tokio::test]
async fn only_an_admin_and_only_one_address_can_change_the_allow_list() {
    let h = start(Opts::writes()).await;
    for who in [READER, WRITER] {
        let c = as_user(&h, who).await;
        for op in ["allow_list_add", "allow_list_remove"] {
            let r = change(&c, op, allow("203.0.113.9", json!({"confirm": true}))).await;
            assert!(r.is_error && r.text.contains("unifi:admin"), "{who}: {}", r.text);
        }
    }
    let c = as_user(&h, ADMIN).await;
    for bad in [
        "0.0.0.0/0",
        "0.0.0.0",
        "203.0.113.0/24",
        "::/0",
        "any",
        "255.255.255.255",
        "",
    ] {
        for op in ["allow_list_add", "allow_list_remove"] {
            let r = change(&c, op, allow(bad, json!({"confirm": true}))).await;
            assert!(r.is_error, "{op} {bad}: {}", r.text);
        }
    }
    let r = change(&c, "allow_list_add", allow("203.0.113.9", json!({}))).await;
    assert!(r.is_error && r.text.contains("confirm: true"), "{}", r.text);
    let r = change(&c, "allow_list_add", json!({"address": "203.0.113.9", "confirm": true})).await;
    assert!(r.is_error && r.text.contains("host_id"), "{}", r.text);
    let r = change(&c, "allow_list_remove", allow("192.0.2.3", json!({"confirm": true}))).await;
    assert!(r.is_error && r.text.contains("not on the allow list"), "{}", r.text);
    assert!(h.mock.writes().is_empty(), "{:?}", h.mock.writes());
    // One of the user's own devices: allowed, and the preview says what it means.
    let r = change(&c, "allow_list_add", allow("10.99.20.10", json!({"dry_run": true}))).await;
    assert!(!r.is_error && r.text.contains("everything this device"), "{}", r.text);
}

#[tokio::test]
async fn an_allow_list_change_that_did_not_work_is_never_called_done() {
    use mock_unifi::Settings;
    for (settings, says) in [
        (Settings::Refuses, "may read but not change"),
        (Settings::SaysError, "api.err.Invalid"),
        (Settings::LosesAlerts, "alerts"),
    ] {
        let mut m = MockState::two_by_two();
        m.settings = settings;
        let h = start(Opts::writes().mock(m)).await;
        let c = as_user(&h, ADMIN).await;
        let r = change(&c, "allow_list_add", allow("203.0.113.9", json!({"confirm": true}))).await;
        assert!(r.is_error && r.text.contains(says), "{}", r.text);
        assert_eq!(audited(&h, 2).await[1]["event"], "failed");
        assert_eq!(h.mock.writes().len(), 1, "one try, no repair on its own");
    }
    let mut m = MockState::two_by_two();
    m.site_mut(A, A1).ips_suppression = None;
    let h = start(Opts::writes().mock(m)).await;
    let c = as_user(&h, ADMIN).await;
    let r = change(&c, "allow_list_add", allow("203.0.113.9", json!({"confirm": true}))).await;
    assert!(
        r.is_error && r.text.contains("does not show an allow list"),
        "{}",
        r.text
    );
    assert!(h.mock.writes().is_empty());
}

#[tokio::test]
async fn allow_list_changes_at_the_same_moment_keep_each_other() {
    let h = start(Opts::writes()).await;
    let c = as_user(&h, ADMIN).await;
    let add = |a: &'static str| change(&c, "allow_list_add", allow(a, json!({"confirm": true})));
    let (x, y, z) = tokio::join!(add("203.0.113.1"), add("203.0.113.2"), add("203.0.113.3"));
    for r in [x, y, z] {
        assert!(!r.is_error, "{}", r.text);
    }
    assert_eq!(section(&h, 0, 0)["whitelist"].as_array().unwrap().len(), 5);
}

// ---- one device, one signature -----------------------------------------------------------

fn exempt(address: &str, id: u32, extra: Value) -> Value {
    let mut a = json!({"host_id": A, "site_id": A1, "address": address, "signature_id": id,
        "signature": "ET SCAN also made up", "category": "emerging-scan"});
    a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    a
}

#[tokio::test]
async fn one_device_is_exempted_from_one_signature_read_back_and_undone() {
    let h = start(Opts::writes()).await;
    let c = as_user(&h, ADMIN).await;
    let (before, others) = (section(&h, 0, 0), (section(&h, 0, 1), section(&h, 1, 0)));
    let args = |extra| exempt("10.99.20.10", 2_100_500, extra);

    let r = change(&c, "signature_allow_add", args(json!({"dry_run": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    let entry = json!({"id": 2_100_500, "gid": 1, "type": "track", "category": "emerging-scan",
        "signature": "ET SCAN also made up",
        "tracking": [{"mode": "ip", "value": "10.99.20.10", "direction": "src"}]});
    assert_eq!(r.structured["plan"]["signature_before"], Value::Null);
    assert_eq!(r.structured["plan"]["signature_after"], entry);
    assert!(h.mock.writes().is_empty() && h.audit_lines().is_empty());

    let r = change(&c, "signature_allow_add", args(json!({"confirm": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    let mut want = before.clone();
    want["alerts"].as_array_mut().unwrap().push(entry);
    assert_eq!(section(&h, 0, 0), want, "the allow list and the other signature stay");
    assert_eq!((section(&h, 0, 1), section(&h, 1, 0)), others);
    let lines = audited(&h, 2).await;
    assert_eq!(
        (&lines[0]["event"], &lines[1]["event"]),
        (&json!("attempt"), &json!("ok"))
    );
    assert_eq!(lines[0]["detail"]["signature_id"], 2_100_500);

    // The undo is in the answer, and so is the undo of the undo.
    let mut undo = r.structured["plan"]["undo"].clone();
    for want in [&before, &want, &before] {
        let mut a = undo["arguments"].clone();
        a["confirm"] = json!(true);
        let r = change(&c, undo["operation"].as_str().unwrap(), a).await;
        assert!(!r.is_error, "{}", r.text);
        assert_eq!(&section(&h, 0, 0), want);
        undo = r.structured["plan"]["undo"].clone();
    }
}

#[tokio::test]
async fn only_an_admin_can_exempt_and_never_everybody() {
    let h = start(Opts::writes()).await;
    for who in [READER, WRITER] {
        let c = as_user(&h, who).await;
        let r = change(
            &c,
            "signature_allow_add",
            exempt("10.99.20.10", 5, json!({"confirm": true})),
        )
        .await;
        assert!(r.is_error && r.text.contains("unifi:admin"), "{who}: {}", r.text);
    }
    let c = as_user(&h, ADMIN).await;
    for (why, a) in [
        ("a range", exempt("10.99.20.0/24", 5, json!({"confirm": true}))),
        ("everybody", exempt("0.0.0.0", 5, json!({"confirm": true}))),
        ("no signature", exempt("10.99.20.10", 0, json!({"confirm": true}))),
        (
            "an odd category",
            exempt("10.99.20.10", 5, json!({"confirm": true, "category": "A B"})),
        ),
        (
            "an odd side",
            exempt("10.99.20.10", 5, json!({"confirm": true, "side": "any"})),
        ),
        ("no confirm", exempt("10.99.20.10", 5, json!({}))),
        (
            "allowed for everybody already",
            exempt("10.99.20.10", 2_100_498, json!({"confirm": true})),
        ),
    ] {
        let r = change(&c, "signature_allow_add", a).await;
        assert!(r.is_error, "{why}: {}", r.text);
    }
    assert!(h.mock.writes().is_empty(), "{:?}", h.mock.writes());
}

#[tokio::test]
async fn an_exemption_that_did_not_work_is_never_called_done() {
    use mock_unifi::Settings;
    for (settings, says) in [
        (Settings::Refuses, "may read but not change"),
        (Settings::SaysError, "api.err.Invalid"),
        (Settings::LosesAlerts, "the allowed signatures"),
    ] {
        let mut m = MockState::two_by_two();
        m.settings = settings;
        let h = start(Opts::writes().mock(m)).await;
        let c = as_user(&h, ADMIN).await;
        let a = exempt("10.99.20.10", 5, json!({"confirm": true}));
        let r = change(&c, "signature_allow_add", a).await;
        assert!(r.is_error && r.text.contains(says), "{}", r.text);
        assert_eq!(audited(&h, 2).await[1]["event"], "failed");
    }
}

#[tokio::test]
async fn an_exemption_and_an_allow_list_change_at_the_same_moment_keep_each_other() {
    let h = start(Opts::writes()).await;
    let c = as_user(&h, ADMIN).await;
    let (x, y) = tokio::join!(
        change(&c, "allow_list_add", allow("203.0.113.1", json!({"confirm": true}))),
        change(
            &c,
            "signature_allow_add",
            exempt("10.99.20.10", 5, json!({"confirm": true}))
        ),
    );
    assert!(!x.is_error && !y.is_error, "{} {}", x.text, y.text);
    let s = section(&h, 0, 0);
    assert_eq!(s["whitelist"].as_array().unwrap().len(), 3);
    assert_eq!(s["alerts"].as_array().unwrap().len(), 2);
}

// ---- one device, one zone ------------------------------------------------------------------

#[tokio::test]
async fn one_device_is_let_into_one_zone_and_the_undo_takes_it_back() {
    let h = start(Opts::writes()).await;
    let c = as_user(&h, ADMIN).await;
    let args = |extra: Value| {
        let mut a = json!({"host_id": A, "site_id": A1, "client_ip": "10.99.20.10", "to_zone": "workloads"});
        a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        a
    };
    let r = change(&c, "firewall_zone_access_add", args(json!({"dry_run": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    let plan = &r.structured["plan"];
    assert_eq!(plan["name"], "bind: 10.99.20.10 -> Workloads zone");
    assert_eq!(
        (&plan["from_zone"], &plan["to_zone"], &plan["networks"]),
        (&json!("Apps"), &json!("Workloads"), &json!(["A1_Workloads"]))
    );
    assert!(h.mock.writes().is_empty());

    let r = change(&c, "firewall_zone_access_add", args(json!({"confirm": true}))).await;
    assert!(!r.is_error, "{}", r.text);
    let w = h.mock.writes();
    assert_eq!((w.len(), w[0].0.as_str()), (1, "POST"));
    let body: Value = serde_json::from_str(&w[0].2).unwrap();
    assert_eq!(
        body["destination"],
        json!({"zoneId": "z-a1-wl"}),
        "any address and port"
    );
    assert_eq!(body["ipProtocolScope"], json!({"ipVersion": "IPV4"}), "any protocol");
    assert_eq!(
        body["source"]["trafficFilter"]["ipAddressFilter"]["items"],
        json!([{"type": "IP_ADDRESS", "value": "10.99.20.10"}]),
        "one device only"
    );
    assert_eq!(body["action"], json!({"type": "ALLOW", "allowReturnTraffic": true}));
    let again = change(&c, "firewall_zone_access_add", args(json!({"confirm": true}))).await;
    assert!(
        again.is_error && again.text.contains("already exists"),
        "{}",
        again.text
    );

    let undo = &r.structured["plan"]["undo"];
    let mut a = undo["arguments"].clone();
    a["confirm"] = json!(true);
    let r = change(&c, undo["operation"].as_str().unwrap(), a).await;
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(h.mock.state.lock().unwrap().consoles[0].sites[0].policies.len(), 3);
}

#[tokio::test]
async fn zone_access_is_for_one_private_address_and_one_inner_zone() {
    let h = start(Opts::writes()).await;
    let writer = as_user(&h, WRITER).await;
    let base =
        json!({"host_id": A, "site_id": A1, "client_ip": "10.99.20.10", "to_zone": "Workloads", "confirm": true});
    let r = change(&writer, "firewall_zone_access_add", base.clone()).await;
    assert!(r.is_error && r.text.contains("unifi:admin"), "{}", r.text);
    let c = as_user(&h, ADMIN).await;
    for (key, value) in [
        ("client_ip", "10.99.20.0/24"),
        ("client_ip", "203.0.113.9"),
        ("client_ip", "10.99.99.1"),
        ("to_zone", "Apps"),
        ("to_zone", "gateway"),
        ("to_zone", "External"),
        ("to_zone", "Nowhere"),
        ("to_zone", " "),
        ("label", "x\"; drop"),
    ] {
        let mut a = base.clone();
        a[key] = json!(value);
        let r = change(&c, "firewall_zone_access_add", a).await;
        assert!(r.is_error, "{key} {value}: {}", r.text);
    }
    assert!(h.mock.writes().is_empty(), "{:?}", h.mock.writes());
}
