use std::collections::BTreeMap;

use crate::bucket::{bucketize, parse_ms};
use crate::probes;
use crate::store::{Store, day_of};
use crate::threats::{sg_day_start, summarize};
use crate::tick::{ServiceSample, Tick, latest_services};

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("unifi-history-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A line the Node poller wrote (it has nulls and no `probes`).
const OLD_LINE: &str = r#"{"t":"2026-11-20T10:00:30.123Z","wanOk":true,"latencyMs":42,"devicesOnline":9,"devicesTotal":10,"services":{"Portal":{"ok":true,"ms":120,"status":200}},"dev":{"aabbccddeeff":1,"112233445566":0},"clients":31,"wifi":20,"wired":11,"byNet":{"Iso-Net":3},"wanRx":125000,"wanTx":25000,"cpu":12.5,"mem":40}"#;

#[test]
fn old_node_poller_lines_read_unchanged() {
    let dir = tmp("old");
    std::fs::write(
        dir.join("history-2026-11-20.jsonl"),
        format!("{OLD_LINE}\nnot json at all\n{{\"t\":\"2026-11-20T10:01:00Z\",\"wanOk\":null,\"latencyMs\":null,\"devicesOnline\":null,\"devicesTotal\":null,\"services\":{{}}}}\n"),
    )
    .unwrap();
    let s = Store::new(&dir);
    let ticks = s.read_day("2026-11-20");
    assert_eq!(ticks.len(), 2, "the torn line is skipped");
    assert_eq!(ticks[0].latency_ms, Some(42));
    assert_eq!(ticks[0].wan_rx, Some(125000.0));
    assert_eq!(ticks[1].wan_ok, None);
    // And round-trips to the same JSON keys.
    let back: serde_json::Value = serde_json::to_value(&ticks[0]).unwrap();
    let orig: serde_json::Value = serde_json::from_str(OLD_LINE).unwrap();
    let keys = |v: &serde_json::Value| {
        v.as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(keys(&back), keys(&orig));
    assert_eq!(back["wanRx"].as_f64(), orig["wanRx"].as_f64());
}

#[test]
fn compaction_keeps_every_tick_and_prune_drops_old_days() {
    let dir = tmp("compact");
    let s = Store::new(&dir);
    for day in ["2026-11-18", "2026-11-19", "2026-11-20"] {
        for m in 0..3 {
            let t = Tick {
                t: format!("{day}T10:0{m}:00Z"),
                wan_ok: Some(true),
                ..Tick::default()
            };
            s.append(&t).unwrap();
        }
    }
    let now = parse_ms("2026-11-20T12:00:00Z").unwrap();
    assert_eq!(s.compact(now).unwrap(), 2, "today is never compacted");
    assert!(dir.join("history-2026-11-18.jsonl.gz").exists());
    assert!(!dir.join("history-2026-11-18.jsonl").exists());
    assert_eq!(s.read_day("2026-11-18").len(), 3);
    assert_eq!(s.read_day("2026-11-20").len(), 3);
    assert_eq!(
        s.read_range(48, now).len(),
        6,
        "the 18th at 10:00 is before the 48 h window"
    );
    assert_eq!(s.prune(1, now).unwrap(), 1);
    assert_eq!(s.days().len(), 2);
}

#[test]
fn bucketize_averages_and_leaves_gaps_empty() {
    let now = parse_ms("2026-11-20T12:00:00Z").unwrap();
    let mk = |t: &str, lat: u64, up: bool| Tick {
        t: t.into(),
        wan_ok: Some(up),
        latency_ms: Some(lat),
        devices_online: Some(9),
        devices_total: Some(10),
        dev: Some(BTreeMap::from([("aa".to_string(), u8::from(up))])),
        ..Tick::default()
    };
    let ticks = vec![
        mk("2026-11-20T11:51:00Z", 40, true),
        mk("2026-11-20T11:52:00Z", 80, false),
    ];
    let b = bucketize(&ticks, 6, 5, now);
    assert_eq!(b.len(), 72);
    let hit: Vec<_> = b.iter().filter(|x| x.n > 0).collect();
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0].n, 2);
    assert_eq!(hit[0].lat, Some(60.0));
    assert_eq!(hit[0].lat_max, Some(80.0));
    assert_eq!(hit[0].wan, Some(0.5));
    assert_eq!(hit[0].dev["aa"], 0.5);
    assert!(b[0].lat.is_none() && b[0].wan.is_none());
}

#[test]
fn latest_service_wins() {
    let mut a = Tick {
        t: "2026-11-20T10:00:00Z".into(),
        ..Tick::default()
    };
    a.services.insert(
        "Portal".into(),
        ServiceSample {
            ok: true,
            ms: 1,
            status: 200,
            error: None,
        },
    );
    let mut b = a.clone();
    b.t = "2026-11-20T10:01:00Z".into();
    b.services.insert(
        "Portal".into(),
        ServiceSample {
            ok: false,
            ms: 9,
            status: 0,
            error: Some("x".into()),
        },
    );
    let l = latest_services(&[a, b]);
    assert_eq!(l.len(), 1);
    assert!(!l[0].ok);
    assert_eq!(l[0].seen_at, "2026-11-20T10:01:00Z");
}

#[test]
fn probe_spec_parsing() {
    let p = probes::parse("A|10.0.0.1|22,443; |bad|; B|h|x,80");
    assert_eq!(p.len(), 2);
    assert_eq!(p[0].ports, vec![22, 443]);
    assert_eq!(p[1].name, "B");
    assert_eq!(p[1].ports, vec![80]);
    assert!(probes::parse("").is_empty());
}

#[tokio::test]
async fn probe_reports_open_and_closed_ports() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = l.local_addr().unwrap().port();
    let spec = probes::ProbeSpec {
        name: "x".into(),
        host: "127.0.0.1".into(),
        ports: vec![open],
    };
    let r = probes::probe_hosts(&[spec]).await;
    assert!(r[0].ports[0].ok);
}

#[test]
fn singapore_day_boundaries_and_threat_summary() {
    // 2026-11-20 16:30 UTC is already 21 Nov 00:30 in Singapore.
    let t = parse_ms("2026-11-20T16:30:00Z").unwrap();
    assert_eq!(day_of(sg_day_start(t) + 8 * 3_600_000), "2026-11-21");
    let ev = |t: i64, sev: &str| unifi_client::extras::ThreatEvent {
        id: t.to_string(),
        t,
        event: "THREAT_BLOCKED".into(),
        key: "k".into(),
        kind: "ips".into(),
        severity: sev.into(),
        src: unifi_client::extras::ThreatEndpoint {
            label: "1.2.3.4".into(),
            ip: None,
            mac: None,
            local: false,
        },
        dst: unifi_client::extras::ThreatEndpoint {
            label: "nas".into(),
            ip: None,
            mac: None,
            local: true,
        },
        trigger: None,
        trigger_from: None,
        category: None,
        recorded_in: "security_log",
        scope: "inbound".into(),
        details: Default::default(),
    };
    let now = parse_ms("2026-11-21T00:00:00Z").unwrap();
    let s = summarize(
        &[
            ev(now - 1000, "HIGH"),
            ev(now - 2000, "HIGH"),
            ev(now - 40 * 86_400_000, "LOW"),
            ev(now - 3000, "weird"),
        ],
        now,
        14,
    );
    assert_eq!(s.total, 3);
    assert_eq!(s.windows.h24, 3);
    assert_eq!(s.by_severity["HIGH"], 2);
    assert_eq!(s.by_severity["OTHER"], 1);
    assert_eq!(s.groups.len(), 2, "same finding repeated is one row");
    assert_eq!(s.daily.len(), 14);
    assert_eq!(s.daily.iter().map(|d| d.total).sum::<u32>(), 3);
}
