//! The pure summary behind the Threats section: events and a clock in, counts,
//! a per-day series (Asia/Singapore days), grouped rows and the newest events out.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use unifi_client::extras::ThreatEvent;

pub const SG_OFFSET_MS: i64 = 8 * 3_600_000;
pub const DAY_MS: i64 = 86_400_000;
pub const WINDOW_DAYS: u32 = 14;
pub const RECENT: usize = 25;
/// Most serious first. Anything else is counted as `OTHER`.
pub const SEVERITIES: [&str; 4] = ["VERY_HIGH", "HIGH", "MEDIUM", "LOW"];

/// Start (epoch ms) of the Asia/Singapore calendar day containing `t`.
pub fn sg_day_start(t: i64) -> i64 {
    (t + SG_OFFSET_MS).div_euclid(DAY_MS) * DAY_MS - SG_OFFSET_MS
}

pub fn severity_bucket(sev: &str) -> &str {
    if SEVERITIES.contains(&sev) { sev } else { "OTHER" }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatGroup {
    pub event: String,
    pub kind: String,
    pub severity: String,
    pub scope: String,
    pub src: String,
    pub dst: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    pub count: u32,
    pub first: i64,
    pub last: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDay {
    /// `YYYY-MM-DD` in Asia/Singapore.
    pub day: String,
    pub t: i64,
    pub counts: BTreeMap<String, u32>,
    pub total: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Windows {
    pub h24: u32,
    pub d7: u32,
    pub d14: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatSummary {
    pub ok: bool,
    pub generated_at: String,
    pub window_days: u32,
    pub total: u32,
    /// True when the console has no system-log API (older firmware).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unsupported: bool,
    pub windows: Windows,
    pub by_severity: BTreeMap<String, u32>,
    pub by_scope: BTreeMap<String, u32>,
    pub daily: Vec<ThreatDay>,
    pub groups: Vec<ThreatGroup>,
    pub recent: Vec<ThreatEvent>,
}

fn sg_iso(day_start: i64) -> String {
    super::store::day_of(day_start + SG_OFFSET_MS)
}

fn iso(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

pub fn summarize(events: &[ThreatEvent], now: i64, window_days: u32) -> ThreatSummary {
    let since = now - i64::from(window_days) * DAY_MS;
    let in_window: Vec<&ThreatEvent> = events.iter().filter(|e| e.t >= since && e.t <= now + DAY_MS).collect();
    let today = sg_day_start(now);
    let mut daily: Vec<ThreatDay> = (0..window_days)
        .rev()
        .map(|i| {
            let t = today - i64::from(i) * DAY_MS;
            ThreatDay {
                day: sg_iso(t),
                t,
                counts: BTreeMap::new(),
                total: 0,
            }
        })
        .collect();
    let index: HashMap<i64, usize> = daily.iter().enumerate().map(|(i, d)| (d.t, i)).collect();
    let mut by_sev = BTreeMap::new();
    let mut by_scope = BTreeMap::new();
    let mut groups: Vec<ThreatGroup> = Vec::new();
    let mut gidx: HashMap<String, usize> = HashMap::new();
    let (mut h24, mut d7) = (0, 0);
    for e in &in_window {
        let sev = severity_bucket(&e.severity).to_string();
        *by_sev.entry(sev.clone()).or_insert(0) += 1;
        *by_scope.entry(e.scope.clone()).or_insert(0) += 1;
        if e.t >= now - DAY_MS {
            h24 += 1;
        }
        if e.t >= now - 7 * DAY_MS {
            d7 += 1;
        }
        if let Some(&i) = index.get(&sg_day_start(e.t)) {
            *daily[i].counts.entry(sev).or_insert(0) += 1;
            daily[i].total += 1;
        }
        let key = [
            e.event.as_str(),
            &e.severity,
            &e.src.label,
            &e.dst.label,
            e.trigger.as_deref().unwrap_or(""),
        ]
        .join("|");
        match gidx.get(&key) {
            Some(&i) => {
                groups[i].count += 1;
                groups[i].first = groups[i].first.min(e.t);
                groups[i].last = groups[i].last.max(e.t);
            }
            None => {
                gidx.insert(key, groups.len());
                groups.push(ThreatGroup {
                    event: e.event.clone(),
                    kind: e.kind.clone(),
                    severity: e.severity.clone(),
                    scope: e.scope.clone(),
                    src: e.src.label.clone(),
                    dst: e.dst.label.clone(),
                    trigger: e.trigger.clone(),
                    count: 1,
                    first: e.t,
                    last: e.t,
                });
            }
        }
    }
    groups.sort_by_key(|g| std::cmp::Reverse(g.last));
    let mut recent: Vec<ThreatEvent> = in_window.iter().map(|e| (*e).clone()).collect();
    recent.sort_by_key(|e| std::cmp::Reverse(e.t));
    recent.truncate(RECENT);
    ThreatSummary {
        ok: true,
        generated_at: iso(now),
        window_days,
        total: in_window.len() as u32,
        unsupported: false,
        windows: Windows {
            h24,
            d7,
            d14: in_window.len() as u32,
        },
        by_severity: by_sev,
        by_scope,
        daily,
        groups,
        recent,
    }
}

/// The empty state for a console without the system-log API.
pub fn unsupported(now: i64) -> ThreatSummary {
    ThreatSummary {
        unsupported: true,
        ..summarize(&[], now, WINDOW_DAYS)
    }
}
