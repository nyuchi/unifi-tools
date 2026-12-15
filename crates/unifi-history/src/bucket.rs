use std::collections::BTreeMap;

use serde::Serialize;

use crate::tick::Tick;

/// One aggregated time bucket; `None` means no samples in that bucket.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    /// Bucket start, epoch ms.
    pub t: i64,
    /// Ticks in the bucket.
    pub n: u32,
    /// Fraction of ticks with the WAN/API up (0..1).
    pub wan: Option<f64>,
    pub lat: Option<f64>,
    pub lat_max: Option<f64>,
    pub on: Option<f64>,
    pub tot: Option<f64>,
    pub cl: Option<f64>,
    pub wifi: Option<f64>,
    pub wired: Option<f64>,
    /// Average WAN download / upload, bytes per second.
    pub rx: Option<f64>,
    pub tx: Option<f64>,
    pub cpu: Option<f64>,
    /// Normalised MAC to fraction up (0..1).
    pub dev: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub key: &'static str,
    pub hours: u32,
    pub bucket_min: u32,
}

pub const RANGES: [Range; 3] = [
    Range {
        key: "6h",
        hours: 6,
        bucket_min: 5,
    },
    Range {
        key: "24h",
        hours: 24,
        bucket_min: 10,
    },
    Range {
        key: "7d",
        hours: 168,
        bucket_min: 60,
    },
];

impl Range {
    pub fn by_key(key: &str) -> Option<Range> {
        RANGES.iter().copied().find(|r| r.key == key)
    }
}

#[derive(Default, Clone)]
struct Acc {
    n: u32,
    wan_up: u32,
    lat_sum: f64,
    lat_n: u32,
    lat_max: f64,
    on_sum: f64,
    tot_sum: f64,
    dev_n: u32,
    cl_sum: f64,
    cl_n: u32,
    wifi_sum: f64,
    wired_sum: f64,
    rx_sum: f64,
    rx_n: u32,
    tx_sum: f64,
    cpu_sum: f64,
    cpu_n: u32,
    dev: BTreeMap<String, (u32, u32)>,
}

fn avg(sum: f64, n: u32) -> Option<f64> {
    (n > 0).then(|| sum / f64::from(n))
}

pub fn parse_ms(t: &str) -> Option<i64> {
    let d = time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()?;
    Some((d.unix_timestamp_nanos() / 1_000_000) as i64)
}

/// Aggregate `ticks` into a fixed grid of `bucket_min`-minute buckets ending at
/// `now_ms` (rounded up to the next bucket edge).
pub fn bucketize(ticks: &[Tick], hours: u32, bucket_min: u32, now_ms: i64) -> Vec<Bucket> {
    let bucket_ms = i64::from(bucket_min) * 60_000;
    let end = (now_ms + bucket_ms - 1).div_euclid(bucket_ms) * bucket_ms;
    let count = (hours * 60 / bucket_min) as usize;
    let start = end - count as i64 * bucket_ms;
    let mut acc = vec![Acc::default(); count];
    for t in ticks {
        let Some(ms) = parse_ms(&t.t) else { continue };
        let idx = (ms - start).div_euclid(bucket_ms);
        if idx < 0 || idx as usize >= count {
            continue;
        }
        let b = &mut acc[idx as usize];
        b.n += 1;
        if t.wan_ok == Some(true) {
            b.wan_up += 1;
        }
        if let Some(l) = t.latency_ms {
            b.lat_sum += l as f64;
            b.lat_n += 1;
            b.lat_max = b.lat_max.max(l as f64);
        }
        if let (Some(o), Some(tot)) = (t.devices_online, t.devices_total) {
            b.on_sum += f64::from(o);
            b.tot_sum += f64::from(tot);
            b.dev_n += 1;
        }
        if let Some(c) = t.clients {
            b.cl_sum += f64::from(c);
            b.wifi_sum += f64::from(t.wifi.unwrap_or(0));
            b.wired_sum += f64::from(t.wired.unwrap_or(0));
            b.cl_n += 1;
        }
        if let Some(rx) = t.wan_rx {
            b.rx_sum += rx;
            b.tx_sum += t.wan_tx.unwrap_or(0.0);
            b.rx_n += 1;
        }
        if let Some(c) = t.cpu {
            b.cpu_sum += c;
            b.cpu_n += 1;
        }
        for (mac, up) in t.dev.iter().flatten() {
            let cur = b.dev.entry(mac.clone()).or_default();
            cur.0 += u32::from(*up);
            cur.1 += 1;
        }
    }
    acc.into_iter()
        .enumerate()
        .map(|(i, b)| Bucket {
            t: start + i as i64 * bucket_ms,
            n: b.n,
            wan: (b.n > 0).then(|| f64::from(b.wan_up) / f64::from(b.n)),
            lat: avg(b.lat_sum, b.lat_n),
            lat_max: (b.lat_n > 0).then_some(b.lat_max),
            on: avg(b.on_sum, b.dev_n),
            tot: avg(b.tot_sum, b.dev_n),
            cl: avg(b.cl_sum, b.cl_n),
            wifi: avg(b.wifi_sum, b.cl_n),
            wired: avg(b.wired_sum, b.cl_n),
            rx: avg(b.rx_sum, b.rx_n),
            tx: avg(b.tx_sum, b.rx_n),
            cpu: avg(b.cpu_sum, b.cpu_n),
            dev: b
                .dev
                .into_iter()
                .map(|(m, (up, n))| (m, (f64::from(up) / f64::from(n) * 100.0).round() / 100.0))
                .collect(),
        })
        .collect()
}
