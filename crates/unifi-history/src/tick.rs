use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::probes::HostProbe;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceSample {
    pub ok: bool,
    #[serde(default)]
    pub ms: u64,
    #[serde(default)]
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Latest status of one service, plus when it was seen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    pub name: String,
    pub ok: bool,
    pub ms: u64,
    pub status: u16,
    pub seen_at: String,
}

/// One poll. Field names are the ones the Node poller wrote, so every existing
/// `data/history-*.jsonl` line deserialises unchanged. Fields added later are
/// optional and skipped when absent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tick {
    /// RFC 3339 UTC time of the sample.
    pub t: String,
    #[serde(default)]
    pub wan_ok: Option<bool>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub devices_online: Option<u32>,
    #[serde(default)]
    pub devices_total: Option<u32>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wired: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_net: Option<BTreeMap<String, u32>>,
    /// WAN download and upload, bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan_rx: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan_tx: Option<f64>,
    /// Gateway CPU and memory, percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem: Option<f64>,
    /// Normalised MAC to 1 (online) or 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<BTreeMap<String, u8>>,
    /// TCP probes of watched hosts (new in the Rust poller).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<Vec<HostProbe>>,
}

/// Latest status per service across `ticks` (oldest first).
pub fn latest_services(ticks: &[Tick]) -> Vec<ServiceStatus> {
    let mut by: BTreeMap<&str, ServiceStatus> = BTreeMap::new();
    for t in ticks {
        for (name, s) in &t.services {
            by.insert(
                name,
                ServiceStatus {
                    name: name.clone(),
                    ok: s.ok,
                    ms: s.ms,
                    status: s.status,
                    seen_at: t.t.clone(),
                },
            );
        }
    }
    by.into_values().collect()
}
