//! Small in-process counters, rendered as Prometheus text on a listener of
//! their own (`METRICS_LISTEN_ADDR`) so the public route never exposes them.

use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct Metrics {
    counters: Mutex<BTreeMap<String, u64>>,
}

fn label(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '-' | '.'))
        .collect()
}

impl Metrics {
    fn inc(&self, key: String) {
        *self
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert(0) += 1;
    }

    pub fn http_request(&self, route: &str, status: u16) {
        self.inc(format!(
            "unifi_mcp_http_requests_total{{route=\"{}\",status=\"{status}\"}}",
            label(route)
        ));
    }

    pub fn tool_call(&self, tool: &str, outcome: &str) {
        self.inc(format!(
            "unifi_mcp_tool_calls_total{{tool=\"{}\",outcome=\"{}\"}}",
            label(tool),
            label(outcome)
        ));
    }

    pub fn auth_failure(&self, reason: &str) {
        self.inc(format!("unifi_mcp_auth_failures_total{{reason=\"{}\"}}", label(reason)));
    }

    pub fn upstream(&self, status: &str) {
        self.inc(format!(
            "unifi_mcp_upstream_requests_total{{result=\"{}\"}}",
            label(status)
        ));
    }

    pub fn render(&self) -> String {
        let map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        for (k, v) in map.iter() {
            out.push_str(&format!("{k} {v}\n"));
        }
        out
    }
}
