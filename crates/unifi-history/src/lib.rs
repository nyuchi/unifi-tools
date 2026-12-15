//! What the poller records and the dashboard reads.
//!
//! * [`tick`]: one sample of the network (the `history-*.jsonl` line format the
//!   Node poller wrote; old files read unchanged).
//! * [`store`]: the on-disk layout, append, read, gzip compaction and pruning.
//! * [`bucket`]: aggregation into fixed time buckets for the charts.
//! * [`probes`]: TCP reachability probes of watched hosts.
//! * [`threats`]: the pure summary of security events behind the Threats section.

pub mod bucket;
pub mod probes;
pub mod store;
pub mod threats;
pub mod tick;

pub use bucket::{Bucket, RANGES, Range, bucketize};
pub use store::Store;
pub use tick::{ServiceSample, ServiceStatus, Tick, latest_services};

/// MAC normalised for comparison: lower-case hex only.
pub fn norm_mac(mac: &str) -> String {
    mac.to_ascii_lowercase()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect()
}

#[cfg(test)]
mod tests;
