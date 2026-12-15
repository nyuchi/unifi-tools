//! Audit trail for write tools: one JSON line per event, to the `audit` log
//! target and, when `UNIFI_AUDIT_FILE` is set, appended to that file. When a
//! file is configured and cannot be written, the write is refused: no
//! unaudited writes.

use std::path::PathBuf;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

pub struct Audit {
    file: Option<PathBuf>,
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Audit {
    pub fn new(file: Option<PathBuf>) -> Self {
        Self { file }
    }

    /// Record an event. `Err` only when the audit file is configured and not writable.
    pub async fn record(&self, who: &str, tool: &str, event: &str, detail: &Value) -> Result<(), String> {
        let line = json!({"ts": now_rfc3339(), "who": who, "tool": tool, "event": event, "detail": detail});
        tracing::info!(target: "audit", who, tool, event, detail = %detail, "audit");
        if let Some(p) = &self.file {
            let mut f = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .await
                .map_err(|e| format!("audit file {}: {e}", p.display()))?;
            f.write_all(format!("{line}\n").as_bytes())
                .await
                .map_err(|e| format!("audit file {}: {e}", p.display()))?;
        }
        Ok(())
    }
}
