//! `history`: housekeeping of the poller's data directory.

use std::path::Path;

use unifi_history::Store;
use unifi_history::store::now_ms;

use crate::common::{Exit, Res};

pub fn run(dir: &Path, action: &str, retain_days: u32) -> Res {
    let s = Store::new(dir);
    let now = now_ms();
    match action {
        "stats" => {
            let days = s.days();
            let bytes: u64 = days
                .iter()
                .filter_map(|(d, gz)| {
                    std::fs::metadata(dir.join(format!("history-{d}.jsonl{}", if *gz { ".gz" } else { "" }))).ok()
                })
                .map(|m| m.len())
                .sum();
            println!(
                "{} day file(s), {} compressed, {bytes} bytes in {}",
                days.len(),
                days.iter().filter(|d| d.1).count(),
                dir.display()
            );
            Ok(())
        }
        "compact" => {
            let n = s.compact(now)?;
            println!("compacted {n} day file(s)");
            Ok(())
        }
        "prune" => {
            let n = s.prune(retain_days, now)?;
            println!("removed {n} day file(s) older than {retain_days} days");
            Ok(())
        }
        other => Err(Exit::new(
            1,
            format!("unknown history action {other}: use stats, compact or prune"),
        )),
    }
}

/// `healthcheck http://127.0.0.1:4311/healthz`: a plain-HTTP GET with a short
/// timeout, for a container HEALTHCHECK in an image with no shell or curl.
pub async fn healthcheck(url: &str) -> Res {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| Exit::new(2, "healthcheck takes an http:// URL on the local host"))?;
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}")));
    let go = async {
        let mut s = tokio::net::TcpStream::connect(authority)
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 64];
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
            Ok(())
        } else {
            Err(format!("unhealthy: {}", head.lines().next().unwrap_or("")))
        }
    };
    match tokio::time::timeout(std::time::Duration::from_secs(4), go).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(Exit::new(1, e)),
        Err(_) => Err(Exit::new(1, "healthcheck timed out")),
    }
}

/// `token new [tier] [label]`: print a new bearer token (shown once) and the line for the token file.
pub fn token(action: &str, tier: &str, label: &str) -> Res {
    if action != "new" {
        return Err(Exit::new(1, "usage: token new [read|write|admin] [label]"));
    }
    if !["read", "write", "admin"].contains(&tier) {
        return Err(Exit::new(1, "the tier must be read, write or admin"));
    }
    let t = bundu_static_tokens::generate();
    println!("token (shown once, keep it in your client): {t}");
    println!(
        "line for the token file: {} {tier} {label}",
        bundu_static_tokens::hash_token(&t)
    );
    Ok(())
}
