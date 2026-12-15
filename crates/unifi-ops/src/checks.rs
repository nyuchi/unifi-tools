//! `test-connection` and `connapi`. (The monitoring acceptance checks belong to
//! `unifi-monitoring`.)

use std::time::Instant;

use reqwest::Method;
use serde_json::Value;
use unifi_client::UpErr;

use crate::common::{Ctx, Exit, Res};

fn sv(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

const KEY_HELP: &str = "key rejected: rotate it at unifi.ui.com (Settings > API Keys), replace the key and try again";

/// `test-connection`: three read-only probes of the Site Manager API.
pub async fn test_connection(c: &Ctx) -> Res {
    println!("UniFi Site Manager API — connection test\n");
    println!("  api     : {}", c.unifi.base_url());
    println!("  key     : set (never printed)\n");
    let mut all_ok = true;
    let mut rejected = false;
    let mut report = |name: &str, ms: u128, r: Result<String, UpErr>| match r {
        Ok(text) => println!("  ✓ {name:<8} {text} in {ms}ms"),
        Err(e) => {
            all_ok = false;
            println!("  ✗ {name:<8} {e}");
            match e {
                UpErr::KeyRejected(_) => rejected = true,
                UpErr::NotFound(_) => println!(
                    "    → endpoint missing: the Site Manager API is at https://api.ui.com; check UNIFI_BASE_URL"
                ),
                _ => {}
            }
        }
    };
    let t = Instant::now();
    let r = c.unifi.sites().await.map(|rows| {
        let sample: Vec<String> = rows
            .iter()
            .take(3)
            .map(|s| {
                s.pointer("/meta/name")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string()
            })
            .collect();
        format!(
            "{}{}",
            rows.len(),
            if sample.is_empty() {
                String::new()
            } else {
                format!(" — e.g. {}", sample.join(", "))
            }
        )
    });
    report("sites", t.elapsed().as_millis(), r);
    let t = Instant::now();
    let r = c.unifi.hosts_raw().await.map(|rows| {
        let sample: Vec<String> = rows
            .iter()
            .take(3)
            .map(|h| {
                h.get("id")
                    .and_then(Value::as_str)
                    .map(|i| i.chars().take(8).collect())
                    .unwrap_or("?".into())
            })
            .collect();
        format!(
            "{}{}",
            rows.len(),
            if sample.is_empty() {
                String::new()
            } else {
                format!(" — e.g. {}", sample.join(", "))
            }
        )
    });
    report("hosts", t.elapsed().as_millis(), r);
    let t = Instant::now();
    let r = c.unifi.device_groups().await.map(|groups| {
        let devs: Vec<&Value> = groups
            .iter()
            .flat_map(|g| g.get("devices").and_then(Value::as_array).into_iter().flatten())
            .collect();
        let online = devs.iter().filter(|d| sv(d, "status") == "online").count();
        format!("{} ({online} online)", devs.len())
    });
    report("devices", t.elapsed().as_millis(), r);
    println!();
    if all_ok {
        println!("All probes passed — the key works. Next: unifi-poller, or unifi-mcp --check --probe.");
        Ok(())
    } else {
        println!("Some probes failed. Common fixes:");
        println!("  - Key deleted or rotated at unifi.ui.com (Settings > API Keys)");
        println!("  - UNIFI_BASE_URL should be https://api.ui.com for a unifi.ui.com key");
        println!("  - A console-local key (Settings > Integrations) does NOT work against api.ui.com");
        Err(Exit::new(1, if rejected { KEY_HELP } else { "" }))
    }
}

/// `connapi METHOD PATH [JSON]`: a call on the console's legacy API through the connector.
pub async fn connapi(c: &Ctx, method: &str, path: &str, body: Option<&str>) -> Res {
    let m = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| Exit::new(1, "usage: connapi METHOD rest/... [json-body]"))?;
    let body: Option<Value> = match body {
        Some(b) => Some(serde_json::from_str(b).map_err(|e| Exit::new(1, format!("the body is not JSON: {e}")))?),
        None => None,
    };
    let ids = c.ids().await?;
    let r = c.legacy(&ids, m, path, body.as_ref()).await?;
    eprintln!("{} {} → HTTP {}", method.to_ascii_uppercase(), path, r.status);
    if r.json.is_null() {
        println!("{}", r.text.chars().take(2000).collect::<String>());
    } else {
        println!("{}", serde_json::to_string_pretty(&r.json).unwrap_or_default());
    }
    if r.ok() { Ok(()) } else { Err(Exit::new(1, "")) }
}
