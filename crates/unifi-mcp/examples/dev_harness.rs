//! A local test rig for the MCP Inspector: the real server on a random port,
//! a fake UniFi cloud (two consoles, two sites each) and a fake Cloudflare
//! Access JWKS, with locally signed test tokens. Nothing here touches a real
//! service.
//!
//!   cargo run --example dev_harness -- <output-dir> [writes|-] [nokey|badkey]
//!
//! Writes `<output-dir>/rig.json` (URL and file names) and `<token>.jwt`
//! files, then serves until it is stopped.

#[path = "../tests/common/mod.rs"]
mod common;

use serde_json::json;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = std::path::PathBuf::from(args.first().expect("usage: dev_harness <output-dir> [writes]"));
    std::fs::create_dir_all(&dir).unwrap();
    let writes = args.get(1).is_some_and(|a| a == "writes");
    let opts = if writes {
        common::Opts::writes()
    } else {
        common::Opts::default()
    };
    // Optional third argument: `nokey` (no key file) or `badkey` (the fake UniFi rejects the key).
    let opts = match args.get(2).map(String::as_str) {
        Some("nokey") => opts.key(common::KeyMode::Missing),
        Some("badkey") => opts.key(common::KeyMode::Wrong),
        _ => opts,
    };
    let h = common::start(opts).await;
    for (name, email) in [
        ("reader", common::READER),
        ("writer", common::WRITER),
        ("admin", common::ADMIN),
    ] {
        std::fs::write(dir.join(format!("{name}.jwt")), common::token(email)).unwrap();
    }
    let rig = json!({
        "mcp_url": h.mcp_url,
        "base": h.base,
        "audit_file": h.audit_file,
        "tokens": {"reader": "reader.jwt", "writer": "writer.jwt", "admin": "admin.jwt"},
        "writes_enabled": writes,
    });
    std::fs::write(dir.join("rig.json"), serde_json::to_string_pretty(&rig).unwrap()).unwrap();
    println!("{}", h.mcp_url);
    std::future::pending::<()>().await;
}
