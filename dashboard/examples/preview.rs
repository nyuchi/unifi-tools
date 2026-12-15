//! A local preview for screenshots: the real dashboard against the test mock,
//! on 127.0.0.1:4390, with seeded history. Never contacts a real console.
//! `cargo run -p unifi-dashboard --example preview`

#[path = "../tests/common/mod.rs"]
mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use unifi_dashboard::{AppState, router};

#[tokio::main]
async fn main() {
    let base = common::upstream(true).await;
    let dir = common::data_dir("preview");
    common::seed_history(&dir);
    let mut cfg = common::config(&[("DASHBOARD_LAN_ONLY", "true")], &base, &dir);
    cfg.allowed_hosts.push("127.0.0.1".into());
    let app = router(Arc::new(AppState::new(cfg).unwrap()), None, None);
    let l = tokio::net::TcpListener::bind("127.0.0.1:4390").await.unwrap();
    println!("preview on http://127.0.0.1:4390/");
    axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .unwrap();
}
