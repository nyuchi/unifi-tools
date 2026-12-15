//! The JSON the pages (and the browser's progressive enhancement) read. Always
//! HTTP 200 with an `ok` flag where the old dashboard did, so the UI shows the
//! error text in its banner instead of failing the fetch.

use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use unifi_history::store::now_ms;
use unifi_history::{Range, latest_services};

use crate::app::AppState;
use crate::data;

type S = State<Arc<AppState>>;

/// `GET /api/status`: one cheap call against the cloud, cached for 10 s so polling it cannot spend the quota.
pub async fn status(State(st): S) -> Json<Value> {
    let r: Result<Value, unifi_client::UpErr> = st
        .status_cache
        .get(AppState::STATUS_TTL, || async {
            let started = Instant::now();
            let sites = st.unifi.sites().await?;
            Ok(json!({"ok": true, "baseUrl": st.unifi.base_url(), "latencyMs": started.elapsed().as_millis() as u64, "siteCount": sites.len()}))
        })
        .await;
    Json(r.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()})))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    range: Option<String>,
    ticks: Option<usize>,
}

/// `GET /api/history?range=6h|24h|7d`: buckets for the charts and the latest
/// service statuses. Without `range`, the raw recent ticks (`ticks`, default 288, at most 2016).
pub async fn history(State(st): S, Query(q): Query<HistoryQuery>) -> Json<Value> {
    if let Some(range) = q.range.as_deref().and_then(Range::by_key) {
        return Json(data::history(&st, range).await);
    }
    let n = q.ticks.filter(|n| *n > 0).unwrap_or(288).min(2016);
    let ticks = st.store.read_history(n, now_ms());
    Json(json!({"ok": true, "count": ticks.len(), "ticks": ticks, "services": latest_services(&ticks)}))
}

#[derive(Deserialize)]
pub struct SiteQuery {
    site: Option<String>,
}

/// `GET /api/threats[?site=]`: the security-event summary, cached for 60 s.
pub async fn threats(State(st): S, Query(q): Query<SiteQuery>) -> Json<Value> {
    Json(data::threats(&st, q.site.as_deref()).await)
}

/// `GET /api/overview[?site=]`: sites, consoles, devices, clients, networks,
/// live stats, firewall and probes in one payload.
pub async fn overview(State(st): S, Query(q): Query<SiteQuery>) -> Json<Value> {
    Json(data::overview(&st, q.site.as_deref()).await)
}
