//! Page handlers: load the same cached JSON the API serves and hand it to
//! `view`. Every page takes `?site=` (a site id); the history page takes
//! `?range=` and the clients page `?type=`.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use unifi_history::Range;

use crate::app::AppState;
use crate::data;
use crate::session::Session;
use crate::style;
use crate::view::{self, Ctx};

type S = State<Arc<AppState>>;

#[derive(Deserialize, Default)]
pub struct PageQuery {
    site: Option<String>,
    range: Option<String>,
    r#type: Option<String>,
}

/// (id, label) of every site the key can see. The client caches the cloud list.
async fn site_choices(st: &AppState) -> Vec<(String, String)> {
    let rows = data::sites(st).await.unwrap_or_default();
    let name = |r: &Value| {
        r.pointer("/meta/desc")
            .or_else(|| r.pointer("/meta/name"))
            .and_then(Value::as_str)
            .unwrap_or("site")
            .to_string()
    };
    rows.iter()
        .filter_map(|r| {
            let id = r.get("siteId").and_then(Value::as_str)?.to_string();
            let dup = rows.iter().filter(|o| name(o) == name(r)).count() > 1;
            let label = if dup {
                format!(
                    "{} — {}",
                    name(r),
                    r.get("hostId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .chars()
                        .take(6)
                        .collect::<String>()
                )
            } else {
                name(r)
            };
            Some((id, label))
        })
        .collect()
}

async fn ctx(st: &AppState, active: &'static str, title: &'static str, q: &PageQuery, sess: Option<Session>) -> Ctx {
    let site = q.site.clone().filter(|s| data::valid_site(s));
    Ctx {
        active,
        title,
        sites: site_choices(st).await,
        site,
        csrf: sess.map(|s| s.csrf),
    }
}

fn page(c: &Ctx, path: &str, body: Vec<mzizi_roots::Node>) -> Response {
    Html(view::document(c, path, body)).into_response()
}

type Sess = Option<Extension<Session>>;

pub async fn index(State(st): S, sess: Sess, Query(q): Query<PageQuery>) -> Response {
    let c = ctx(&st, "overview", "Overview — home network", &q, sess.map(|e| e.0)).await;
    let (ov, thr) = tokio::join!(
        data::overview(&st, q.site.as_deref()),
        data::threats(&st, q.site.as_deref())
    );
    page(&c, "/", view::overview(&ov, &thr))
}

pub async fn devices(State(st): S, sess: Sess, Query(q): Query<PageQuery>) -> Response {
    let c = ctx(&st, "devices", "Devices — status and load", &q, sess.map(|e| e.0)).await;
    let ov = data::overview(&st, q.site.as_deref()).await;
    page(&c, "/devices", view::devices(&ov))
}

pub async fn clients(State(st): S, sess: Sess, Query(q): Query<PageQuery>) -> Response {
    let c = ctx(&st, "clients", "Clients — wired and wireless", &q, sess.map(|e| e.0)).await;
    let ov = data::overview(&st, q.site.as_deref()).await;
    let kind = q
        .r#type
        .as_deref()
        .filter(|k| matches!(*k, "wired" | "wireless"))
        .unwrap_or("");
    page(&c, "/clients", view::clients(&ov, c.site.as_deref(), kind))
}

pub async fn threats(State(st): S, sess: Sess, Query(q): Query<PageQuery>) -> Response {
    let c = ctx(&st, "threats", "Threats — last 14 days", &q, sess.map(|e| e.0)).await;
    let thr = data::threats(&st, q.site.as_deref()).await;
    page(&c, "/threats", view::threats(&thr))
}

pub async fn history(State(st): S, sess: Sess, Query(q): Query<PageQuery>) -> Response {
    let c = ctx(&st, "history", "History — uptime and traffic", &q, sess.map(|e| e.0)).await;
    let range = q
        .range
        .as_deref()
        .and_then(Range::by_key)
        .unwrap_or(unifi_history::RANGES[1]);
    let h = data::history(&st, range).await;
    page(&c, "/history", view::history(&h, c.site.as_deref(), range.key))
}

pub async fn firewall(State(st): S, sess: Sess, Query(q): Query<PageQuery>) -> Response {
    let c = ctx(
        &st,
        "firewall",
        "Firewall bindings — read-only view",
        &q,
        sess.map(|e| e.0),
    )
    .await;
    let ov = data::overview(&st, q.site.as_deref()).await;
    page(&c, "/firewall", view::firewall(&ov))
}

/// `GET /assets/dashboard.css`: generated from the Mzizi tokens once.
pub async fn stylesheet() -> Response {
    static CSS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let css = CSS.get_or_init(style::css);
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/css; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600")),
        ],
        css.clone(),
    )
        .into_response()
}
