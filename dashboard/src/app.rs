//! The router: `/healthz` and the pages and JSON API behind the guards.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::middleware::{self, from_fn_with_state};
use axum::routing::get;
use bundu_access_jwt::Verifier;
use bundu_access_jwt::middleware::{IdentityState, require_identity};
use unifi_client::Unifi;
use unifi_history::Store;

use crate::api;
use crate::cache::Ttl;
use crate::config::DashConfig;
use crate::data::SiteCache;
use crate::guard::{GuardCfg, guard};
use crate::login::{self, LoginState};
use crate::pages;
use crate::session::{SESSION_COOKIE, Sessions, cookie};

pub struct AppState {
    pub cfg: DashConfig,
    pub unifi: Unifi,
    pub store: Store,
    pub history_cache: HashMap<&'static str, Ttl<serde_json::Value>>,
    pub overview_cache: SiteCache,
    pub threats_cache: SiteCache,
    pub probe_cache: Ttl<Vec<unifi_history::probes::HostProbe>>,
    pub sessions: Sessions,
    /// The key's sites: every request that names a site, and every page, reads this instead of the cloud.
    pub site_list: Ttl<Vec<serde_json::Value>>,
    pub status_cache: Ttl<serde_json::Value>,
}

impl AppState {
    pub fn new(cfg: DashConfig) -> Result<AppState, String> {
        let unifi = Unifi::new(&cfg.unifi, None)?;
        Ok(AppState {
            store: Store::new(cfg.data_dir.clone()),
            history_cache: unifi_history::RANGES.iter().map(|r| (r.key, Ttl::default())).collect(),
            overview_cache: SiteCache::default(),
            threats_cache: SiteCache::default(),
            probe_cache: Ttl::default(),
            sessions: Sessions::with_limits(crate::session::Limits {
                fail_base: Duration::from_millis(cfg.login_delay_ms.max(1)),
                ..Default::default()
            }),
            site_list: Ttl::default(),
            status_cache: Ttl::default(),
            unifi,
            cfg,
        })
    }

    pub const HISTORY_TTL: Duration = Duration::from_secs(20);
    pub const OVERVIEW_TTL: Duration = Duration::from_secs(8);
    pub const THREATS_TTL: Duration = Duration::from_secs(60);
    pub const SITES_TTL: Duration = Duration::from_secs(60);
    pub const STATUS_TTL: Duration = Duration::from_secs(10);
    pub const PROBE_TTL: Duration = Duration::from_secs(12);
}

/// The full router. With an authenticator every route but `/healthz` needs a
/// valid Cloudflare Access or OIDC JWT. With bearer tokens a browser signs in at
/// `/login` (cookie session plus CSRF) and a script sends `Authorization: Bearer`.
/// Without either the routes answer 503 (fail closed) unless `DASHBOARD_LAN_ONLY=true`.
/// The Host and private-peer guards wrap everything.
pub fn router(
    state: Arc<AppState>,
    auth: Option<Arc<Verifier>>,
    tokens: Option<Arc<bundu_static_tokens::TokenStore>>,
) -> Router {
    let pages_and_api = Router::new()
        .route("/", get(pages::index))
        .route("/devices", get(pages::devices))
        .route("/clients", get(pages::clients))
        .route("/threats", get(pages::threats))
        .route("/history", get(pages::history))
        .route("/firewall", get(pages::firewall))
        .route("/api/status", get(api::status))
        .route("/api/overview", get(api::overview))
        .route("/api/history", get(api::history))
        .route("/api/threats", get(api::threats))
        .with_state(state.clone());
    let mut public = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/assets/dashboard.css", get(pages::stylesheet))
        .route("/favicon.ico", get(|| async { axum::http::StatusCode::NO_CONTENT }));
    let protected = if let Some(store) = tokens {
        let ls = LoginState {
            app: state.clone(),
            tokens: store.clone(),
        };
        public = public.merge(
            Router::new()
                .route("/login", get(login::form).post(login::submit))
                .with_state(ls.clone()),
        );
        let gate = Gate {
            store,
            app: state.clone(),
        };
        pages_and_api
            .merge(
                Router::new()
                    .route("/logout", axum::routing::post(login::logout))
                    .with_state(ls),
            )
            .layer(middleware::from_fn_with_state(gate, bearer_gate))
    } else if auth.is_none() && state.cfg.lan_only {
        pages_and_api
    } else {
        let challenge = None;
        pages_and_api.layer(middleware::from_fn_with_state(
            IdentityState {
                verifier: auth,
                challenge,
                on_failure: None,
            },
            require_identity,
        ))
    };
    Router::new()
        .merge(public)
        .merge(protected)
        .fallback(|| async { (axum::http::StatusCode::NOT_FOUND, "Not found") })
        .layer(middleware::from_fn(security_headers))
        // A panic in any handler becomes a 500; the process keeps serving.
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        .layer(from_fn_with_state(
            GuardCfg {
                allowed_hosts: Arc::new(state.cfg.allowed_hosts.clone()),
            },
            guard,
        ))
}

/// Headers on every response: no script, styles from this origin only, no framing, no referrer, no sniffing.
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    res
}

#[derive(Clone)]
struct Gate {
    store: Arc<bundu_static_tokens::TokenStore>,
    app: Arc<AppState>,
}

/// A bearer header (scripts) or a live session cookie (browsers). A page without
/// either goes to the sign-in form; the JSON API answers 401.
async fn bearer_gate(
    axum::extract::State(g): axum::extract::State<Gate>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let header_ok = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(s, _)| s.eq_ignore_ascii_case("bearer"))
        .is_some_and(|(_, t)| g.store.authenticate(t.trim()).is_some());
    if header_ok {
        return next.run(req).await;
    }
    let session = req
        .headers()
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| cookie(c, SESSION_COOKIE))
        .and_then(|id| g.app.sessions.get(id));
    if let Some(s) = session {
        req.extensions_mut().insert(s);
        return next.run(req).await;
    }
    if req.uri().path().starts_with("/api/") {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            [(axum::http::header::WWW_AUTHENTICATE, "Bearer")],
            "Unauthorized",
        )
            .into_response()
    } else {
        axum::response::Redirect::to("/login").into_response()
    }
}
