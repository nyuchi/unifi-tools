//! The HTTP surface: `/mcp` (Cloudflare Access JWT), the OAuth
//! protected-resource metadata, `/about` and `/healthz`; `/metrics` on its own
//! listener so it is never reachable through the public route.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthState, Authenticator, Tier, require_auth};
use crate::mcp::UnifiMcp;
use crate::state::AppState;
use crate::tools;

fn mcp_service(state: &Arc<AppState>, ct: &CancellationToken) -> StreamableHttpService<UnifiMcp, LocalSessionManager> {
    let cfg = StreamableHttpServerConfig::default()
        // Stateless JSON: no sessions to lose on a restart; every request carries its own auth.
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(state.cfg.allowed_hosts.clone())
        .with_cancellation_token(ct.child_token());
    let st = state.clone();
    StreamableHttpService::new(
        move || Ok(UnifiMcp::new(st.clone())),
        LocalSessionManager::default().into(),
        cfg,
    )
}

#[derive(Clone)]
struct MetaState {
    resource: Option<String>,
    issuer: Option<String>,
}

/// Compatible with Access Managed OAuth: Access serves the discovery itself
/// in front of the origin; this answers the same document when the origin is
/// asked directly.
async fn protected_resource(State(m): State<MetaState>) -> Response {
    match (&m.resource, &m.issuer) {
        (Some(resource), Some(issuer)) => Json(json!({
            "resource": resource,
            "resource_name": "UniFi MCP",
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
        }))
        .into_response(),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "Not configured").into_response(),
    }
}

fn about(st: &AppState) -> Value {
    let tools: Vec<Value> = tools::listed(st.cfg.writes_enabled)
        .map(|(n, t, w)| json!({"name": n, "tier": t.name(), "write": w}))
        .collect();
    json!({
        "name": "unifi-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Remote MCP server for UniFi consoles through the cloud Site Manager API",
        "resource": st.cfg.resource_url,
        "authorization": "Cloudflare Access",
        "tiers": [Tier::Read.name(), Tier::Write.name(), Tier::Admin.name()],
        "writes_enabled": st.cfg.writes_enabled,
        "tools": tools,
    })
}

fn route_label(path: &str) -> &'static str {
    match path {
        "/mcp" => "/mcp",
        "/healthz" => "/healthz",
        "/about" => "/about",
        p if p.starts_with("/.well-known/oauth-protected-resource") => "/.well-known/oauth-protected-resource",
        _ => "other",
    }
}

async fn count_requests(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let label = route_label(req.uri().path());
    let res = next.run(req).await;
    st.metrics.http_request(label, res.status().as_u16());
    res
}

/// The public router. Without an authenticator `/mcp` answers 503 (fail closed).
pub fn router(state: Arc<AppState>, auth: Option<Arc<Authenticator>>, ct: CancellationToken) -> Router {
    let challenge = state
        .cfg
        .metadata_url()
        .map(|u| format!("Bearer resource_metadata=\"{u}\""));
    let mcp = Router::new()
        .route_service("/mcp", mcp_service(&state, &ct))
        .layer(middleware::from_fn_with_state(
            AuthState {
                authenticator: auth,
                challenge,
                on_failure: Some({
                    let m = state.metrics.clone();
                    Arc::new(move |r: &str| m.auth_failure(r))
                }),
            },
            require_auth,
        ));
    let meta = MetaState {
        resource: state.cfg.resource_url.clone(),
        issuer: state.cfg.issuer(),
    };
    let well_known = Router::new()
        .route("/.well-known/oauth-protected-resource", get(protected_resource))
        .route("/.well-known/oauth-protected-resource/{*rest}", get(protected_resource))
        .with_state(meta);
    let st2 = state.clone();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/about",
            get(move || {
                let st = st2.clone();
                async move { Json(about(&st)) }
            }),
        )
        .merge(well_known)
        .merge(mcp)
        .fallback(|| async { (StatusCode::NOT_FOUND, "Not found") })
        .layer(middleware::from_fn_with_state(state, count_requests))
        // A panic in any handler becomes a 500; the process keeps serving.
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
}

pub fn metrics_router(state: Arc<AppState>) -> Router {
    async fn metrics(State(st): State<Arc<AppState>>) -> Response {
        Response::builder()
            .header(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
            .body(Body::from(st.metrics.render()))
            .unwrap_or_default()
    }
    Router::new()
        .route("/metrics", get(metrics))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}
