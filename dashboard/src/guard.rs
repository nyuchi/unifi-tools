//! Request guard, ported from `dashboard/src/middleware.ts`.
//!
//! The dashboard serves a private network behind Cloudflare Access. Two cheap
//! defences stand in front of every route, `/healthz` included:
//!
//! 1. Host allowlist (DNS-rebinding protection): a browser tricked into talking
//!    to the dashboard through an attacker's name sends that name in `Host`.
//! 2. Peer allowlist: only loopback and private (RFC 1918, ULA, link-local)
//!    peers connect, so an accidentally exposed port is never useful.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The host name of a `Host` header: lower-case, port dropped, brackets kept for IPv6.
pub fn hostname(header_value: &str) -> String {
    let h = header_value.trim().to_ascii_lowercase();
    if h.starts_with('[') {
        return match h.find(']') {
            Some(i) => h[..=i].to_string(),
            None => h,
        };
    }
    h.split(':').next().unwrap_or("").to_string()
}

/// Loopback, RFC 1918, link-local and IPv6 unique-local peers only (one shared classifier).
pub fn is_private_peer(ip: IpAddr) -> bool {
    unifi_client::net::is_private_ip(ip)
}

#[derive(Clone)]
pub struct GuardCfg {
    pub allowed_hosts: Arc<Vec<String>>,
}

pub async fn guard(State(cfg): State<GuardCfg>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !cfg.allowed_hosts.contains(&hostname(host)) {
        return (StatusCode::MISDIRECTED_REQUEST, "Misdirected request").into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    if !peer.is_some_and(is_private_peer) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    next.run(req).await
}

/// The address the login limiter keys on. The peer address, unless the peer is a
/// configured trusted proxy and its configured header holds a strictly parsed IP
/// (`x-forwarded-for` takes the last entry, the one the trusted proxy appended).
/// A header from any other peer is ignored, so it cannot be used to dodge or aim a limit.
pub fn client_ip(headers: &axum::http::HeaderMap, peer: IpAddr, trusted: &[IpAddr], header: Option<&str>) -> IpAddr {
    let Some(name) = header else {
        return peer;
    };
    if !trusted.contains(&peer) {
        return peer;
    }
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}
