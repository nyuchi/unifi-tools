//! Bearer-token mode in a browser: `GET /login` shows the form and sets a
//! double-submit CSRF cookie; `POST /login` checks the token (body only, never
//! the address), the CSRF value, the `Origin` and a per-peer lockout, then sets
//! a random session cookie; `POST /logout` needs the session's CSRF token.
//! Nothing here logs or echoes the token.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Form;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use bundu_static_tokens::TokenStore;
use serde::Deserialize;

use crate::app::AppState;
use crate::guard::{client_ip, hostname};
use crate::session::{LOGIN_COOKIE, SESSION_COOKIE, cookie, ct_eq, random_token, set_cookie};
use crate::view;

#[derive(Clone)]
pub struct LoginState {
    pub app: Arc<AppState>,
    pub tokens: Arc<TokenStore>,
}

/// No `Debug`: the struct holds the token, and a derive would let it reach a log by accident.
#[derive(Deserialize)]
pub struct LoginForm {
    token: String,
    csrf: String,
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

fn secure(app: &AppState, h: &HeaderMap) -> bool {
    app.cfg.cookie_secure || h.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https")
}

fn with_cookies(mut r: Response, cookies: &[String]) -> Response {
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    r
}

/// A form post must come from this site: when the browser sends `Origin` (or
/// `Sec-Fetch-Site`), it has to match an allowed host.
pub fn same_origin(app: &AppState, h: &HeaderMap) -> bool {
    if let Some(v) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !matches!(v, "same-origin" | "none")
    {
        return false;
    }
    match h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(o) => {
            let rest = o.split_once("://").map_or("", |(_, r)| r);
            let host = rest.split('/').next().unwrap_or("");
            app.cfg.allowed_hosts.contains(&hostname(host))
        }
    }
}

fn login_page(app: &AppState, h: &HeaderMap, status: StatusCode, error: Option<&str>) -> Response {
    let csrf = random_token();
    let body = Html(view::login(&csrf, error));
    let cookie = set_cookie(LOGIN_COOKIE, &csrf, "/login", 600, secure(app, h));
    with_cookies((status, body).into_response(), &[cookie])
}

pub async fn form(State(st): State<LoginState>, headers: HeaderMap) -> Response {
    login_page(&st.app, &headers, StatusCode::OK, None)
}

pub async fn submit(
    State(st): State<LoginState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    if !same_origin(&st.app, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let cookie_csrf = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| cookie(c, LOGIN_COOKIE))
        .unwrap_or("");
    if cookie_csrf.is_empty() || !ct_eq(cookie_csrf, &f.csrf) {
        return login_page(
            &st.app,
            &headers,
            StatusCode::FORBIDDEN,
            Some("The form expired. Try again."),
        );
    }
    let ip = client_ip(
        &headers,
        peer.ip(),
        &st.app.cfg.trusted_proxies,
        st.app.cfg.client_ip_header.as_deref(),
    );
    // Final design (docs/security.md): one attempt in flight per client, every attempt counted
    // in a sliding window before the token is looked at, and a growing delay on failures.
    // Over the limit the answer is the same 429 whatever the token is. Within it, a valid
    // token always signs in.
    let _permit = match st.app.sessions.begin(ip) {
        Ok(p) => p,
        Err(why) => {
            tracing::warn!(client = %ip, ?why, "sign-in refused");
            let mut r = login_page(
                &st.app,
                &headers,
                StatusCode::TOO_MANY_REQUESTS,
                Some("Too many attempts. Wait a minute and try again."),
            );
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            return r;
        }
    };
    match st.tokens.authenticate(f.token.trim()) {
        Some(entry) => match st.app.sessions.create(entry.level, &entry.label, ip) {
            Some((id, _)) => {
                let sec = secure(&st.app, &headers);
                with_cookies(
                    Redirect::to("/").into_response(),
                    &[
                        set_cookie(SESSION_COOKIE, &id, "/", crate::session::SESSION_TTL.as_secs(), sec),
                        set_cookie(LOGIN_COOKIE, "", "/login", 0, sec),
                    ],
                )
            }
            None => login_page(
                &st.app,
                &headers,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("Too many open sessions. Try later."),
            ),
        },
        None => {
            let wait = st.app.sessions.fail_delay(ip);
            tracing::warn!(client = %ip, "sign-in failed");
            // Held while the permit is still ours, so concurrent guesses get 429.
            tokio::time::sleep(wait).await;
            login_page(
                &st.app,
                &headers,
                StatusCode::UNAUTHORIZED,
                Some("That token was not accepted."),
            )
        }
    }
}

pub async fn logout(State(st): State<LoginState>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let sec = secure(&st.app, &headers);
    let id = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| cookie(c, SESSION_COOKIE))
        .unwrap_or("");
    let Some(sess) = st.app.sessions.get(id) else {
        return Redirect::to("/login").into_response();
    };
    if !same_origin(&st.app, &headers) || !ct_eq(&sess.csrf, &f.csrf) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    st.app.sessions.destroy(id);
    with_cookies(
        Redirect::to("/login").into_response(),
        &[set_cookie(SESSION_COOKIE, "", "/", 0, sec)],
    )
}
