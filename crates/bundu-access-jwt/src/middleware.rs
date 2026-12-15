//! `require_identity`: verify the request's Access token and put the
//! [`Claims`](crate::verify::Claims) into the request extensions.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::verify::Verifier;

/// Called with the failure reason (a metrics counter, for example).
pub type OnFailure = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct IdentityState {
    /// `None` answers 503 (fail closed).
    pub verifier: Option<Arc<Verifier>>,
    /// Value of `WWW-Authenticate` on a 401.
    pub challenge: Option<String>,
    /// Called with the failure reason (a metrics counter).
    pub on_failure: Option<OnFailure>,
}

fn reply(status: StatusCode, challenge: Option<&str>, body: &'static str) -> Response {
    let mut b = Response::builder().status(status);
    if let Some(c) = challenge {
        b = b.header(header::WWW_AUTHENTICATE, c);
    }
    b.body(Body::from(body)).unwrap_or_default()
}

pub async fn require_identity(State(st): State<IdentityState>, mut req: Request, next: Next) -> Response {
    let fail = |r: &str| {
        if let Some(f) = &st.on_failure {
            f(r);
        }
    };
    let Some(v) = st.verifier.as_ref() else {
        fail("not_configured");
        return reply(StatusCode::SERVICE_UNAVAILABLE, None, "Not configured");
    };
    match v.authenticate(req.headers()).await {
        Ok(claims) => {
            req.extensions_mut().insert(claims);
            next.run(req).await
        }
        Err(e) => {
            fail(e.reason());
            tracing::warn!(target: "auth", reason = e.reason(), "request rejected");
            reply(StatusCode::UNAUTHORIZED, st.challenge.as_deref(), "Unauthorized")
        }
    }
}
