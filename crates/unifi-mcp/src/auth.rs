//! Authorization for the MCP server: Cloudflare Access (verified by
//! `bundu-access-jwt`) says who is calling; the tiers say what they may do.
//! Every verified identity may read; the `email` claim must be listed in
//! `UNIFI_WRITE_EMAILS` / `UNIFI_ADMIN_EMAILS` for the higher tiers.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use bundu_access_jwt::Verifier;
use bundu_static_tokens::{Level, TokenStore};

pub use bundu_access_jwt::{AccessCfg, AuthError};

/// Permission tiers, cumulative: admin includes write includes read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Read,
    Write,
    Admin,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::Read => "read",
            Tier::Write => "write",
            Tier::Admin => "admin",
        }
    }
}

/// Who is calling.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The email claim, or the service token's common name, or `sub`.
    pub subject: String,
    pub email: Option<String>,
    pub tier: Tier,
}

impl Caller {
    pub fn has(&self, need: Tier) -> bool {
        self.tier >= need
    }
}

/// A lower-cased, trimmed email; `None` for an empty or whitespace-only one.
pub fn normalise_email(email: Option<&str>) -> Option<String> {
    email.map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty())
}

/// The tier an email holds. No (or a blank) email, such as a service token, means read only.
pub fn tier_for(email: Option<&str>, write: &[String], admin: &[String]) -> Tier {
    let Some(e) = normalise_email(email) else {
        return Tier::Read;
    };
    if admin.contains(&e) {
        Tier::Admin
    } else if write.contains(&e) {
        Tier::Write
    } else {
        Tier::Read
    }
}

/// The tier for a verified generic-OIDC token. The issuer is already bound by the
/// verifier, so `sub` is the stable identity `(issuer, sub)`: it is the preferred
/// way to grant write or admin. An email only counts when the provider asserts
/// `email_verified: true`; a missing or false claim leaves the caller at read.
pub fn tier_for_oidc(claims: &serde_json::Map<String, serde_json::Value>, cfg: &TierLists) -> Tier {
    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let by_sub = match sub {
        Some(s) if cfg.admin_subs.iter().any(|a| a == s) => Tier::Admin,
        Some(s) if cfg.write_subs.iter().any(|a| a == s) => Tier::Write,
        _ => Tier::Read,
    };
    let verified = claims.get("email_verified").and_then(|v| v.as_bool()) == Some(true);
    let by_email = if verified {
        tier_for(
            claims.get("email").and_then(|v| v.as_str()),
            &cfg.write_emails,
            &cfg.admin_emails,
        )
    } else {
        Tier::Read
    };
    by_sub.max(by_email)
}

/// Who gets which tier, by email (Access, verified OIDC email) and by OIDC subject.
#[derive(Debug, Clone, Default)]
pub struct TierLists {
    pub write_emails: Vec<String>,
    pub admin_emails: Vec<String>,
    pub write_subs: Vec<String>,
    pub admin_subs: Vec<String>,
}

#[allow(clippy::large_enum_variant)]
enum Backend {
    /// Cloudflare Access or a generic OIDC provider: a verified JWT.
    Jwt(Verifier),
    /// Static bearer tokens: the tier comes with the token.
    Bearer(TokenStore),
}

/// Who is calling, whichever way they prove it. The tiers are the same in
/// every mode: read, write, admin.
pub struct Authenticator {
    backend: Backend,
    /// Generic OIDC: tiers come from `sub` and from a verified email only.
    oidc: bool,
    lists: TierLists,
}

fn tier_of(l: Level) -> Tier {
    match l {
        Level::Read => Tier::Read,
        Level::Write => Tier::Write,
        Level::Admin => Tier::Admin,
    }
}

impl Authenticator {
    /// Cloudflare Access (RS256). Access asserts the email through its policy.
    pub fn new(cfg: &AccessCfg, write_emails: &[String], admin_emails: &[String], http: reqwest::Client) -> Self {
        Self {
            backend: Backend::Jwt(Verifier::new(cfg, http)),
            oidc: false,
            lists: TierLists {
                write_emails: write_emails.to_vec(),
                admin_emails: admin_emails.to_vec(),
                ..TierLists::default()
            },
        }
    }

    /// A generic OIDC provider (RS256 or ES256). Prefer granting tiers by subject
    /// (`UNIFI_WRITE_SUBS` / `UNIFI_ADMIN_SUBS`); an email grants a tier only when
    /// the token says `email_verified: true`.
    pub fn oidc(cfg: &AccessCfg, lists: TierLists, http: reqwest::Client) -> Self {
        Self {
            backend: Backend::Jwt(Verifier::oidc(cfg, http)),
            oidc: true,
            lists,
        }
    }

    /// Static bearer tokens from a hashed token file.
    pub fn bearer(store: TokenStore) -> Self {
        Self {
            backend: Backend::Bearer(store),
            oidc: false,
            lists: TierLists::default(),
        }
    }

    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError> {
        match &self.backend {
            Backend::Jwt(v) => {
                let c = v.authenticate(headers).await?;
                let email = normalise_email(c.email.as_deref());
                let tier = if self.oidc {
                    tier_for_oidc(&c.all, &self.lists)
                } else {
                    tier_for(email.as_deref(), &self.lists.write_emails, &self.lists.admin_emails)
                };
                Ok(Caller {
                    subject: c.subject,
                    email,
                    tier,
                })
            }
            Backend::Bearer(store) => {
                let token = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.split_once(' '))
                    .filter(|(s, _)| s.eq_ignore_ascii_case("bearer"))
                    .map(|(_, t)| t.trim())
                    .filter(|t| !t.is_empty())
                    .ok_or(AuthError::MissingToken)?;
                let e = store.authenticate(token).ok_or(AuthError::BadSignature)?;
                Ok(Caller {
                    subject: e.label,
                    email: None,
                    tier: tier_of(e.level),
                })
            }
        }
    }
}

/// Called with the failure reason (a metrics counter).
pub type OnFailure = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct AuthState {
    pub authenticator: Option<Arc<Authenticator>>,
    /// Value of `WWW-Authenticate` on a 401.
    pub challenge: Option<String>,
    /// Called with the failure reason (a metrics counter).
    pub on_failure: Option<OnFailure>,
}

impl AuthState {
    fn failed(&self, reason: &str) {
        if let Some(f) = &self.on_failure {
            f(reason);
        }
    }
}

fn status_response(status: StatusCode, challenge: Option<&str>, body: &'static str) -> Response {
    let mut b = Response::builder().status(status);
    if let Some(c) = challenge {
        b = b.header(header::WWW_AUTHENTICATE, c);
    }
    b.body(Body::from(body)).unwrap_or_default()
}

/// Verifies the request's token; on success puts the [`Caller`] into the
/// request extensions. No token or a bad one is a 401 with the OAuth
/// challenge; an unconfigured server answers 503 (fail closed).
pub async fn require_auth(State(st): State<AuthState>, mut req: Request, next: Next) -> Response {
    let Some(auth) = st.authenticator.as_ref() else {
        st.failed("not_configured");
        return status_response(StatusCode::SERVICE_UNAVAILABLE, None, "Not configured");
    };
    match auth.authenticate(req.headers()).await {
        Ok(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Err(e) => {
            st.failed(e.reason());
            tracing::warn!(target: "auth", reason = e.reason(), "request rejected");
            status_response(StatusCode::UNAUTHORIZED, st.challenge.as_deref(), "Unauthorized")
        }
    }
}
