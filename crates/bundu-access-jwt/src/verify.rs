//! Cloudflare Access JWT verification. The origin verifies the token itself and
//! never trusts a request because it arrived through the tunnel.
//!
//! The token comes from the `Cf-Access-Jwt-Assertion` header (browser and
//! Managed OAuth flows) or from `Authorization: Bearer`. It is verified, never
//! just decoded: RS256 only (`none` and HS* are refused), signature against the
//! team's JWKS (cached, refreshed on an unknown `kid`), issuer, audience and
//! expiry.

use std::time::{Duration, Instant};

use http::{HeaderMap, header};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Map, Value};
use tokio::sync::Mutex;

use crate::config::AccessCfg;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MissingToken,
    Malformed,
    BadAlgorithm,
    UnknownKid,
    BadSignature,
    Expired,
    BadIssuer,
    BadAudience,
    MissingClaim,
    JwksUnavailable,
    Invalid,
}

impl AuthError {
    pub fn reason(&self) -> &'static str {
        match self {
            AuthError::MissingToken => "missing_token",
            AuthError::Malformed => "malformed",
            AuthError::BadAlgorithm => "bad_algorithm",
            AuthError::UnknownKid => "unknown_kid",
            AuthError::BadSignature => "bad_signature",
            AuthError::Expired => "expired",
            AuthError::BadIssuer => "bad_issuer",
            AuthError::BadAudience => "bad_audience",
            AuthError::MissingClaim => "missing_claim",
            AuthError::JwksUnavailable => "jwks_unavailable",
            AuthError::Invalid => "invalid",
        }
    }
}

/// The team's signing keys: fetched on first use, reused for `ttl`, and
/// re-fetched when a token names an unknown `kid` (key rotation). A forged
/// `kid` cannot make this fetch more than once per `cooldown`. If a refresh
/// fails, keys already held keep working.
pub struct JwksCache {
    url: String,
    http: reqwest::Client,
    ttl: Duration,
    cooldown: Duration,
    state: Mutex<JwksState>,
}

#[derive(Default)]
struct JwksState {
    keys: Option<JwkSet>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

const JWKS_MAX_BYTES: usize = 1024 * 1024;

impl JwksCache {
    pub fn new(url: impl Into<String>, http: reqwest::Client, ttl: Duration, cooldown: Duration) -> Self {
        Self {
            url: url.into(),
            http,
            ttl,
            cooldown,
            state: Mutex::new(JwksState::default()),
        }
    }

    async fn fetch(&self) -> Result<JwkSet, String> {
        let mut resp = self.http.get(&self.url).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("status {}", resp.status()));
        }
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&chunk);
            if body.len() > JWKS_MAX_BYTES {
                return Err("JWKS too large".into());
            }
        }
        serde_json::from_slice::<JwkSet>(&body).map_err(|e| e.to_string())
    }

    pub async fn key(&self, kid: &str) -> Result<DecodingKey, AuthError> {
        let mut st = self.state.lock().await;
        let fresh = st.fetched.is_some_and(|t| t.elapsed() < self.ttl);
        if fresh && let Some(jwk) = st.keys.as_ref().and_then(|k| k.find(kid)) {
            return DecodingKey::from_jwk(jwk).map_err(|_| AuthError::Invalid);
        }
        if st.attempted.is_none_or(|t| t.elapsed() >= self.cooldown) {
            st.attempted = Some(Instant::now());
            match self.fetch().await {
                Ok(set) => {
                    st.keys = Some(set);
                    st.fetched = Some(Instant::now());
                }
                Err(e) => tracing::warn!(target: "auth", url = %self.url, error = %e, "JWKS fetch failed"),
            }
        }
        match st.keys.as_ref() {
            None => Err(AuthError::JwksUnavailable),
            Some(set) => match set.find(kid) {
                Some(jwk) => DecodingKey::from_jwk(jwk).map_err(|_| AuthError::Invalid),
                None => Err(AuthError::UnknownKid),
            },
        }
    }
}

/// Verifies Access JWTs for one team and application.
pub struct Verifier {
    jwks: JwksCache,
    issuer: String,
    audiences: Vec<String>,
    algs: Vec<Algorithm>,
    leeway: u64,
}

/// A verified identity: the `email` claim, else the service token's common
/// name, else `sub`; plus every claim.
#[derive(Debug, Clone)]
pub struct Claims {
    pub subject: String,
    pub email: Option<String>,
    pub all: Map<String, Value>,
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = v.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !rest.trim().is_empty() {
        Some(rest.trim())
    } else {
        None
    }
}

impl Verifier {
    /// `cfg` carries the normalised team domain (the issuer), the audiences and the JWKS URL;
    /// `http` is the client used for the JWKS fetch (the caller decides its TLS and timeouts).
    pub fn new(cfg: &AccessCfg, http: reqwest::Client) -> Self {
        Self::with_algorithms(cfg, http, &[Algorithm::RS256])
    }

    /// A generic OIDC / JWT verifier (issuer, JWKS and audiences as in `cfg`):
    /// RS256 and ES256 only. `none` and the HS* family are never accepted.
    pub fn oidc(cfg: &AccessCfg, http: reqwest::Client) -> Self {
        Self::with_algorithms(cfg, http, &[Algorithm::RS256, Algorithm::ES256])
    }

    fn with_algorithms(cfg: &AccessCfg, http: reqwest::Client, algs: &[Algorithm]) -> Self {
        Self {
            jwks: JwksCache::new(
                cfg.jwks_url.clone(),
                http,
                Duration::from_secs(3600),
                Duration::from_secs(10),
            ),
            issuer: cfg.team_domain.clone(),
            audiences: cfg.audiences.clone(),
            algs: algs.to_vec(),
            leeway: 30,
        }
    }

    pub async fn verify(&self, token: &str) -> Result<Map<String, Value>, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::Malformed)?;
        if !self.algs.contains(&header.alg) {
            return Err(AuthError::BadAlgorithm);
        }
        let kid = header.kid.ok_or(AuthError::Malformed)?;
        let key = self.jwks.key(&kid).await?;
        let mut v = Validation::new(header.alg);
        v.set_issuer(&[&self.issuer]);
        v.set_audience(&self.audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud"]);
        v.leeway = self.leeway;
        v.validate_nbf = true;
        let data = decode::<Map<String, Value>>(token, &key, &v).map_err(|e| match e.kind() {
            ErrorKind::ExpiredSignature => AuthError::Expired,
            ErrorKind::InvalidIssuer => AuthError::BadIssuer,
            ErrorKind::InvalidAudience => AuthError::BadAudience,
            ErrorKind::InvalidSignature => AuthError::BadSignature,
            ErrorKind::InvalidAlgorithm => AuthError::BadAlgorithm,
            ErrorKind::MissingRequiredClaim(_) => AuthError::MissingClaim,
            _ => AuthError::Invalid,
        })?;
        Ok(data.claims)
    }

    /// Take the token from the request headers and verify it.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Claims, AuthError> {
        let token = headers
            .get("cf-access-jwt-assertion")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .or_else(|| bearer(headers))
            .ok_or(AuthError::MissingToken)?;
        let all = self.verify(token).await?;
        let text = |k: &str| {
            all.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let email = text("email");
        let subject = email
            .clone()
            .or_else(|| text("common_name"))
            .or_else(|| text("sub"))
            .ok_or(AuthError::MissingClaim)?;
        Ok(Claims { subject, email, all })
    }
}
