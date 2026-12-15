//! Cloudflare Access JWT verification for services behind a tunnel.
//!
//! * [`safe_url`]: the URL policy every issuer, JWKS and upstream URL goes
//!   through (https, or http only for an exactly-loopback host; no userinfo, no
//!   query, no trailing-dot host). Always available, no dependencies beyond `url`.
//! * [`config::AccessCfg`] (feature `verify`): the team domain, audiences and
//!   JWKS URL from `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `ACCESS_JWKS_URL`.
//! * [`verify::Verifier`] (feature `verify`): `authenticate(headers)` and
//!   `verify(token)`; RS256 only, issuer and audience bound to the normalised
//!   configuration, JWKS cached and refreshed on an unknown `kid`.
//! * [`middleware`] (feature `axum`): `require_identity`.
//!
//! Authorization (who may do what) is the caller's: the verified [`verify::Claims`]
//! carry the email.

pub mod safe_url;

#[cfg(feature = "verify")]
pub mod config;
#[cfg(feature = "axum")]
pub mod middleware;
#[cfg(feature = "verify")]
pub mod verify;

#[cfg(feature = "verify")]
pub use config::AccessCfg;
#[cfg(feature = "verify")]
pub use verify::{AuthError, Claims, JwksCache, Verifier};
