# bundu-access-jwt

Cloudflare Access JWT verification for services behind a tunnel. RS256 only,
issuer and audience bound to the normalised configuration, JWKS cached and
refreshed on an unknown `kid`, a strict URL policy, and an optional axum
middleware. JWT crypto on aws-lc-rs; TLS is the caller's `reqwest::Client`.

```rust
let cfg = bundu_access_jwt::AccessCfg::load(&|k| std::env::var(k).ok())?.expect("set ACCESS_*");
let verifier = bundu_access_jwt::Verifier::new(&cfg, http_client);
let claims = verifier.authenticate(&headers).await?; // claims.email, claims.subject
```

| Variable             | Meaning                                                       |
| -------------------- | ------------------------------------------------------------- |
| `ACCESS_TEAM_DOMAIN` | `https://<team>.cloudflareaccess.com` (also the JWT issuer)   |
| `ACCESS_AUD`         | the application's AUD tag; a comma-separated list is accepted |
| `ACCESS_JWKS_URL`    | optional; default `<team domain>/cdn-cgi/access/certs`        |

Every URL goes through `safe_url::trim_url`: https, or http only when the
parsed host is exactly `localhost`, `127.0.0.1` or `[::1]`; userinfo, query,
fragment and trailing-dot hosts are refused.

Features: `verify` (default), `axum` (adds `middleware::require_identity`).

The crate is self-contained (no dependency on any other crate of the
workspace it lives in) so it can be lifted into its own repository unchanged.
Licence: Apache-2.0.
