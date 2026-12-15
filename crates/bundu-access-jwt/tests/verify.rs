//! The verifier against a local JWKS: a good token, and every way to be refused.

use std::sync::OnceLock;

use axum::Router;
use bundu_access_jwt::{AccessCfg, AuthError, Verifier};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};

const TEAM: &str = "https://team.cloudflareaccess.com";
const AUD: &str = "aud-tag-1";

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n =
            (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

struct Key {
    enc: EncodingKey,
    jwk: Value,
}

fn key(kid: &str) -> Key {
    let k = rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048).unwrap();
    let der = k.to_pkcs1_der().unwrap();
    Key {
        enc: EncodingKey::from_rsa_der(der.as_bytes()),
        jwk: json!({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": b64(&k.n().to_be_bytes_trimmed_vartime()), "e": b64(&k.e().to_be_bytes_trimmed_vartime())}),
    }
}

fn keys() -> &'static (Key, Key) {
    static K: OnceLock<(Key, Key)> = OnceLock::new();
    K.get_or_init(|| (key("k1"), key("rogue")))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn sign(k: &Key, kid: &str, claims: &Value) -> String {
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(kid.into());
    jsonwebtoken::encode(&h, claims, &k.enc).unwrap()
}

fn claims(email: Option<&str>, aud: &str, iss: &str, exp: i64) -> Value {
    let mut c = json!({"iss": iss, "aud": [aud], "sub": "sub-1", "exp": exp});
    if let Some(e) = email {
        c["email"] = json!(e);
    }
    c
}

async fn verifier() -> Verifier {
    let jwks = json!({"keys": [keys().0.jwk.clone()]});
    let app = Router::new().fallback(move || {
        let j = jwks.clone();
        async move { axum::Json(j) }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = AccessCfg::load(&|k| match k {
        "ACCESS_TEAM_DOMAIN" => Some(TEAM.into()),
        "ACCESS_AUD" => Some(AUD.into()),
        "ACCESS_JWKS_URL" => Some(format!("http://{addr}/certs")),
        _ => None,
    })
    .unwrap()
    .unwrap();
    Verifier::new(&cfg, reqwest::Client::new())
}

#[tokio::test]
async fn a_valid_token_yields_the_email_and_every_forgery_is_refused() {
    let v = verifier().await;
    let good = sign(&keys().0, "k1", &claims(Some("a@example.org"), AUD, TEAM, now() + 600));
    let c = v.verify(&good).await.unwrap();
    assert_eq!(c["email"], "a@example.org");

    let cases: Vec<(String, AuthError)> = vec![
        (
            sign(&keys().0, "k1", &claims(Some("a@example.org"), AUD, TEAM, now() - 600)),
            AuthError::Expired,
        ),
        (
            sign(
                &keys().0,
                "k1",
                &claims(Some("a@example.org"), "other", TEAM, now() + 600),
            ),
            AuthError::BadAudience,
        ),
        (
            sign(
                &keys().0,
                "k1",
                &claims(Some("a@example.org"), AUD, "https://evil.example", now() + 600),
            ),
            AuthError::BadIssuer,
        ),
        (
            sign(&keys().1, "k1", &claims(Some("a@example.org"), AUD, TEAM, now() + 600)),
            AuthError::BadSignature,
        ),
        (
            sign(
                &keys().1,
                "unknown-kid",
                &claims(Some("a@example.org"), AUD, TEAM, now() + 600),
            ),
            AuthError::UnknownKid,
        ),
        ("not.a.jwt".into(), AuthError::Malformed),
    ];
    for (tok, want) in cases {
        assert_eq!(v.verify(&tok).await.unwrap_err(), want);
    }
}

#[tokio::test]
async fn hs256_is_refused_and_the_header_forms_work() {
    let v = verifier().await;
    let hs = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims(Some("a@example.org"), AUD, TEAM, now() + 600),
        &EncodingKey::from_secret(b"s"),
    )
    .unwrap();
    assert_eq!(v.verify(&hs).await.unwrap_err(), AuthError::BadAlgorithm);

    let good = sign(&keys().0, "k1", &claims(Some("a@example.org"), AUD, TEAM, now() + 600));
    let mut h = http::HeaderMap::new();
    assert_eq!(v.authenticate(&h).await.unwrap_err(), AuthError::MissingToken);
    h.insert("cf-access-jwt-assertion", good.parse().unwrap());
    assert_eq!(
        v.authenticate(&h).await.unwrap().email.as_deref(),
        Some("a@example.org")
    );
    let mut h = http::HeaderMap::new();
    h.insert("authorization", format!("Bearer {good}").parse().unwrap());
    assert_eq!(v.authenticate(&h).await.unwrap().subject, "a@example.org");
    // A service token has no email: the subject falls back to the sub claim.
    let svc = sign(&keys().0, "k1", &claims(None, AUD, TEAM, now() + 600));
    let mut h = http::HeaderMap::new();
    h.insert("cf-access-jwt-assertion", svc.parse().unwrap());
    let c = v.authenticate(&h).await.unwrap();
    assert!(c.email.is_none());
    assert_eq!(c.subject, "sub-1");
}

#[tokio::test]
async fn oidc_mode_accepts_rs256_and_still_refuses_hs256() {
    let jwks = json!({"keys": [keys().0.jwk.clone()]});
    let app = Router::new().fallback(move || {
        let j = jwks.clone();
        async move { axum::Json(j) }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = AccessCfg::load_oidc(&|k| match k {
        "OIDC_ISSUER" => Some("https://id.example.org".into()),
        "OIDC_AUDIENCE" => Some("my-aud".into()),
        "OIDC_JWKS_URL" => Some(format!("http://{addr}/jwks")),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert_eq!(cfg.jwks_url, format!("http://{addr}/jwks"));
    let v = Verifier::oidc(&cfg, reqwest::Client::new());
    let good = sign(
        &keys().0,
        "k1",
        &claims(Some("a@example.org"), "my-aud", "https://id.example.org", now() + 600),
    );
    assert_eq!(v.verify(&good).await.unwrap()["email"], "a@example.org");
    let hs = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims(None, "my-aud", "https://id.example.org", now() + 600),
        &EncodingKey::from_secret(b"s"),
    )
    .unwrap();
    assert_eq!(v.verify(&hs).await.unwrap_err(), AuthError::BadAlgorithm);
    assert!(AccessCfg::load_oidc(&|k| (k == "OIDC_ISSUER").then(|| "https://id.example.org".into())).is_err());
    assert!(
        AccessCfg::load_oidc(&|k| match k {
            "OIDC_ISSUER" => Some("http://127.0.0.1@evil.example".into()),
            "OIDC_AUDIENCE" => Some("a".into()),
            _ => None,
        })
        .is_err()
    );
}

#[tokio::test]
async fn oidc_issuer_mismatch_fails() {
    let jwks = json!({"keys": [keys().0.jwk.clone()]});
    let app = Router::new().fallback(move || {
        let j = jwks.clone();
        async move { axum::Json(j) }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = AccessCfg::load_oidc(&|k| match k {
        "OIDC_ISSUER" => Some("https://id.example.org".into()),
        "OIDC_AUDIENCE" => Some("my-aud".into()),
        "OIDC_JWKS_URL" => Some(format!("http://{addr}/jwks")),
        _ => None,
    })
    .unwrap()
    .unwrap();
    let v = Verifier::oidc(&cfg, reqwest::Client::new());
    let other = sign(
        &keys().0,
        "k1",
        &claims(
            Some("a@example.org"),
            "my-aud",
            "https://other-tenant.example.org",
            now() + 600,
        ),
    );
    assert_eq!(v.verify(&other).await.unwrap_err(), AuthError::BadIssuer);
}

// ---- ES256 (generic OIDC mode) ----

struct EcKey {
    enc: EncodingKey,
    jwk: Value,
}

fn ec_key(kid: &str) -> EcKey {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    let der =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref()).unwrap();
    // Uncompressed point: 0x04 || x (32 bytes) || y (32 bytes).
    let pt = pair.public_key().as_ref();
    EcKey {
        enc: EncodingKey::from_ec_der(der.as_ref()),
        jwk: json!({"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid, "x": b64(&pt[1..33]), "y": b64(&pt[33..65])}),
    }
}

async fn oidc_verifier(jwks: Value) -> Verifier {
    let app = Router::new().fallback(move || {
        let j = jwks.clone();
        async move { axum::Json(j) }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = AccessCfg::load_oidc(&|k| match k {
        "OIDC_ISSUER" => Some("https://id.example.org".into()),
        "OIDC_AUDIENCE" => Some("my-aud".into()),
        "OIDC_JWKS_URL" => Some(format!("http://{addr}/jwks")),
        _ => None,
    })
    .unwrap()
    .unwrap();
    Verifier::oidc(&cfg, reqwest::Client::new())
}

fn sign_es(k: &EcKey, kid: &str, c: &Value) -> String {
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some(kid.into());
    jsonwebtoken::encode(&h, c, &k.enc).unwrap()
}

#[tokio::test]
async fn es256_is_accepted_in_oidc_mode_only_and_hostile_tokens_never_panic() {
    let good_key = ec_key("ec1");
    let rogue = ec_key("ec1");
    let v = oidc_verifier(json!({"keys": [good_key.jwk.clone()]})).await;
    let c = claims(Some("a@example.org"), "my-aud", "https://id.example.org", now() + 600);
    let tok = sign_es(&good_key, "ec1", &c);
    assert_eq!(v.verify(&tok).await.unwrap()["email"], "a@example.org");
    // Signed by another key under the same kid, or expired, or the wrong audience.
    assert_eq!(
        v.verify(&sign_es(&rogue, "ec1", &c)).await.unwrap_err(),
        AuthError::BadSignature
    );
    let expired = claims(Some("a@example.org"), "my-aud", "https://id.example.org", now() - 600);
    assert_eq!(
        v.verify(&sign_es(&good_key, "ec1", &expired)).await.unwrap_err(),
        AuthError::Expired
    );
    let other_aud = claims(Some("a@example.org"), "other", "https://id.example.org", now() + 600);
    assert_eq!(
        v.verify(&sign_es(&good_key, "ec1", &other_aud)).await.unwrap_err(),
        AuthError::BadAudience
    );
    // Hostile tokens: truncated, garbage signature, non-ASCII, huge, and an ES256 header over an RSA JWK.
    let (head, rest) = tok.split_once('.').unwrap();
    let (payload, _sig) = rest.split_once('.').unwrap();
    for bad in [
        format!("{head}.{payload}."),
        format!("{head}.{payload}.AAAA"),
        format!("{head}.{payload}.{}", "é".repeat(5000)),
        format!("{head}.{}.{}", "A".repeat(100_000), "B".repeat(100_000)),
        tok[..tok.len() / 2].to_string(),
        "é.é.é".to_string(),
        "....".to_string(),
        String::new(),
    ] {
        assert!(v.verify(&bad).await.is_err());
    }
    // A JWKS that holds a malformed EC key (no x or y) is an error, not a panic.
    let broken = oidc_verifier(json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "ec1", "alg": "ES256"}]})).await;
    assert!(broken.verify(&tok).await.is_err());
    // The Access verifier stays RS256 only.
    let rs = verifier().await;
    assert_eq!(rs.verify(&tok).await.unwrap_err(), AuthError::BadAlgorithm);
}
