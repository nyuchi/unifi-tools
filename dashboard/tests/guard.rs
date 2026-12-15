//! The skeleton's guards and routes, end to end through the router (no network).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use bundu_access_jwt::{AccessCfg, Verifier};
use tower::ServiceExt;
use unifi_client::env::Env;
use unifi_dashboard::guard::{hostname, is_private_peer};
use unifi_dashboard::{AppState, DashConfig, router};

fn app(extra: &[(&str, &str)], auth: bool) -> Router {
    unifi_client::tls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("dash-{}-{}", std::process::id(), extra.len()));
    let mut pairs = vec![
        ("UNIFI_API_KEY", "test-key-not-a-secret"),
        // Nothing listens here: these tests never reach a real UniFi.
        ("UNIFI_BASE_URL", "http://127.0.0.1:1"),
        ("DASHBOARD_ALLOWED_HOSTS", "dash.example.org,localhost"),
    ];
    pairs.extend_from_slice(extra);
    let dir_s = dir.to_string_lossy().into_owned();
    pairs.push(("DATA_DIR", dir_s.as_str()));
    let cfg = DashConfig::load(&Env::from_pairs(&pairs)).unwrap();
    let a = auth.then(|| {
        let c = AccessCfg::load(&|k| match k {
            "ACCESS_TEAM_DOMAIN" => Some("https://t.cloudflareaccess.com".into()),
            "ACCESS_AUD" => Some("aud".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        Arc::new(Verifier::new(
            &c,
            unifi_client::tls::http_client(std::time::Duration::from_secs(1)).unwrap(),
        ))
    });
    router(Arc::new(AppState::new(cfg).unwrap()), a, None)
}

async fn get(app: &Router, host: &str, peer: &str, path: &str) -> StatusCode {
    let mut req = Request::builder()
        .uri(path)
        .header("host", host)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer.parse::<IpAddr>().unwrap(), 5555)));
    app.clone().oneshot(req).await.unwrap().status()
}

#[test]
fn host_header_parsing_matches_the_astro_middleware() {
    assert_eq!(hostname("Dash.Example.org:4310"), "dash.example.org");
    assert_eq!(hostname("[::1]:4310"), "[::1]");
    assert_eq!(hostname("localhost"), "localhost");
    assert_eq!(hostname(""), "");
}

#[test]
fn private_peers_only() {
    for ok in [
        "127.0.0.1",
        "10.1.2.3",
        "10.99.3.204",
        "172.16.0.1",
        "172.31.255.255",
        "169.254.1.1",
        "::1",
        "fd12::1",
        "fe80::1",
        "::ffff:10.99.1.5",
    ] {
        assert!(is_private_peer(ok.parse().unwrap()), "{ok}");
    }
    for bad in [
        "8.8.8.8",
        "172.32.0.1",
        "172.15.0.1",
        "1.1.1.1",
        "2001:db8::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(!is_private_peer(bad.parse().unwrap()), "{bad}");
    }
}

#[tokio::test]
async fn the_host_and_peer_guards_wrap_every_route_including_healthz() {
    let a = app(&[("DASHBOARD_LAN_ONLY", "true")], false);
    assert_eq!(
        get(&a, "dash.example.org", "10.99.10.10", "/healthz").await,
        StatusCode::OK
    );
    assert_eq!(
        get(&a, "evil.example", "10.99.10.10", "/healthz").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        get(&a, "dash.example.org", "203.0.113.9", "/healthz").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&a, "", "10.99.10.10", "/healthz").await,
        StatusCode::MISDIRECTED_REQUEST
    );
}

#[tokio::test]
async fn lan_only_serves_the_index_and_the_history_api() {
    let a = app(&[("DASHBOARD_LAN_ONLY", "true")], false);
    assert_eq!(get(&a, "localhost", "127.0.0.1", "/").await, StatusCode::OK);
    assert_eq!(
        get(&a, "localhost", "127.0.0.1", "/api/history?range=6h").await,
        StatusCode::OK
    );
    assert_eq!(get(&a, "localhost", "127.0.0.1", "/nope").await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn without_access_and_without_lan_only_the_routes_fail_closed() {
    let a = app(&[], false);
    assert_eq!(get(&a, "localhost", "127.0.0.1", "/healthz").await, StatusCode::OK);
    assert_eq!(
        get(&a, "localhost", "127.0.0.1", "/").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        get(&a, "localhost", "127.0.0.1", "/api/overview").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn with_access_a_request_without_a_token_is_401_but_healthz_stays_open() {
    let a = app(&[], true);
    assert_eq!(get(&a, "localhost", "127.0.0.1", "/healthz").await, StatusCode::OK);
    assert_eq!(get(&a, "localhost", "127.0.0.1", "/").await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(&a, "localhost", "127.0.0.1", "/api/status").await,
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn config_rejects_hostile_access_urls() {
    let e = Env::from_pairs(&[
        ("UNIFI_API_KEY", "k"),
        ("ACCESS_TEAM_DOMAIN", "http://localhost.evil.example"),
        ("ACCESS_AUD", "a"),
    ]);
    assert!(DashConfig::load(&e).is_err());
}

#[tokio::test]
async fn bearer_mode_needs_a_known_token() {
    let tok = bundu_static_tokens::generate();
    let store = Arc::new(
        bundu_static_tokens::TokenStore::parse(&format!("{} read me\n", bundu_static_tokens::hash_token(&tok)))
            .unwrap(),
    );
    unifi_client::tls::install_crypto_provider();
    let env = Env::from_pairs(&[
        ("UNIFI_API_KEY", "k"),
        ("UNIFI_BASE_URL", "http://127.0.0.1:1"),
        ("DASHBOARD_ALLOWED_HOSTS", "localhost"),
    ]);
    let a = router(
        Arc::new(AppState::new(DashConfig::load(&env).unwrap()).unwrap()),
        None,
        Some(store),
    );
    let call = |auth: Option<String>| {
        let a = a.clone();
        async move {
            let mut b = Request::builder().uri("/").header("host", "localhost");
            if let Some(h) = auth {
                b = b.header("authorization", h);
            }
            let mut req = b.body(Body::empty()).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new("127.0.0.1".parse::<IpAddr>().unwrap(), 1)));
            a.oneshot(req).await.unwrap().status()
        }
    };
    // A page without credentials goes to the sign-in form; the JSON API answers 401.
    assert_eq!(call(None).await, StatusCode::SEE_OTHER);
    assert_eq!(call(Some("Bearer nope".into())).await, StatusCode::SEE_OTHER);
    assert_eq!(call(Some(format!("Bearer {tok}"))).await, StatusCode::OK);
}

#[test]
fn listening_off_loopback_needs_authentication() {
    let load = |pairs: &[(&str, &str)]| {
        let mut p = vec![("UNIFI_API_KEY", "k")];
        p.extend_from_slice(pairs);
        DashConfig::load(&Env::from_pairs(&p)).unwrap()
    };
    assert!(load(&[]).listens_on_loopback() && !load(&[]).auth_configured());
    let open = load(&[("DASHBOARD_HOST", "0.0.0.0")]);
    assert!(!open.listens_on_loopback() && !open.auth_configured());
    assert!(
        load(&[
            ("DASHBOARD_HOST", "0.0.0.0"),
            ("DASHBOARD_BEARER_TOKENS_FILE", "/run/secrets/t")
        ])
        .auth_configured()
    );
}

#[tokio::test]
async fn a_panicking_handler_becomes_a_500_and_the_service_keeps_answering() {
    use axum::routing::get;
    let app = Router::new()
        .route("/boom", get(|| async { panic!("a bad response upstream") }))
        .route("/ok", get(|| async { "ok" }))
        .layer(tower_http::catch_panic::CatchPanicLayer::new());
    let status = |p: &'static str| {
        let app = app.clone();
        async move {
            app.oneshot(Request::builder().uri(p).body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(status("/boom").await, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(status("/ok").await, StatusCode::OK);
}
