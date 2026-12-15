use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bundu_access_jwt::Verifier;
use unifi_client::env::Env;
use unifi_client::tls::{http_client, install_crypto_provider};
use unifi_dashboard::{AppState, DashConfig, router};

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

async fn run() -> Result<(), String> {
    // Flags only; nothing here is a security decision.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep: rust.lang.security.args.args
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("unifi-dashboard {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "unifi-dashboard {}\n\nUsage: unifi-dashboard [--env FILE] [--version]\n\nConfiguration is environment variables; see .env.example.",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    install_crypto_provider();
    let env = match args.iter().position(|a| a == "--env").and_then(|i| args.get(i + 1)) {
        Some(f) => Env::with_file(Path::new(f)),
        None => Env::process(),
    };
    let cfg = DashConfig::load(&env).map_err(|e| format!("configuration: {e}"))?;
    // Safe default: without authentication (or the explicit LAN-only switch) only loopback.
    if !cfg.auth_configured() && !cfg.listens_on_loopback() {
        return Err(format!(
            "refusing to listen on {} without authentication: set ACCESS_*, OIDC_*, DASHBOARD_BEARER_TOKENS_FILE or DASHBOARD_LAN_ONLY=true, or listen on 127.0.0.1",
            cfg.listen_addr
        ));
    }
    let http = || http_client(Duration::from_secs(10));
    let auth = if let Some(a) = &cfg.access {
        Some(Arc::new(Verifier::new(a, http()?)))
    } else if let Some(a) = &cfg.oidc {
        Some(Arc::new(Verifier::oidc(a, http()?)))
    } else {
        None
    };
    let tokens = match &cfg.bearer_file {
        Some(f) => {
            let text = std::fs::read_to_string(f).map_err(|e| {
                format!(
                    "cannot read DASHBOARD_BEARER_TOKENS_FILE {}: {:?}",
                    f.display(),
                    e.kind()
                )
            })?;
            Some(Arc::new(bundu_static_tokens::TokenStore::parse(&text)?))
        }
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(&cfg.listen_addr)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.listen_addr))?;
    tracing::info!(listen = %cfg.listen_addr, "listening");
    let app = router(Arc::new(AppState::new(cfg)?), auth, tokens);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(false)
        .init();
    if let Err(e) = run().await {
        tracing::error!("{e}");
        std::process::exit(1);
    }
}
