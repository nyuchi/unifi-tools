use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use unifi_client::tls::{http_client, install_crypto_provider};
use unifi_mcp::auth::Authenticator;
use unifi_mcp::config::Config;
use unifi_mcp::metrics::Metrics;
use unifi_mcp::server;
use unifi_mcp::state::AppState;

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}

async fn run() -> Result<(), String> {
    // Flags only (--check, --version); nothing here is a security decision.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep: rust.lang.security.args.args
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("unifi-mcp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "unifi-mcp {}\n\nUsage: unifi-mcp [--check [--probe]] [--version]\n\nWith no argument it serves. All configuration is environment variables; see the README.\n  --check   read the configuration and say what is configured, then exit\n  --probe   with --check: also make one read-only request to UniFi",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    install_crypto_provider();
    let cfg = Config::load(&|k| std::env::var(k).ok()).map_err(|e| format!("configuration: {e}"))?;
    let state = Arc::new(AppState::new(cfg, Arc::new(Metrics::default()))?);
    if args.iter().any(|a| a == "--check") {
        let probe = args.iter().any(|a| a == "--probe");
        if !unifi_mcp::check::run(&state, probe).await {
            std::process::exit(1);
        }
        return Ok(());
    }

    let (w, a) = (&state.cfg.write_emails, &state.cfg.admin_emails);
    let auth = if let Some(cfg) = &state.cfg.access {
        Some(Arc::new(Authenticator::new(
            cfg,
            w,
            a,
            http_client(Duration::from_secs(10))?,
        )))
    } else if let Some(cfg) = &state.cfg.oidc {
        Some(Arc::new(Authenticator::oidc(
            cfg,
            unifi_mcp::auth::TierLists {
                write_emails: w.clone(),
                admin_emails: a.clone(),
                write_subs: state.cfg.write_subs.clone(),
                admin_subs: state.cfg.admin_subs.clone(),
            },
            http_client(Duration::from_secs(10))?,
        )))
    } else if let Some(f) = &state.cfg.bearer_file {
        let text = std::fs::read_to_string(f)
            .map_err(|e| format!("cannot read MCP_BEARER_TOKENS_FILE {}: {:?}", f.display(), e.kind()))?;
        let store = bundu_static_tokens::TokenStore::parse(&text)?;
        if store.is_empty() {
            return Err(format!("MCP_BEARER_TOKENS_FILE {} holds no tokens", f.display()));
        }
        Some(Arc::new(Authenticator::bearer(store)))
    } else {
        tracing::warn!("no authentication configured (ACCESS_*, OIDC_* or MCP_BEARER_TOKENS_FILE): /mcp answers 503");
        None
    };
    // Safe default: a service without authentication only listens on loopback.
    if !state.cfg.auth_configured() && !state.cfg.listens_on_loopback() {
        return Err(format!(
            "refusing to listen on {} without authentication: configure ACCESS_*, OIDC_* or MCP_BEARER_TOKENS_FILE, or listen on 127.0.0.1",
            state.cfg.listen_addr
        ));
    }
    if !state.unifi.key_file_set() {
        tracing::warn!("UNIFI_API_KEY_FILE is not set: UniFi tools answer with a clear error until it is");
    }
    tracing::info!(writes_enabled = state.cfg.writes_enabled, "starting");

    let ct = CancellationToken::new();
    let app = server::router(state.clone(), auth, ct.clone());
    let listener = tokio::net::TcpListener::bind(&state.cfg.listen_addr)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", state.cfg.listen_addr))?;
    tracing::info!(listen = %state.cfg.listen_addr, "listening");

    let metrics_task = if let Some(addr) = state.cfg.metrics_addr.clone() {
        let l = tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
        let app = server::metrics_router(state.clone());
        let ctm = ct.clone();
        Some(tokio::spawn(async move {
            let _ = axum::serve(l, app)
                .with_graceful_shutdown(async move { ctm.cancelled().await })
                .await;
        }))
    } else {
        None
    };

    let ct_main = ct.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            ct_main.cancel();
        })
        .await
        .map_err(|e| e.to_string())?;
    ct.cancel();
    if let Some(t) = metrics_task {
        let _ = t.await;
    }
    Ok(())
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
