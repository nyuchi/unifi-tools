use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use unifi_client::env::Env;
use unifi_client::tls::install_crypto_provider;
use unifi_poller::{Poller, PollerCfg};

/// One poll in its own task: a panic is logged and the loop carries on.
async fn guarded(p: Arc<Poller>, day: String) -> Option<(unifi_history::Tick, String)> {
    match tokio::spawn(async move {
        let mut d = day;
        let t = p.run_once(&mut d).await;
        (t, d)
    })
    .await
    {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!("a poll panicked and was skipped: {e}");
            None
        }
    }
}

fn usage() {
    println!(
        "unifi-poller {}\n\nUsage: unifi-poller [--once] [--env FILE] [--version]\n\n  (none)    sample every POLL_SECONDS (default 30) until stopped\n  --once    one sample, then exit (testing, cron)\n  --env F   also read KEY=value lines from F (development; the environment wins)\n\nConfiguration is environment variables; see .env.example.",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    // Flags only; nothing here is a security decision.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep: rust.lang.security.args.args
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("unifi-poller {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
        return;
    }
    install_crypto_provider();
    let env = match args.iter().position(|a| a == "--env").and_then(|i| args.get(i + 1)) {
        Some(f) => Env::with_file(Path::new(f)),
        None => Env::process(),
    };
    let poller = match PollerCfg::load(&env).and_then(Poller::new) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("configuration: {e}");
            std::process::exit(1);
        }
    };
    if poller.cfg.unifi.key.is_none() {
        tracing::error!(
            "No UniFi API key: set UNIFI_API_KEY_FILE (or UNIFI_API_KEY for development). Create one at unifi.ui.com (Settings > API Keys)."
        );
        std::process::exit(1);
    }
    let poller = Arc::new(poller);
    let mut day = String::new();
    let latest: std::sync::Arc<std::sync::Mutex<Option<unifi_history::Tick>>> = Default::default();
    if let Some(addr) = poller.cfg.metrics_addr.clone() {
        let l = latest.clone();
        tokio::spawn(async move {
            if let Err(e) = unifi_poller::serve_metrics(&addr, l).await {
                tracing::error!("{e}");
            }
        });
    }
    if args.iter().any(|a| a == "--once") {
        if let Some((t, _)) = guarded(poller, day).await {
            *latest.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
        }
        return;
    }
    tracing::info!(
        "starting: every {}s, {} service(s), {} probe host(s), webhook {}",
        poller.cfg.poll_seconds,
        poller.cfg.services.len(),
        poller.cfg.probes.len(),
        if poller.cfg.webhook.is_some() {
            "on"
        } else {
            "off (log only)"
        }
    );
    let mut ticker = tokio::time::interval(Duration::from_secs(poller.cfg.poll_seconds));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if let Some((t, d)) = guarded(poller.clone(), std::mem::take(&mut day)).await {
                    day = d;
                    *latest.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => break,
        }
    }
    tracing::info!("stopping");
}
