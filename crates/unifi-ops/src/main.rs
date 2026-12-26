use std::path::PathBuf;

use clap::{Parser, Subcommand};
use unifi_client::tls::install_crypto_provider;
use unifi_ops::common::{Ctx, Exit, Res};
use unifi_ops::{checks, history, keys, net};

/// Operator tooling for the home network. Reads UNIFI_API_KEY_FILE or
/// UNIFI_API_KEY (and the rest of the UniFi settings) from the environment and
/// from `--env FILE`. The key is never printed. A rejected key says so and how
/// to rotate it at unifi.ui.com.
#[derive(Parser)]
#[command(name = "unifi-ops", version)]
struct Cli {
    /// A KEY=value file layered under the environment (development).
    #[arg(long, global = true, default_value = ".env")]
    env: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Probe sites, hosts and devices of the Site Manager API.
    TestConnection,
    /// A call on the console's legacy API through the connector: METHOD rest/... [JSON]
    Connapi {
        method: String,
        path: String,
        body: Option<String>,
    },
    /// Service bindings between Apps (VLAN 20) and Workloads (VLAN 10): add, remove, list, check.
    Bind {
        #[arg(long)]
        dry_run: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Create the baseline VLAN segmentation policies ("list" prints only).
    BaselinePolicies {
        /// The baseline file (see examples/baseline.example.json).
        #[arg(long, default_value = "baseline.json")]
        config: PathBuf,
        #[arg(default_value = "build")]
        mode: String,
    },
    /// Create the Workloads (10) and Apps (20) networks and zones.
    CreateVlans {
        /// The baseline file (see examples/baseline.example.json).
        #[arg(long, default_value = "baseline.json")]
        config: PathBuf,
    },
    /// Prepare a UniFi site for monitoring: check, prepare, bind, settings (run with no arguments for usage).
    Monitoring {
        /// The monitoring config (default: UNIFI_MONITORING_CONFIG or unifi-monitoring.config.json).
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Exit 0 when GET <http://host:port/path> answers 200 (container HEALTHCHECK; no shell, no curl).
    Healthcheck { url: String },
    /// Token helpers for the static bearer mode: `token new` prints a token and its file line.
    Token {
        action: String,
        #[arg(default_value = "read")]
        tier: String,
        #[arg(default_value = "")]
        label: String,
    },
    /// Named API keys: list, add NAME, remove NAME, rename NAME NEW. Restart the service after.
    Keys {
        action: String,
        name: Option<String>,
        new_name: Option<String>,
        /// The key file the service reads.
        #[arg(long, default_value = keys::DEFAULT_FILE)]
        file: PathBuf,
        /// Where a new key is tested.
        #[arg(long, default_value = "https://api.ui.com")]
        api: String,
    },
    /// Housekeeping of the poller history: stats, compact or prune.
    History {
        action: String,
        #[arg(long, default_value = "data")]
        dir: PathBuf,
        #[arg(long, default_value_t = 90)]
        retain_days: u32,
    },
}

async fn run(cli: Cli) -> Res {
    let ctx = || Ctx::new(&cli.env);
    match cli.cmd {
        Cmd::TestConnection => checks::test_connection(&ctx()?).await,
        Cmd::Connapi { method, path, body } => checks::connapi(&ctx()?, &method, &path, body.as_deref()).await,
        Cmd::Bind { dry_run, args } => net::bind(&ctx()?, &args, dry_run).await,
        Cmd::BaselinePolicies { config, mode } => {
            net::baseline_policies(&ctx()?, &net::Baseline::load(&config)?, &mode).await
        }
        Cmd::CreateVlans { config } => net::create_vlans(&ctx()?, &net::Baseline::load(&config)?).await,
        Cmd::Monitoring { config, args } => {
            let c = ctx()?;
            let path = config
                .or_else(|| c.env.get("UNIFI_MONITORING_CONFIG").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from(unifi_monitoring::config::DEFAULT_CONFIG_PATH));
            let cfg = unifi_monitoring::Config::load(&path)?;
            match unifi_monitoring::cli::run(&c.unifi, &cfg, &c.env, &args).await? {
                0 => Ok(()),
                code => Err(Exit::new(code, "")),
            }
        }
        Cmd::Healthcheck { url } => unifi_ops::history::healthcheck(&url).await,
        Cmd::Token { action, tier, label } => unifi_ops::history::token(&action, &tier, &label),
        Cmd::Keys {
            action,
            name,
            new_name,
            file,
            api,
        } => match (action.as_str(), name, new_name) {
            ("list", None, None) => {
                for n in keys::list(&file)? {
                    println!("{n}");
                }
                Ok(())
            }
            ("add", Some(n), None) => {
                let seen = keys::add(&file, &api, &n, &keys::read_key()?).await?;
                println!("added \"{n}\"; it sees: {}", seen.join(", "));
                println!("restart the service to use it: systemctl restart unifi-mcp");
                Ok(())
            }
            ("remove", Some(n), None) => keys::remove(&file, &n),
            ("rename", Some(n), Some(to)) => keys::rename(&file, &n, &to),
            _ => Err(Exit::new(
                2,
                "usage: unifi-ops keys list | add NAME | remove NAME | rename NAME NEW",
            )),
        },
        Cmd::History {
            action,
            dir,
            retain_days,
        } => history::run(&dir, &action, retain_days),
    }
}

#[tokio::main]
async fn main() {
    install_crypto_provider();
    let cli = Cli::parse();
    if let Err(Exit { code, msg }) = run(cli).await {
        if !msg.is_empty() {
            eprintln!("{msg}");
        }
        std::process::exit(code);
    }
}
