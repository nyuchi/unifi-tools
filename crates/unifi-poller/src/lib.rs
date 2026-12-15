//! The watchdog (replaces `scripts/poller.mjs`). Every `POLL_SECONDS` it
//! samples WAN/API health, device states, clients, WAN rates, gateway load,
//! public services and watched hosts, appends a tick to the history store and
//! returns alerts for transitions (not for every tick). State survives restarts
//! in `poller-state.json`, in the format the Node poller used.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use unifi_client::config::trim_url;
use unifi_client::env::Env;
use unifi_client::unifi::Target;
use unifi_client::{Unifi, UnifiCfg};
use unifi_history::probes::{self, ProbeSpec};
use unifi_history::store::{day_of, now_ms};
use unifi_history::tick::{ServiceSample, Tick};
use unifi_history::{Store, norm_mac};

pub const BACKUP_STALE_HOURS: i64 = 48;

#[derive(Debug, Clone)]
pub struct Service {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct PollerCfg {
    pub poll_seconds: u64,
    pub services: Vec<Service>,
    pub webhook: Option<String>,
    pub ignored_macs: HashSet<String>,
    pub probes: Vec<ProbeSpec>,
    pub data_dir: PathBuf,
    pub retain_days: u32,
    /// Prometheus `/metrics` and `/healthz` listener; unset means off.
    pub metrics_addr: Option<String>,
    pub unifi: UnifiCfg,
}

/// `Name|https://host,Name2|https://host2`
pub fn parse_services(raw: &str) -> Vec<Service> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            let mut p = s.splitn(2, '|').map(str::trim);
            let a = p.next().unwrap_or("");
            match p.next() {
                Some(url) if !url.is_empty() => Some(Service {
                    name: if a.is_empty() { url.into() } else { a.into() },
                    url: url.into(),
                }),
                Some(_) => None,
                // "https://host" alone names itself, as the Node poller did.
                None => Some(Service {
                    name: a.into(),
                    url: a.into(),
                }),
            }
        })
        .collect()
}

impl PollerCfg {
    pub fn load(env: &Env) -> Result<PollerCfg, String> {
        let val = |k: &str| env.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let webhook = match val("ALERT_WEBHOOK_URL") {
            // The webhook URL is itself a secret; it must be https (or loopback in tests).
            Some(u) => Some(trim_url(&u, "ALERT_WEBHOOK_URL")?),
            None => None,
        };
        Ok(PollerCfg {
            poll_seconds: val("POLL_SECONDS")
                .and_then(|v| v.parse().ok())
                .filter(|n| *n >= 5)
                .unwrap_or(30),
            services: parse_services(&val("SERVICES").unwrap_or_default()),
            webhook,
            ignored_macs: val("IGNORED_MACS")
                .unwrap_or_default()
                .split(',')
                .map(norm_mac)
                .filter(|m| !m.is_empty())
                .collect(),
            // Unset or empty PROBES means no host probes.
            probes: probes::parse(&env.get("PROBES").unwrap_or_default()),
            data_dir: PathBuf::from(val("DATA_DIR").unwrap_or_else(|| "data".into())),
            retain_days: val("HISTORY_RETAIN_DAYS").and_then(|v| v.parse().ok()).unwrap_or(90),
            metrics_addr: val("METRICS_LISTEN_ADDR"),
            unifi: UnifiCfg::load(&|k| env.get(k), true)?,
        })
    }
}

/// `poller-state.json`: what alerts compare against.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct State {
    #[serde(default)]
    pub services: BTreeMap<String, bool>,
    #[serde(default)]
    pub devices: BTreeMap<String, String>,
    #[serde(default)]
    pub wan: Option<bool>,
    #[serde(default)]
    pub backup_stale: Option<bool>,
}

impl State {
    pub fn load(path: &std::path::Path) -> State {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }
}

pub struct Poller {
    pub cfg: PollerCfg,
    pub unifi: Unifi,
    pub store: Store,
    http: reqwest::Client,
    hook: reqwest::Client,
}

async fn check_service(http: &reqwest::Client, url: &str) -> ServiceSample {
    let started = Instant::now();
    match http.get(url).send().await {
        Ok(r) => ServiceSample {
            ok: r.status().is_success(),
            ms: started.elapsed().as_millis() as u64,
            status: r.status().as_u16(),
            error: None,
        },
        Err(e) => ServiceSample {
            ok: false,
            ms: started.elapsed().as_millis() as u64,
            status: 0,
            // The reqwest error text can carry the URL; services are public, but strip it anyway.
            error: Some(e.without_url().to_string()),
        },
    }
}

impl Poller {
    pub fn new(cfg: PollerCfg) -> Result<Poller, String> {
        let unifi = Unifi::new(&cfg.unifi, None)?;
        Ok(Poller {
            store: Store::new(cfg.data_dir.clone()),
            http: unifi_client::tls::probe_client(Duration::from_secs(10))?,
            hook: unifi_client::tls::http_client(Duration::from_secs(10))?,
            unifi,
            cfg,
        })
    }

    pub fn state_path(&self) -> PathBuf {
        self.cfg.data_dir.join("poller-state.json")
    }

    /// One sample. Returns the tick and the alert texts for transitions.
    pub async fn tick(&self, state: &mut State, now: i64) -> (Tick, Vec<String>) {
        let mut alerts = Vec::new();
        let mut tick = Tick {
            t: rfc3339(now),
            ..Tick::default()
        };
        match self.sample_unifi(&mut tick, state, &mut alerts).await {
            Ok(()) => {
                tick.wan_ok = Some(true);
                if state.wan == Some(false) {
                    alerts.push("🟢 WAN/API reachable again".into());
                }
                state.wan = Some(true);
            }
            Err(e) => {
                tick.wan_ok = Some(false);
                if state.wan != Some(false) {
                    alerts.push(format!("🔴 WAN/API unreachable: {e}"));
                }
                state.wan = Some(false);
            }
        }
        for svc in &self.cfg.services {
            let r = check_service(&self.http, &svc.url).await;
            if let Some(prev) = state.services.get(&svc.name)
                && *prev != r.ok
            {
                alerts.push(if r.ok {
                    format!("🟢 service {} back up ({}ms)", svc.name, r.ms)
                } else {
                    format!(
                        "🔴 service {} DOWN ({})",
                        svc.name,
                        r.error.clone().unwrap_or_else(|| format!("HTTP {}", r.status))
                    )
                });
            }
            state.services.insert(svc.name.clone(), r.ok);
            tick.services.insert(svc.name.clone(), r);
        }
        if !self.cfg.probes.is_empty() {
            tick.probes = Some(probes::probe_hosts(&self.cfg.probes).await);
        }
        (tick, alerts)
    }

    async fn sample_unifi(&self, tick: &mut Tick, state: &mut State, alerts: &mut Vec<String>) -> Result<(), String> {
        let ids = self
            .unifi
            .resolve(&Target::default())
            .await
            .map_err(|e| e.to_string())?;
        let status = self.unifi.status().await.map_err(|e| e.to_string())?;
        tick.latency_ms = Some(status.latency_ms);
        let devices = self.unifi.devices(None).await.map_err(|e| e.to_string())?;
        tick.devices_total = Some(devices.len() as u32);
        tick.devices_online = Some(devices.iter().filter(|d| d.state == "online").count() as u32);
        for d in &devices {
            if let Some(prev) = state.devices.get(&d.mac)
                && *prev != d.state
                && !self.cfg.ignored_macs.contains(&norm_mac(&d.mac))
            {
                let icon = if d.state == "online" { "🟢" } else { "🔴" };
                let ip = if d.ip.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", d.ip)
                };
                alerts.push(format!("{icon} device {}{ip}: {prev} → {}", d.name, d.state));
            }
            state.devices.insert(d.mac.clone(), d.state.clone());
        }
        // Console extras for the dashboard's charts: best effort, never affects WAN state.
        tick.dev = Some(
            devices
                .iter()
                .map(|d| (norm_mac(&d.mac), u8::from(d.state == "online")))
                .collect(),
        );
        match tokio::try_join!(self.unifi.clients(&ids), self.unifi.device_stats(&ids)) {
            Ok((clients, stats)) => {
                tick.clients = Some(clients.len() as u32);
                tick.wifi = Some(clients.iter().filter(|c| c.kind == "WIRELESS").count() as u32);
                tick.wired = Some(clients.iter().filter(|c| c.kind == "WIRED").count() as u32);
                let mut by_net: BTreeMap<String, u32> = BTreeMap::new();
                for c in clients.iter().filter(|c| !c.network.is_empty()) {
                    *by_net.entry(c.network.clone()).or_insert(0) += 1;
                }
                tick.by_net = Some(by_net);
                if let Some(gw) = stats.iter().find(|s| s.wan.is_some()) {
                    let wan = gw.wan.as_ref();
                    tick.wan_rx = wan.and_then(|w| w.rx_bps);
                    tick.wan_tx = wan.and_then(|w| w.tx_bps);
                    tick.cpu = gw.cpu;
                    tick.mem = gw.mem;
                }
            }
            Err(e) => tracing::warn!("console extras unavailable: {e}"),
        }
        // Backup freshness.
        let hosts = self.unifi.hosts_raw().await.map_err(|e| e.to_string())?;
        let last = hosts
            .first()
            .and_then(|h| h.get("latestBackupTime"))
            .and_then(|v| v.as_str())
            .and_then(unifi_history::bucket::parse_ms);
        let stale = last.is_some_and(|l| now_ms() - l > BACKUP_STALE_HOURS * 3_600_000);
        if stale != state.backup_stale.unwrap_or(false) {
            alerts.push(if stale {
                format!("🟠 console backup is stale (older than {BACKUP_STALE_HOURS}h) — check auto-backup settings")
            } else {
                "🟢 console backup fresh again".into()
            });
        }
        state.backup_stale = Some(stale);
        Ok(())
    }

    /// POST alerts to the Slack-style webhook. Logs only; a failing hook never stops the poller.
    pub async fn send_alerts(&self, alerts: &[String]) {
        for a in alerts {
            tracing::error!("[alert] {a}");
            let Some(url) = &self.cfg.webhook else { continue };
            let body = serde_json::json!({"text": format!("UniFi home · {a}")});
            if let Err(e) = self.hook.post(url).json(&body).send().await {
                // Never print the error with its URL: the webhook URL is a secret.
                tracing::error!("[alert] webhook failed: {}", e.without_url());
            }
        }
    }

    /// One full cycle: tick, state, history, alerts, housekeeping on a new day.
    pub async fn run_once(&self, last_day: &mut String) -> Tick {
        let mut state = State::load(&self.state_path());
        let now = now_ms();
        let (tick, alerts) = self.tick(&mut state, now).await;
        if let Err(e) = state.save(&self.state_path()) {
            tracing::error!("cannot save state: {e}");
        }
        if let Err(e) = self.store.append(&tick) {
            tracing::error!("cannot append history: {e}");
        }
        self.send_alerts(&alerts).await;
        let day = day_of(now);
        if *last_day != day {
            {
                match self.store.compact(now) {
                    Ok(n) if n > 0 => tracing::info!("compacted {n} day file(s)"),
                    Err(e) => tracing::error!("compaction failed: {e}"),
                    _ => {}
                }
                if self.cfg.retain_days > 0
                    && let Err(e) = self.store.prune(self.cfg.retain_days, now)
                {
                    tracing::error!("prune failed: {e}");
                }
            }
            *last_day = day;
        }
        let up: HashMap<bool, usize> = tick.services.values().fold(HashMap::new(), |mut m, s| {
            *m.entry(s.ok).or_insert(0) += 1;
            m
        });
        tracing::info!(
            "[tick] wan={:?} latency={:?}ms devices={:?}/{:?} services={}/{}",
            tick.wan_ok,
            tick.latency_ms,
            tick.devices_online,
            tick.devices_total,
            up.get(&true).copied().unwrap_or(0),
            self.cfg.services.len()
        );
        tick
    }
}

fn rfc3339(ms: i64) -> String {
    let d = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    d.format(&time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
    ))
    .unwrap_or_default()
}

/// Prometheus text exposition (format 0.0.4) of the latest tick, so any
/// monitoring stack can scrape the poller. Metric names are generic
/// (`unifi_*`), values are the last sample, and a missing value is omitted.
pub fn render_metrics(t: &Tick) -> String {
    let mut o = String::new();
    let mut g = |name: &str, help: &str, v: Option<f64>, labels: &str| {
        if let Some(v) = v {
            o.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name}{labels} {v}\n"
            ));
        }
    };
    let b = |x: Option<bool>| x.map(|b| if b { 1.0 } else { 0.0 });
    g(
        "unifi_api_up",
        "1 when the UniFi cloud API answered on the last poll.",
        b(t.wan_ok),
        "",
    );
    g(
        "unifi_api_latency_ms",
        "Latency of one Site Manager call, milliseconds.",
        t.latency_ms.map(|v| v as f64),
        "",
    );
    g(
        "unifi_devices_online",
        "Devices reported online.",
        t.devices_online.map(f64::from),
        "",
    );
    g(
        "unifi_devices_total",
        "Devices known to the console.",
        t.devices_total.map(f64::from),
        "",
    );
    g("unifi_clients", "Connected clients.", t.clients.map(f64::from), "");
    g(
        "unifi_clients_wifi",
        "Connected wireless clients.",
        t.wifi.map(f64::from),
        "",
    );
    g(
        "unifi_clients_wired",
        "Connected wired clients.",
        t.wired.map(f64::from),
        "",
    );
    g(
        "unifi_wan_rx_bytes_per_second",
        "WAN download rate, bytes per second.",
        t.wan_rx,
        "",
    );
    g(
        "unifi_wan_tx_bytes_per_second",
        "WAN upload rate, bytes per second.",
        t.wan_tx,
        "",
    );
    g("unifi_gateway_cpu_percent", "Gateway CPU use, percent.", t.cpu, "");
    g(
        "unifi_gateway_memory_percent",
        "Gateway memory use, percent.",
        t.mem,
        "",
    );
    for (name, s) in &t.services {
        let l = format!("{{service=\"{}\"}}", name.replace('\\', "\\\\").replace('"', "\\\""));
        g(
            "unifi_service_up",
            "1 when the monitored public service answered 2xx.",
            Some(if s.ok { 1.0 } else { 0.0 }),
            &l,
        );
        g(
            "unifi_service_response_ms",
            "Response time of the monitored service, milliseconds.",
            Some(s.ms as f64),
            &l,
        );
    }
    for h in t.probes.iter().flatten() {
        for p in &h.ports {
            let l = format!(
                "{{host=\"{}\",port=\"{}\"}}",
                h.name.replace('\\', "\\\\").replace('"', "\\\""),
                p.port
            );
            g(
                "unifi_probe_up",
                "1 when the TCP port accepted a connection.",
                Some(if p.ok { 1.0 } else { 0.0 }),
                &l,
            );
        }
    }
    o
}

/// Serve `/metrics` and `/healthz` on `addr` (loopback by default) from the shared latest tick.
pub async fn serve_metrics(addr: &str, latest: std::sync::Arc<std::sync::Mutex<Option<Tick>>>) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    loop {
        let Ok((mut s, _)) = l.accept().await else { continue };
        let latest = latest.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(0);
            let first = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let (status, ctype, body) = if first.starts_with("GET /metrics") {
                let t = latest.lock().unwrap_or_else(|e| e.into_inner()).clone();
                (
                    "200 OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    t.as_ref().map(render_metrics).unwrap_or_default(),
                )
            } else if first.starts_with("GET /healthz") {
                ("200 OK", "text/plain", "ok".to_string())
            } else {
                ("404 Not Found", "text/plain", "not found".to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });
    }
}
