//! Configuration from the environment (the repo-root `.env` in development).

use std::path::PathBuf;

use bundu_access_jwt::AccessCfg;
use unifi_client::UnifiCfg;
use unifi_client::env::Env;
use unifi_history::norm_mac;
use unifi_history::probes::{self, ProbeSpec};

#[derive(Debug, Clone)]
pub struct DashConfig {
    pub listen_addr: String,
    /// Lower-case hostnames the dashboard answers to (DNS-rebinding guard), without port.
    pub allowed_hosts: Vec<String>,
    pub access: Option<AccessCfg>,
    pub oidc: Option<AccessCfg>,
    /// Hashed static bearer tokens (`bundu-static-tokens` format), for LAN use without an identity provider.
    pub bearer_file: Option<PathBuf>,
    /// Run without Cloudflare Access: only the Host and private-peer guards apply.
    pub lan_only: bool,
    /// Always mark the session cookie `Secure` (otherwise only behind `X-Forwarded-Proto: https`).
    pub cookie_secure: bool,
    /// First delay after a failed sign-in (ms); doubles with each consecutive failure up to 8 s.
    pub login_delay_ms: u64,
    /// Peer addresses of reverse proxies whose client-address header is believed (exact IPs). Empty: no header is ever trusted.
    pub trusted_proxies: Vec<std::net::IpAddr>,
    /// The header a trusted proxy sets with the real client address (`cf-connecting-ip`, `x-forwarded-for`, ...).
    pub client_ip_header: Option<String>,
    pub data_dir: PathBuf,
    /// Offline devices the owner accepted: normalised MACs.
    pub ignored_macs: Vec<String>,
    pub probes: Vec<ProbeSpec>,
    pub unifi: UnifiCfg,
}

impl DashConfig {
    pub fn load(env: &Env) -> Result<DashConfig, String> {
        let val = |k: &str| env.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let host = val("DASHBOARD_HOST").unwrap_or_else(|| "127.0.0.1".into());
        let port = val("DASHBOARD_PORT").unwrap_or_else(|| "4310".into());
        port.parse::<u16>()
            .map_err(|_| "DASHBOARD_PORT is not a port".to_string())?;
        let access = AccessCfg::load(&|k| env.get(k))?;
        let oidc = AccessCfg::load_oidc(&|k| env.get(k))?;
        if access.is_some() && oidc.is_some() {
            return Err("set either ACCESS_* or OIDC_*, not both".into());
        }
        let trusted_proxies = val("DASHBOARD_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| {
                p.parse::<std::net::IpAddr>()
                    .map_err(|_| "DASHBOARD_TRUSTED_PROXIES must be a comma list of IP addresses".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let client_ip_header = match val("DASHBOARD_CLIENT_IP_HEADER") {
            Some(h) => {
                let h = h.to_ascii_lowercase();
                if axum::http::HeaderName::from_bytes(h.as_bytes()).is_err() {
                    return Err("DASHBOARD_CLIENT_IP_HEADER is not a header name".into());
                }
                Some(h)
            }
            None => None,
        };
        if trusted_proxies.is_empty() != client_ip_header.is_none() {
            return Err("set DASHBOARD_TRUSTED_PROXIES and DASHBOARD_CLIENT_IP_HEADER together, or neither".into());
        }
        let lan_only = val("DASHBOARD_LAN_ONLY").is_some_and(|v| v == "true");
        Ok(DashConfig {
            listen_addr: format!("{host}:{port}"),
            allowed_hosts: val("DASHBOARD_ALLOWED_HOSTS")
                .unwrap_or_else(|| "localhost,127.0.0.1,[::1]".into())
                .split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
            access,
            oidc,
            bearer_file: val("DASHBOARD_BEARER_TOKENS_FILE").map(PathBuf::from),
            lan_only,
            trusted_proxies,
            client_ip_header,
            login_delay_ms: val("DASHBOARD_LOGIN_DELAY_MS")
                .and_then(|v| v.parse::<u64>().ok())
                .map_or(500, |v| v.clamp(1, 8_000)),
            cookie_secure: val("DASHBOARD_COOKIE_SECURE").is_some_and(|v| v == "true"),
            data_dir: PathBuf::from(val("DATA_DIR").unwrap_or_else(|| "data".into())),
            ignored_macs: val("IGNORED_MACS")
                .unwrap_or_default()
                .split(',')
                .map(norm_mac)
                .filter(|m| !m.is_empty())
                .collect(),
            probes: probes::parse(&env.get("PROBES").unwrap_or_default()),
            unifi: UnifiCfg::load(&|k| env.get(k), true)?,
        })
    }
}

impl DashConfig {
    pub fn auth_configured(&self) -> bool {
        self.access.is_some() || self.oidc.is_some() || self.bearer_file.is_some() || self.lan_only
    }

    pub fn listens_on_loopback(&self) -> bool {
        let host = self
            .listen_addr
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&self.listen_addr);
        matches!(host.trim_matches(['[', ']']), "localhost" | "::1") || host.starts_with("127.")
    }
}
