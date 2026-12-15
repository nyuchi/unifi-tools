//! Configuration: environment variables only. Secrets are never values here:
//! the UniFi API key is the path of a file (`UNIFI_API_KEY_FILE`, systemd
//! `LoadCredential` style), read each time it is used.

use std::path::PathBuf;

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl From<String> for ConfigError {
    fn from(s: String) -> Self {
        ConfigError(s)
    }
}

type Result<T> = std::result::Result<T, ConfigError>;

#[allow(dead_code)]
fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(ConfigError(msg.into()))
}

pub use bundu_access_jwt::AccessCfg;
pub use unifi_client::config::{csv, host_authority, parse_num, trim_url};
pub use unifi_client::{BIND_PREFIX, KeySource, SecretFile, UnifiCfg};

#[derive(Debug, Clone)]
pub struct Config {
    pub listen_addr: String,
    pub metrics_addr: Option<String>,
    /// The public URL of the MCP endpoint, e.g. `https://unifi-mcp.example.com/mcp`.
    pub resource_url: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub access: Option<AccessCfg>,
    /// A generic OIDC provider (issuer, audience, JWKS), instead of Cloudflare Access.
    pub oidc: Option<AccessCfg>,
    /// File of hashed static bearer tokens (`bundu-static-tokens` format).
    pub bearer_file: Option<PathBuf>,
    /// Lower-cased emails granted the write tier / the admin tier.
    pub write_emails: Vec<String>,
    pub admin_emails: Vec<String>,
    /// OIDC subjects granted write / admin (the preferred mapping in generic OIDC mode).
    pub write_subs: Vec<String>,
    pub admin_subs: Vec<String>,
    pub writes_enabled: bool,
    pub unifi: UnifiCfg,
    pub audit_file: Option<PathBuf>,
    pub rate_user_per_min: u32,
    pub rate_write_per_min: u32,
}

impl Config {
    /// Build the config from a lookup function (the process environment in
    /// `main`, a map in tests).
    pub fn load(get: &dyn Fn(&str) -> Option<String>) -> Result<Config> {
        let val = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());

        let resource_url = match val("MCP_RESOURCE_URL") {
            Some(u) => Some(trim_url(&u, "MCP_RESOURCE_URL")?),
            None => None,
        };
        let mut allowed_hosts = vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()];
        if let Some(h) = resource_url.as_deref().and_then(host_authority) {
            allowed_hosts.push(h);
        }
        if let Some(extra) = val("MCP_ALLOWED_HOSTS") {
            allowed_hosts.extend(csv(&extra));
        }

        let access = AccessCfg::load(get).map_err(ConfigError)?;
        let oidc = AccessCfg::load_oidc(get).map_err(ConfigError)?;
        let bearer_file = val("MCP_BEARER_TOKENS_FILE").map(PathBuf::from);
        if access.is_some() && oidc.is_some() {
            return err("set either ACCESS_* (Cloudflare Access) or OIDC_*, not both");
        }

        let emails = |k: &str| -> Vec<String> {
            val(k)
                .map(|v| csv(&v))
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.to_ascii_lowercase())
                .collect()
        };

        let unifi = UnifiCfg::load(get, false).map_err(ConfigError)?;

        Ok(Config {
            listen_addr: val("LISTEN_ADDR").unwrap_or_else(|| "127.0.0.1:4311".to_string()),
            metrics_addr: val("METRICS_LISTEN_ADDR"),
            resource_url,
            allowed_hosts,
            access,
            oidc,
            bearer_file,
            write_emails: emails("UNIFI_WRITE_EMAILS"),
            admin_emails: emails("UNIFI_ADMIN_EMAILS"),
            write_subs: val("UNIFI_WRITE_SUBS").map(|v| csv(&v)).unwrap_or_default(),
            admin_subs: val("UNIFI_ADMIN_SUBS").map(|v| csv(&v)).unwrap_or_default(),
            writes_enabled: val("UNIFI_WRITES_ENABLED").is_some_and(|v| v == "true"),
            unifi,
            audit_file: val("UNIFI_AUDIT_FILE").map(PathBuf::from),
            rate_user_per_min: parse_num("RATE_LIMIT_USER_PER_MIN", val("RATE_LIMIT_USER_PER_MIN"), 60u32, 1)?,
            rate_write_per_min: parse_num("RATE_LIMIT_WRITE_PER_MIN", val("RATE_LIMIT_WRITE_PER_MIN"), 6u32, 1)?,
        })
    }

    /// The OAuth issuer advertised in the protected-resource metadata.
    pub fn issuer(&self) -> Option<String> {
        self.access
            .as_ref()
            .or(self.oidc.as_ref())
            .map(|a| a.team_domain.clone())
    }

    /// True when some authentication is configured.
    pub fn auth_configured(&self) -> bool {
        self.access.is_some() || self.oidc.is_some() || self.bearer_file.is_some()
    }

    /// The listen address is loopback.
    pub fn listens_on_loopback(&self) -> bool {
        let host = self
            .listen_addr
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&self.listen_addr);
        matches!(host.trim_matches(['[', ']']), "localhost" | "127.0.0.1" | "::1") || host.starts_with("127.")
    }

    /// The OAuth protected-resource metadata URL, for the 401 challenge.
    pub fn metadata_url(&self) -> Option<String> {
        let r = self.resource_url.as_ref()?;
        let (scheme, rest) = r.split_once("://")?;
        let host = rest.split('/').next()?;
        Some(format!("{scheme}://{host}/.well-known/oauth-protected-resource"))
    }
}
