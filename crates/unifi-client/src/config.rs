//! Client configuration. The API key is a file (`UNIFI_API_KEY_FILE`, systemd
//! `LoadCredential` style) read on every use; the CLI and the poller also take
//! an inline `UNIFI_API_KEY` for development. Neither ever appears in a `Debug`
//! print.

use std::path::PathBuf;
use std::time::Duration;

/// A secret held in a file; the value never appears in a `Debug` print.
#[derive(Clone)]
pub struct SecretFile {
    pub path: PathBuf,
}

impl std::fmt::Debug for SecretFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretFile({})", self.path.display())
    }
}

impl SecretFile {
    /// The trimmed content. The error names the path, never the content.
    pub async fn read(&self) -> Result<String, String> {
        let raw = tokio::fs::read_to_string(&self.path)
            .await
            .map_err(|e| format!("cannot read secret file {}: {e}", self.path.display()))?;
        let value = raw.trim().to_string();
        if value.is_empty() {
            return Err(format!("secret file {} is empty", self.path.display()));
        }
        Ok(value)
    }
}

/// Where the API key comes from.
#[derive(Clone)]
pub enum KeySource {
    File(SecretFile),
    /// A key held in memory (development `.env` only). Redacted in `Debug`.
    Inline(String),
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeySource::File(s) => write!(f, "{s:?}"),
            KeySource::Inline(_) => f.write_str("Inline(redacted)"),
        }
    }
}

impl KeySource {
    pub async fn read(&self) -> Result<String, String> {
        match self {
            KeySource::File(f) => f.read().await,
            KeySource::Inline(v) => Ok(v.clone()),
        }
    }
}

/// Prefix of every firewall policy the service-binding tools may create or delete.
pub const BIND_PREFIX: &str = "bind: ";

#[derive(Debug, Clone)]
pub struct UnifiCfg {
    /// Base URL, no trailing slash. `https://api.ui.com` unless testing.
    pub base_url: String,
    pub key: Option<KeySource>,
    /// Used only when several consoles/sites exist and a read names none.
    pub default_host_id: Option<String>,
    pub default_site_id: Option<String>,
    /// Requests per minute per console (the cloud limit is 100).
    pub console_rpm: u32,
    pub timeout: Duration,
    pub max_bytes: usize,
}

impl UnifiCfg {
    /// The UniFi settings from a lookup function. `allow_inline_key` lets the
    /// CLI and poller use `UNIFI_API_KEY` when no key file is named.
    pub fn load(get: &dyn Fn(&str) -> Option<String>, allow_inline_key: bool) -> Result<UnifiCfg, String> {
        let val = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let key = match (val("UNIFI_API_KEY_FILE"), val("UNIFI_API_KEY")) {
            (Some(p), _) => Some(KeySource::File(SecretFile { path: PathBuf::from(p) })),
            (None, Some(k)) if allow_inline_key => Some(KeySource::Inline(k)),
            _ => None,
        };
        Ok(UnifiCfg {
            base_url: match val("UNIFI_BASE_URL") {
                Some(u) => trim_url(&u, "UNIFI_BASE_URL")?,
                None => "https://api.ui.com".to_string(),
            },
            key,
            default_host_id: val("UNIFI_DEFAULT_HOST_ID").or_else(|| val("UNIFI_HOST_ID")),
            default_site_id: val("UNIFI_DEFAULT_SITE_ID"),
            console_rpm: parse_num("UNIFI_CONSOLE_RPM", val("UNIFI_CONSOLE_RPM"), 90u32, 1)?,
            timeout: Duration::from_secs(parse_num("UNIFI_TIMEOUT_SECS", val("UNIFI_TIMEOUT_SECS"), 15u64, 1)?),
            max_bytes: parse_num("UNIFI_MAX_BYTES", val("UNIFI_MAX_BYTES"), 4_194_304usize, 1_024)?,
        })
    }
}

pub fn parse_num<T: std::str::FromStr + PartialOrd>(
    name: &str,
    raw: Option<String>,
    default: T,
    min: T,
) -> Result<T, String> {
    match raw {
        None => Ok(default),
        Some(v) => {
            let n: T = v.trim().parse().map_err(|_| format!("{name} is not a valid number"))?;
            if n < min {
                return Err(format!("{name} is below its minimum"));
            }
            Ok(n)
        }
    }
}

pub use bundu_access_jwt::safe_url::{is_loopback_host, trim_url};

pub fn host_authority(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    if authority.is_empty() {
        None
    } else {
        Some(authority.to_string())
    }
}

pub fn csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
