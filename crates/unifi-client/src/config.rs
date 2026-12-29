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
    /// The named keys, one per line (see [`parse_keys`]). A key made inside a UniFi Fabric sees
    /// only that Fabric, so seeing everything can take several.
    pub async fn keys(&self) -> Result<Vec<(String, String)>, String> {
        let raw = match self {
            KeySource::File(f) => f.read().await?,
            KeySource::Inline(v) => v.clone(),
        };
        parse_keys(&raw)
    }
}

/// A key's name: 1 to 32 ASCII letters, digits, `-` or `_`.
pub fn valid_key_name(n: &str) -> bool {
    (1..=32).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `name: key` or a bare `key` per line (named `key-N`); blank lines and `#` comments are skipped.
/// Errors give the line number, never its content.
pub fn parse_keys(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut keys: Vec<(String, String)> = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, key) = match line.split_once(':') {
            Some((n, k)) => (n.trim().to_string(), k.trim()),
            None => (format!("key-{}", keys.len() + 1), line),
        };
        if !valid_key_name(&name) || key.is_empty() {
            return Err(format!("line {} of the key file is not `name: key`", i + 1));
        }
        if keys.iter().any(|(n, _)| *n == name) {
            return Err(format!("line {} of the key file repeats a name", i + 1));
        }
        keys.push((name, key.to_string()));
    }
    if keys.is_empty() {
        return Err("the key file holds no key".into());
    }
    Ok(keys)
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
    /// Talk to one console directly (`https://<console>/proxy/network/...`) instead of the cloud
    /// connector. Needs `cert_sha256`.
    pub local: bool,
    /// SHA-256 of the console's TLS certificate (the leaf, DER). A console's own certificate names
    /// no public host, so it is trusted by this pin instead of the public roots.
    pub cert_sha256: Option<[u8; 32]>,
    /// Further consoles reached directly, next to the connection above: (name, settings). The
    /// name is the console's `host_id`.
    pub consoles: Vec<(String, UnifiCfg)>,
}

/// A SHA-256 fingerprint as hex, with or without `:` separators.
pub fn parse_sha256(raw: &str) -> Result<[u8; 32], String> {
    let hex: String = raw.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if hex.len() != 64 || !hex.is_ascii() {
        return Err("UNIFI_CERT_SHA256 must be 64 hex digits".into());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| "UNIFI_CERT_SHA256 must be 64 hex digits".to_string())?;
    }
    Ok(out)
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
        let local = matches!(val("UNIFI_LOCAL").as_deref(), Some("1" | "true" | "yes"));
        let cert_sha256 = val("UNIFI_CERT_SHA256").map(|v| parse_sha256(&v)).transpose()?;
        if local && cert_sha256.is_none() {
            return Err("UNIFI_LOCAL needs UNIFI_CERT_SHA256 (the console certificate's SHA-256)".into());
        }
        let mut cfg = UnifiCfg {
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
            local,
            cert_sha256,
            consoles: Vec::new(),
        };
        for name in csv(&val("UNIFI_CONSOLES").unwrap_or_default()) {
            if !valid_key_name(&name) || name == "local" || cfg.consoles.iter().any(|(n, _)| *n == name) {
                return Err("UNIFI_CONSOLES takes different names of letters, digits, - or _ (not \"local\")".into());
            }
            let prefix = format!("UNIFI_CONSOLE_{}_", name.to_ascii_uppercase().replace('-', "_"));
            let need = |what: &str| val(&format!("{prefix}{what}")).ok_or_else(|| format!("{prefix}{what} is not set"));
            let url = need("URL")?;
            let mut one = cfg.clone();
            one.consoles = Vec::new();
            one.base_url = trim_url(&url, &format!("{prefix}URL"))?;
            one.cert_sha256 = Some(parse_sha256(&need("CERT_SHA256")?)?);
            one.key = Some(KeySource::File(SecretFile {
                path: PathBuf::from(need("API_KEY_FILE")?),
            }));
            one.local = true;
            one.default_host_id = None;
            cfg.consoles.push((name, one));
        }
        Ok(cfg)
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

#[cfg(test)]
mod local_tests {
    use super::*;

    #[test]
    fn fingerprint_forms() {
        let colon = "AB:".repeat(31) + "AB";
        assert_eq!(parse_sha256(&colon).unwrap(), [0xab; 32]);
        assert_eq!(parse_sha256(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        assert!(parse_sha256("abcd").is_err());
        assert!(parse_sha256(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn local_needs_a_pin() {
        let no_pin = |k: &str| (k == "UNIFI_LOCAL").then(|| "true".to_string());
        assert!(UnifiCfg::load(&no_pin, false).is_err());
    }
}
