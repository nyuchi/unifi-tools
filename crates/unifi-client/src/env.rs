//! Environment lookup for the CLI, poller and dashboard: the process
//! environment first, then an optional `.env` file (development). A `.env` is
//! only read, never written, and its values are never printed.

use std::collections::HashMap;
use std::path::Path;

#[derive(Default, Clone)]
pub struct Env {
    file: HashMap<String, String>,
}

/// Parse `KEY=value` lines (comments, blank lines and one layer of quotes handled).
pub fn parse_dotenv(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
            .unwrap_or(v);
        out.insert(k.to_string(), v.to_string());
    }
    out
}

impl Env {
    /// The process environment only.
    pub fn process() -> Env {
        Env::default()
    }

    /// The process environment layered over `path` when that file exists.
    pub fn with_file(path: &Path) -> Env {
        let file = std::fs::read_to_string(path)
            .map(|t| parse_dotenv(&t))
            .unwrap_or_default();
        Env { file }
    }

    pub fn from_pairs(pairs: &[(&str, &str)]) -> Env {
        Env {
            file: pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok().or_else(|| self.file.get(key).cloned())
    }
}
