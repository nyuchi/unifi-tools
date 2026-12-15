//! Shared plumbing: environment, the client, error-to-exit-code mapping.

use std::path::Path;

use reqwest::Method;
use serde_json::Value;
use unifi_client::env::Env;
use unifi_client::unifi::{Ids, Target};
use unifi_client::{Unifi, UnifiCfg, UpErr};

/// A failure that ends the command: the message goes to stderr, never a key.
#[derive(Debug)]
pub struct Exit {
    pub code: i32,
    pub msg: String,
}

impl Exit {
    pub fn new(code: i32, msg: impl Into<String>) -> Exit {
        Exit { code, msg: msg.into() }
    }
}

impl From<UpErr> for Exit {
    fn from(e: UpErr) -> Exit {
        Exit::new(1, e.to_string())
    }
}

impl From<String> for Exit {
    fn from(e: String) -> Exit {
        Exit::new(1, e)
    }
}

impl From<std::io::Error> for Exit {
    fn from(e: std::io::Error) -> Exit {
        Exit::new(1, e.to_string())
    }
}

pub type Res<T = ()> = Result<T, Exit>;

pub struct Ctx {
    pub env: Env,
    pub unifi: Unifi,
}

pub const NO_KEY: &str = "UNIFI_API_KEY is not set. Create one at unifi.ui.com (Settings > API Keys), then put it in .env (copy .env.example) or name a key file in UNIFI_API_KEY_FILE.";

impl Ctx {
    /// The environment (process, then `env_file`) and a client. A missing key is
    /// reported here, before any request.
    pub fn new(env_file: &Path) -> Res<Ctx> {
        Ctx::with_env(Env::with_file(env_file))
    }

    pub fn with_env(env: Env) -> Res<Ctx> {
        let cfg = UnifiCfg::load(&|k| env.get(k), true)?;
        if cfg.key.is_none() {
            return Err(Exit::new(1, NO_KEY));
        }
        let unifi = Unifi::new(&cfg, None)?;
        Ok(Ctx { env, unifi })
    }

    /// The console and site the scripts always used: the only one, or the default.
    pub async fn ids(&self) -> Res<Ids> {
        Ok(self.unifi.resolve(&Target::default()).await?)
    }
}

/// A reply the scripts print the status of, whether or not it succeeded.
pub struct Reply {
    pub status: u16,
    pub json: Value,
    pub text: String,
}

impl Reply {
    pub fn ok(&self) -> bool {
        self.status < 300
    }

    pub fn data(&self) -> Vec<Value> {
        self.json
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }
}

fn fold(r: Result<(u16, Value), UpErr>) -> Res<Reply> {
    match r {
        Ok((status, json)) => Ok(Reply {
            status,
            text: json.to_string().chars().take(300).collect(),
            json,
        }),
        Err(UpErr::Status(status, body)) => Ok(Reply {
            status,
            json: Value::Null,
            text: body.chars().take(300).collect(),
        }),
        Err(UpErr::NotFound(m)) => Ok(Reply {
            status: 404,
            json: Value::Null,
            text: m,
        }),
        // A rejected key, a rate limit or an unreachable cloud ends the command with its message.
        Err(e) => Err(e.into()),
    }
}

impl Ctx {
    /// A call on the Integration API (path relative to the site root).
    pub async fn call(&self, ids: &Ids, method: Method, path: &str, body: Option<&Value>) -> Res<Reply> {
        fold(self.unifi.integration_call(ids, method, path, body).await)
    }

    pub async fn legacy(&self, ids: &Ids, method: Method, path: &str, body: Option<&Value>) -> Res<Reply> {
        fold(self.unifi.legacy_call(ids, method, path, body).await)
    }
}

pub fn is_ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

pub fn parse_ports(p: &str) -> Option<Vec<u16>> {
    if p.is_empty()
        || !p
            .split(',')
            .all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    p.split(',').map(|x| x.parse().ok()).collect()
}
