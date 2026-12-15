//! Test harness: a locally generated RSA key and a fake Cloudflare Access
//! JWKS, the fake UniFi cloud, and the real server on a real port.
#![allow(dead_code)]

pub mod mock_unifi;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientConfig};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use unifi_mcp::auth::Authenticator;
use unifi_mcp::config::Config;
use unifi_mcp::metrics::Metrics;
use unifi_mcp::server;
use unifi_mcp::state::AppState;

pub use mock_unifi::{KEY, Mock, MockState, start_mock};

pub const TEAM: &str = "https://test-team.cloudflareaccess.com";
pub const AUD: &str = "test-access-aud-tag";

pub struct TestKey {
    pub kid: String,
    pub encoding: EncodingKey,
    pub n: String,
    pub e: String,
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        if n > 1 {
            out.push(T[(v >> 6) as usize & 63] as char);
        }
        if n > 2 {
            out.push(T[v as usize & 63] as char);
        }
    }
    out
}

pub fn b64url(bytes: &[u8]) -> String {
    b64(bytes)
}

impl TestKey {
    pub fn generate(kid: &str) -> Self {
        let mut rng = rand::rngs::SysRng;
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA key");
        let der = key.to_pkcs1_der().expect("encode key");
        TestKey {
            kid: kid.to_string(),
            encoding: EncodingKey::from_rsa_der(der.as_bytes()),
            n: b64(&key.n().to_be_bytes_trimmed_vartime()),
            e: b64(&key.e().to_be_bytes_trimmed_vartime()),
        }
    }

    pub fn jwk(&self) -> Value {
        json!({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": self.n, "e": self.e})
    }

    pub fn sign(&self, claims: &Value) -> String {
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&h, claims, &self.encoding).expect("sign")
    }
}

/// Two keys, generated once per test binary (RSA generation is slow).
pub fn keys() -> &'static (TestKey, TestKey) {
    static K: OnceLock<(TestKey, TestKey)> = OnceLock::new();
    K.get_or_init(|| (TestKey::generate("access-key-1"), TestKey::generate("rogue-key")))
}

pub fn unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// An Access-style JWT: aud is an array, as Access issues it.
pub fn access_claims(email: Option<&str>, aud: &str, iss: &str, exp: i64) -> Value {
    let mut c = json!({"iss": iss, "aud": [aud], "sub": "access-sub-1", "exp": exp, "iat": unix(), "type": "app", "country": "SG"});
    if let Some(e) = email {
        c["email"] = json!(e);
    } else {
        c["common_name"] = json!("service-token-1.access");
    }
    c
}

pub fn token(email: &str) -> String {
    keys().0.sign(&access_claims(Some(email), AUD, TEAM, unix() + 600))
}

pub const READER: &str = "reader@example.org";
pub const WRITER: &str = "writer@example.org";
pub const ADMIN: &str = "admin@example.org";

pub async fn serve(router: Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

pub async fn jwks_server(jwks: Value) -> std::net::SocketAddr {
    let app = Router::new().fallback(move || {
        let j = jwks.clone();
        async move { axum::Json(j) }
    });
    serve(app).await
}

pub fn temp_dir(tag: &str) -> std::path::PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "unifi-mcp-test-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[derive(Clone, Copy, PartialEq)]
pub enum KeyMode {
    Good,
    Wrong,
    Missing,
}

pub struct Opts {
    pub writes: bool,
    pub key: KeyMode,
    pub mock: Option<MockState>,
    pub extra: Vec<(String, String)>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            writes: false,
            key: KeyMode::Good,
            mock: None,
            extra: vec![],
        }
    }
}

impl Opts {
    pub fn writes() -> Self {
        Self {
            writes: true,
            ..Self::default()
        }
    }
    pub fn env(mut self, k: &str, v: &str) -> Self {
        self.extra.push((k.to_string(), v.to_string()));
        self
    }
    pub fn mock(mut self, m: MockState) -> Self {
        self.mock = Some(m);
        self
    }
    pub fn key(mut self, k: KeyMode) -> Self {
        self.key = k;
        self
    }
}

pub struct Harness {
    pub base: String,
    pub mcp_url: String,
    pub mock: Mock,
    pub state: Arc<AppState>,
    pub audit_file: std::path::PathBuf,
}

impl Harness {
    pub fn audit_lines(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.audit_file)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

pub async fn start(opts: Opts) -> Harness {
    unifi_mcp::tls::install_crypto_provider();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let jwks = jwks_server(json!({"keys": [keys().0.jwk()]})).await;
    let mock = start_mock(opts.mock.unwrap_or_else(MockState::two_by_two)).await;
    let dir = temp_dir("h");
    let audit_file = dir.join("audit.jsonl");
    let mut env: HashMap<String, String> = HashMap::new();
    let mut put = |k: &str, v: String| {
        env.insert(k.to_string(), v);
    };
    put("MCP_RESOURCE_URL", format!("{base}/mcp"));
    put("ACCESS_TEAM_DOMAIN", TEAM.to_string());
    put("ACCESS_AUD", AUD.to_string());
    put("ACCESS_JWKS_URL", format!("http://{jwks}/cdn-cgi/access/certs"));
    put("UNIFI_BASE_URL", mock.url());
    put("UNIFI_ADMIN_EMAILS", ADMIN.to_string());
    put("UNIFI_WRITE_EMAILS", format!("{WRITER}, Other@Example.org"));
    put("UNIFI_AUDIT_FILE", audit_file.to_string_lossy().into_owned());
    put("RATE_LIMIT_USER_PER_MIN", "100000".into());
    put("RATE_LIMIT_WRITE_PER_MIN", "100000".into());
    put("UNIFI_CONSOLE_RPM", "100000".into());
    match opts.key {
        KeyMode::Good | KeyMode::Wrong => {
            let kf = dir.join("api-key");
            std::fs::write(
                &kf,
                format!("{}\n", if opts.key == KeyMode::Good { KEY } else { "rejected-key" }),
            )
            .unwrap();
            put("UNIFI_API_KEY_FILE", kf.to_string_lossy().into_owned());
        }
        KeyMode::Missing => {}
    }
    if opts.writes {
        put("UNIFI_WRITES_ENABLED", "true".into());
    }
    for (k, v) in opts.extra {
        env.insert(k, v);
    }
    let cfg = Config::load(&|k| env.get(k).cloned()).expect("config");
    let state = Arc::new(AppState::new(cfg, Arc::new(Metrics::default())).unwrap());
    let auth = Arc::new(Authenticator::new(
        state.cfg.access.as_ref().unwrap(),
        &state.cfg.write_emails,
        &state.cfg.admin_emails,
        reqwest::Client::new(),
    ));
    let app = server::router(state.clone(), Some(auth), CancellationToken::new());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Harness {
        mcp_url: format!("{base}/mcp"),
        base,
        mock,
        state,
        audit_file,
    }
}

pub type Client = rmcp::service::RunningService<rmcp::RoleClient, ClientConfig>;

pub async fn connect(url: &str, bearer: Option<&str>, headers: &[(&str, &str)]) -> Client {
    let mut cfg = StreamableHttpClientTransportConfig::with_uri(url.to_string());
    if let Some(b) = bearer {
        cfg = cfg.auth_header(b.to_string());
    }
    let mut map = HashMap::new();
    for (k, v) in headers {
        map.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    cfg = cfg.custom_headers(map);
    let transport = StreamableHttpClientTransport::from_config(cfg);
    tokio::time::timeout(Duration::from_secs(15), ClientConfig::default().serve(transport))
        .await
        .expect("handshake in time")
        .expect("initialize")
}

pub async fn as_user(h: &Harness, email: &str) -> Client {
    connect(&h.mcp_url, Some(&token(email)), &[]).await
}

pub struct Res {
    pub is_error: bool,
    pub text: String,
    pub structured: Value,
}

pub async fn call(client: &Client, tool: &str, args: Value) -> Res {
    let mut p = CallToolRequestParams::new(tool.to_string());
    if let Value::Object(m) = args {
        p = p.with_arguments(m);
    }
    match client.call_tool(p).await {
        Ok(r) => {
            let v = serde_json::to_value(&r).unwrap();
            Res {
                is_error: v["isError"].as_bool().unwrap_or(false),
                text: v["content"][0]["text"].as_str().unwrap_or("").to_string(),
                structured: v["structuredContent"].clone(),
            }
        }
        // A protocol-level rejection (for example a missing required argument).
        Err(e) => Res {
            is_error: true,
            text: format!("protocol error: {e}"),
            structured: Value::Null,
        },
    }
}

/// Keep a Mutex import used when a test wants shared counters.
pub fn counter() -> Arc<Mutex<u32>> {
    Arc::new(Mutex::new(0))
}
