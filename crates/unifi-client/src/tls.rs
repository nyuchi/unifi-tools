//! TLS: rustls on the aws-lc-rs provider, certificates verified against the
//! public roots. Verification is never switched off.

use rustls::{ClientConfig, RootCertStore};

/// Install aws-lc-rs as the process-wide provider. Idempotent.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn client_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// An HTTP client: public roots, no redirects (a redirect could carry the API
/// key to another host), bounded timeouts.
pub fn http_client(timeout: std::time::Duration) -> Result<reqwest::Client, String> {
    let mut tls = client_config();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(timeout)
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("http client: {e}"))
}

/// An HTTP client for probing public services: follows up to 5 redirects (a
/// monitored site may redirect to its canonical host). Never used with the
/// UniFi key.
pub fn probe_client(timeout: std::time::Duration) -> Result<reqwest::Client, String> {
    let mut tls = client_config();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(timeout)
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| format!("http client: {e}"))
}
