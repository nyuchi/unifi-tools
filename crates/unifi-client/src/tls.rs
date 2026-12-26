//! TLS: rustls on the aws-lc-rs provider, certificates verified against the
//! public roots. Verification is never switched off. A console reached directly
//! (its certificate names no public host) is trusted only by the SHA-256 of its
//! certificate; the handshake signature is still verified.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore};
use sha2::{Digest, Sha256};

/// Accepts exactly one certificate, named by its SHA-256. Name and chain checks are replaced by
/// the pin; the TLS signature is verified against the pinned certificate's key.
#[derive(Debug)]
pub struct PinnedCert {
    pin: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedCert {
    pub fn new(pin: [u8; 32]) -> Self {
        install_crypto_provider();
        Self {
            pin,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        }
    }

    pub fn matches(&self, cert_der: &[u8]) -> bool {
        let got = Sha256::digest(cert_der);
        // fold the whole comparison so timing does not reveal where a wrong pin differs
        got.iter().zip(self.pin.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
    }
}

impl ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.matches(end_entity.as_ref()) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "console certificate does not match UNIFI_CERT_SHA256".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Like `http_client`, but the server is trusted only by the SHA-256 of its certificate.
pub fn pinned_http_client(timeout: std::time::Duration, pin: [u8; 32]) -> Result<reqwest::Client, String> {
    let mut tls = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCert::new(pin)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(timeout)
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("http client: {e}"))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_matches_only_the_same_bytes() {
        let cert = b"not a real certificate";
        let pin: [u8; 32] = Sha256::digest(cert).into();
        let v = PinnedCert::new(pin);
        assert!(v.matches(cert));
        assert!(!v.matches(b"another certificate"));
        assert!(!PinnedCert::new([0; 32]).matches(cert));
    }
}
