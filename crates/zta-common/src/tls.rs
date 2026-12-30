#![warn(clippy::pedantic)]
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ServerConfig, WebPkiClientVerifier};
use std::path::Path;
use std::sync::Arc;

// --- mTLS door: errors ---
#[derive(Debug)]
pub enum TlsConfigError {
    Io(std::io::Error),
    Rustls(rustls::Error),
    Pem(rustls::pki_types::pem::Error),
    Build(rustls::client::VerifierBuilderError),
}

// --- Evidence from the TLS channel ---
/// Client certificates from a TLS handshake are evidence of a channel, not a statement
#[derive(Debug, Clone)]
pub struct PeerCerts(pub Option<Vec<CertificateDer<'static>>>);

impl std::fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsConfigError::Io(err) => write!(f, "reading error: {err}"),
            TlsConfigError::Rustls(err) => write!(f, "processing error: {err}"),
            TlsConfigError::Pem(err) => write!(f, "pem parse error: {err}"),
            TlsConfigError::Build(err) => write!(f, "verifier build error: {err}"),
        }
    }
}

impl std::error::Error for TlsConfigError {}

impl From<std::io::Error> for TlsConfigError {
    fn from(err: std::io::Error) -> Self { TlsConfigError::Io(err) }
}

impl From<rustls::Error> for TlsConfigError {
    fn from(err: rustls::Error) -> Self { TlsConfigError::Rustls(err) }
}

impl From<rustls::pki_types::pem::Error> for TlsConfigError {
    fn from(err: rustls::pki_types::pem::Error) -> Self { TlsConfigError::Pem(err) }
}

impl From<rustls::client::VerifierBuilderError> for TlsConfigError {
    fn from(err: rustls::client::VerifierBuilderError) -> Self { TlsConfigError::Build(err) }
}

// --- Server config ---
/// Builds an mTLS `ServerConfig`: server identity + mandatory client certificate.
///
/// # Errors
///
/// `TlsConfigError` return this error's:
/// - a file cannot be read (`Io`),
/// - PEM data is malformed (`Pem`),
/// - key/certificate pair is rejected (`Rustls`),
/// - the client verifier cannot be built, e.g. empty trust store (`Build`).
pub fn server_config(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    ca_path: impl AsRef<Path>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    // Get server PEM data (PubCert, PrivKey, CA)
    let certs = CertificateDer::pem_file_iter(cert_path.as_ref())?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path.as_ref())?;
    let ca = CertificateDer::from_pem_file(ca_path.as_ref())?;

    // Trust anchor for client cert's
    let mut roots = RootCertStore::empty();
    roots.add(ca)?;

    // Client certificate verifier
    // Provider: low-level mathematics and encryption; Verifier: logic for trusting certificates
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots),
        provider.clone()).build()?;

    // Builder, pattern 'Typestate'
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
