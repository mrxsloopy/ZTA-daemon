#![warn(clippy::pedantic)]
use reqwest::{Certificate, Client};
use std::{path::Path, time::Duration};
use zta_common::{SessionCheckRequest, VerifyRequest, VerifyResponse};

// --- Error handling ---
#[derive(Debug)]
pub enum PdpError {
    Io(std::io::Error),
    Http(reqwest::Error),
    BadStatus(u16),
}

impl std::fmt::Display for PdpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PdpError::Io(err) => write!(f, "IO error: {err}"),
            PdpError::Http(err) => write!(f, "request processing error: {err}"),
            PdpError::BadStatus(err) => write!(f, "bad status code: {err}"),
        }
    }
}

impl std::error::Error for PdpError {}

impl From<std::io::Error> for PdpError {
    fn from(err: std::io::Error) -> Self { PdpError::Io(err) }
}

impl From<reqwest::Error> for PdpError {
    fn from(err: reqwest::Error) -> Self { PdpError::Http(err) }
}

// --- Daemon client (pep.pem, as an entity, operates over HTTPS) ---
#[derive(Debug, Clone)]
pub struct PdpClient {
    inner: reqwest::Client,
    base: String,
} // client & url to PDP

impl PdpClient {
    pub fn new(
        base_url: &str,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        ca_path: impl AsRef<Path>,
    ) -> Result<Self, PdpError> {
        // --- Read the cert and key and combine them into a single identity bundle ---
        let mut bundle = std::fs::read(cert_path)?; // bytes pep.pem
        bundle.extend_from_slice(&std::fs::read(key_path)?); // + bytes pep.key
        let identity = reqwest::Identity::from_pem(&bundle)?;

        // Assembly Root CA
        let ca_pem = std::fs::read(&ca_path)?;
        let ca_cert = Certificate::from_pem(&ca_pem)?;

        let client = Client::builder()
            .use_rustls_tls()
            .add_root_certificate(ca_cert)
            .identity(identity)
            .https_only(true)
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self { inner: client, base: base_url.into() })
    }

    fn api_url(base: &str, path: &str) -> String {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    // --- Request for a full policy review ---
    pub async fn verify(&self, dto: &VerifyRequest) -> Result<VerifyResponse, PdpError> {
        let response = self
            .inner
            .post(Self::api_url(&self.base, "/v1/verify"))
            .json(dto)
            .send()
            .await?; //.error_for_status()?;
        if !response.status().is_success() {
            return Err(PdpError::BadStatus(response.status().as_u16()));
        }
        let parsed = response.json::<VerifyResponse>().await?;
        Ok(parsed)
    }

    // --- Access (session) check request ---
    pub async fn check_session(
        &self,
        dto: &SessionCheckRequest,
    ) -> Result<VerifyResponse, PdpError> {
        let response = self
            .inner
            .post(Self::api_url(&self.base, "/v1/session/check"))
            .json(dto)
            .send()
            .await?; //.error_for_status()?;
        if !response.status().is_success() {
            return Err(PdpError::BadStatus(response.status().as_u16()));
        }
        let parsed = response.json::<VerifyResponse>().await?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_url_normalizes_slashes() {
        assert_eq!(
            PdpClient::api_url("127.0.0.1:9443", "/v1/verify"),
            "127.0.0.1:9443/v1/verify"
        );
        assert_eq!(
            PdpClient::api_url("https://localhost:9443/", "/v1/verify"),
            "https://localhost:9443/v1/verify"
        );
        assert_eq!(
            PdpClient::api_url("https://localhost:9443", "///v1/verify"),
            "https://localhost:9443/v1/verify"
        );
    }
}
