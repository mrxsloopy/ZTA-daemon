#![warn(clippy::pedantic)]
mod pdp;
use crate::pdp::PdpError;
use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Router};
use clap::Parser;
use data_encoding::{BASE64, HEXLOWER};
use hyper::body::Incoming;
use hyper::{Method, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use pdp::PdpClient;
use rand::Rng;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_service::Service;
use zta_common::RiskSignal::Normal;
use zta_common::tls::{PeerCerts, server_config};
use zta_common::{ActionKind, Resource, Sensitivity, SessionCheckRequest, VerifyRequest, VerifyResponse};

#[derive(Parser, Debug)]
#[command(name = "ZTA PEP node")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// The address and port on which the PEP will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:8443")]
    bind: SocketAddr,

    /// PEP identity (cert + key)
    #[arg(long, value_name = "pep.pem", default_value = "lab/certs/pep.pem")]
    tls_cert: PathBuf,
    #[arg(long, value_name = "pep.key", default_value = "lab/certs/pep.key")]
    tls_key: PathBuf,

    /// Trust Anchor (CA)
    #[arg(long, value_name = "ca-cert.pem", default_value = "lab/certs/ca-cert.pem")]
    ca: PathBuf,

    /// Base URL
    #[arg(long, value_name = "ADDR:PORT", default_value = "https://localhost:9443")]
    pdp: String,

    /// Address of the protected resource
    #[arg(long, value_name = "localhost:8080", default_value = "http://localhost:8080")]
    portal: String,
}

// --- Hotline to the PDP and upstream tunnel to the portal ---
#[derive(Clone)]
pub struct PepState {
    pub(crate) pdp: PdpClient,
    pub(crate) forward: reqwest::Client,
    pub(crate) portal: String,
}

// --- Error Handling ---
#[derive(Debug)]
pub enum PepError {
    MethodNotAllowed,
    NotFound,
    NoClientCert,
    Upstream(reqwest::Error),
    Pdp(PdpError),
}

impl From<PdpError> for PepError {
    fn from(err: PdpError) -> Self { PepError::Pdp(err) }
}

impl From<reqwest::Error> for PepError {
    fn from(err: reqwest::Error) -> Self { PepError::Upstream(err) }
}

impl IntoResponse for PepError {
    fn into_response(self) -> axum::response::Response {
        match self {
            PepError::MethodNotAllowed => (StatusCode::METHOD_NOT_ALLOWED, "the selected method is not supported".to_string()).into_response(),
            PepError::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()).into_response(),
            PepError::NoClientCert => (StatusCode::UNAUTHORIZED, "unauthorized connection".to_string()).into_response(),
            PepError::Upstream(err) => {
                eprintln!("upstream error: {err}");
                (StatusCode::BAD_GATEWAY, "bad gateway").into_response()
            },
            PepError::Pdp(err) => {
                eprintln!("pdp verification error: {err}");
                (StatusCode::BAD_GATEWAY, "authorization service error").into_response()
            }
        }
    }
}

// --- Helpers ---
/// Encodes a DER-formatted X.509 certificate into RFC 7468 PEM format (64-char base64)
fn der_to_pem(der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let body = b64
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("base64 is ASCII"))
        .collect::<Vec<_>>()
        .join("\n");

    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
}

/// Generates a random 128-bit lowercase hex request ID for correlation and tracing.
#[must_use]
pub fn gen_req_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    HEXLOWER.encode(&bytes)
}

// --- Handlers ---
/// Full access verification via mTLS certificate using /v1/verify.
async fn full_verify(
    state: &PepState,
    peer: &PeerCerts,
    resource: Resource,
    action: ActionKind,
) -> Result<VerifyResponse, PepError> {
    // Leaf client cert
    let leaf_cert = peer.0.as_deref()
        .and_then(|certs| certs.first()).ok_or(PepError::NoClientCert)?;

    // Build PDP verification payload
    let dto = VerifyRequest {
        cert_pem: der_to_pem(leaf_cert.as_ref()),
        resource,
        action,
        risk_signal: Normal,
        request_id: gen_req_id(),
    };
    Ok(state.pdp.verify(&dto).await?)
}

/// Main PEP handler: maps the request, authorizes via session check or
/// mTLS cert fallback, and enforces the PDP decision
async fn protect(
    State(state): State<PepState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Extension(peer): Extension<PeerCerts>,
) -> Result<Response, PepError> {
    // Map HTTP method and path to PDP action and resource
    let action = map_action(&method).ok_or(PepError::MethodNotAllowed)?;
    let resource = map_resource(uri.path()).ok_or(PepError::NotFound)?;

    let sid = headers
        .get("x-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Delegate authorization decision to PDP (fast path via session, fallback to cert verify)
    let decision = match sid {
        // The client sent a non-empty X-Session-Id (fast way)
        Some(sid) => match state.pdp.check_session(&SessionCheckRequest {
                session_id: sid.to_string(),
                resource: resource.clone(),
                action,
                request_id: gen_req_id(),
            }).await
        {
            // The session is active, and the PDP has issued a decision.
            Ok(v) => v,
            // PDP responded with HTTP 401 (fallback)
            Err(PdpError::BadStatus(401)) => full_verify(&state, &peer, resource, action).await?,
            // Any other PDP error
            Err(e) => return Err(PepError::Pdp(e)),
        },
        // The X-Session-Id header was missing
        // We are proceeding with a full verification of the certificate
        None => full_verify(&state, &peer, resource, action).await?,
    };

    // Preserve query string (e.g., `?page=2`) for upstream forwarding, falling back to path only
    let pq = uri.path_and_query().map_or(uri.path(), |p| p.as_str());

    match decision {
        VerifyResponse::Allow { session_id, .. } => forward(&state, &method, pq, session_id).await,
        VerifyResponse::Deny { reason } => { Ok((StatusCode::FORBIDDEN, reason.message()).into_response()) }
        VerifyResponse::Redirect { honeypot, .. } => Ok((StatusCode::FOUND,
            [(axum::http::header::LOCATION, honeypot.fake_address.as_str())]).into_response()),
    }
}

async fn forward(
    state: &PepState,
    method: &Method,
    path: &str,
    session_id: String,
) -> Result<Response, PepError> {
    // For MVP proxying only GET requests
    if *method != Method::GET {
        return Err(PepError::MethodNotAllowed);
    }

    // Constructing the URL: `http://localhost:8080 + /portal/wiki?page=2`
    let target_url = format!("{}{}", state.portal.trim_end_matches('/'), path);

    // Forward request with proxy metadata and PDP-issued session ID to the client
    let resp = state
        .forward
        .request(method.clone(), target_url)
        .header("X-Forwarded-Proto", "https")
        .send()
        .await?;

    // Extract status and Content-Type before consuming `resp` with `.bytes().await`
    let status = resp.status();
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    // Buffer upstream response body
    let body = resp.bytes().await?;

    Ok((
        status,
        [
            ("content-type", ctype.as_str()),
            ("x-session-id", session_id.as_str()),
        ],
        body,
    ).into_response())
}

// Liveness probe endpoint (placeholder)
async fn healthz() -> StatusCode {
    StatusCode::OK
}

// --- URL mapping (for MVP, it's here) ---
/// Maps HTTP methods to PDP action kinds
fn map_action(method: &Method) -> Option<ActionKind> {
    match *method {
        Method::GET => Some(ActionKind::Read),
        Method::POST => Some(ActionKind::Write),
        Method::DELETE => Some(ActionKind::Delete),
        _ => None,
    }
}

/// Maps request paths to protected resources
fn map_resource(path: &str) -> Option<Resource> {
    // Protection against `Path Traversal` and `Path Normalization Mismatch`
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    if segments.iter().any(|&s| s.is_empty() || s == "." || s == "..") {
        return None;
    }
    match segments.as_slice() {
        ["portal", "wiki"] => Some(Resource {
            name: "portal".to_string(),
            sensitivity: Sensitivity::Internal,
        }),
        ["portal", "secrets"] => Some(Resource {
            name: "portal".to_string(),
            sensitivity: Sensitivity::Critical,
        }),
        _ => None,
    }
}

// --- Router builder ---
fn build_router(state: PepState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/portal/wiki", any(protect))
        .route("/portal/secrets", any(protect))
        .with_state(state)
}

// --- Main function ---
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let pep_client = PdpClient::new(
        &args.pdp,
        &args.tls_cert,
        &args.tls_key,
        &args.ca)?;

    // get state
    let state = PepState {
        pdp: pep_client,
        forward: reqwest::Client::new(),
        portal: args.portal.clone(),
    };

    // passing state to the router
    let app = build_router(state);

    // Bind TCP (default: localhost only, for MVP)
    let listener = TcpListener::bind(args.bind).await?;
    println!("PEP node listening on {}", args.bind);

    // mTLS config: PEP identity + trust anchor; client certificate is mandatory
    let acceptor = TlsAcceptor::from(server_config(
        args.tls_cert, args.tls_key, args.ca)?);

    loop {
        let tower_service = app.clone();
        let acceptor = acceptor.clone();

        // Accept TCP connection (tuple: stream + peer addr)
        let (cnx, addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("failed to accept tcp connection: {err}");
                continue;
            }
        };

        // --- Async task ---
        // Wrapping a TLS-stream in an HTTP service: IO and Service adapters + the hyper engine
        tokio::spawn(async move {
            // Wait for tls handshake to happen
            let Ok(stream) = acceptor.accept(cnx).await else {
                eprintln!("error during tls handshake connection from {addr}");
                return;
            };

            // The chain that the client presented during the handshake
            let peer_certs = stream.get_ref().1.peer_certificates().map(<[_]>::to_vec);

            // If everything is okay, we’ve obtained a `TlsStream`
            // A wrapper that allows `hyper` to read and write bytes to a `TlsStream`
            let stream = TokioIo::new(stream);

            // Wrap Router so we can stuff peer_certs into request extensions
            // NOTE: We do not use TowerToHyperService - peer_certs must be included in the extensions
            let hyper_service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(PeerCerts(peer_certs.clone()));
                tower_service.clone().call(request)
            });

            // HTTP engine, serves each connection with service
            let ret = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(stream, hyper_service)
                .await;
            // Error - log it and forget it
            if let Err(err) = ret {
                eprintln!("error serving connection from {addr}: {err}");
            }
        });
    }
}
