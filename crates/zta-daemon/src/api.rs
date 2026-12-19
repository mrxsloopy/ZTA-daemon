#![warn(clippy::pedantic)]
use axum::Extension;
use axum::{routing::post, Json, Router, extract::State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zta_policy::{AccessRequest, ActionKind, AuthLevel, Decision, DenyReason, Honeypot, Policy, RequestContext, Resource, RiskSignal, evaluate};
use std::sync::Arc;
use crate::identity::{CrlSet, IdentityError, parse_identity};
use crate::session::SessionStore;
use crate::tls::PeerCerts;

// --- DTO ---
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub cert_pem: String,
    pub resource: Resource,
    pub action: ActionKind,
    pub risk_signal: RiskSignal,
    pub request_id: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum VerifyResponse {
    Allow { ttl_secs: u64, auth_level: AuthLevel, session_id: String },
    Deny { reason: DenyReason },
    Redirect { honeypot: Honeypot, reason: DenyReason },
}

#[derive(Debug, Deserialize)]
pub struct SessionCheckRequest { pub session_id: String }

#[derive(Debug, Serialize)]
pub struct SessionCheckResponse { pub subject_id: String, pub ttl_remaining_secs: u64 }

#[derive(Debug)]
pub enum ApiError {
    Identity(IdentityError),
    SessionInvalid,
    CertMismatch,
    BadPem,
}

impl From<IdentityError> for ApiError {
    fn from(err: IdentityError) -> Self { ApiError::Identity(err) }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Identity(err) => (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
            ApiError::SessionInvalid => (StatusCode::UNAUTHORIZED, "session missing or expired".to_string()).into_response(),
            ApiError::CertMismatch => (StatusCode::UNAUTHORIZED, "certificate in body does not match TLS peer".to_string()).into_response(),
            ApiError::BadPem => (StatusCode::BAD_REQUEST, "malformed certificate in body".to_string()).into_response(),
        }
    }
}

// --- Build domain request: bind body evidence to the TLS channel ---
pub fn build_request(dto: VerifyRequest, crl: &CrlSet, peer: &PeerCerts) -> Result<AccessRequest, ApiError> {
    // Leaf cert from the TLS handshake, no chain -> fail closed.
    let peer_cert = peer.0.as_deref().ok_or(ApiError::CertMismatch)?
        .first().ok_or(ApiError::CertMismatch)?;

    // Cert from the body (client claims). Malformed PEM = bad envelope, not a forgery.
    let body_cert = CertificateDer::from_pem_slice(dto.cert_pem.as_bytes())
        .map_err(|_| ApiError::BadPem)?;

    // Calculate SHA-256 (DER) and that fingerprints must match.
    let peer_hash = Sha256::digest(peer_cert);
    let dto_hash = Sha256::digest(body_cert);
    if peer_hash != dto_hash {
        return Err(ApiError::CertMismatch);
    }

    // Channel is bound, assemble the domain request as before
    let subject = parse_identity(dto.cert_pem.as_bytes(), crl)?;
    let context = RequestContext {
        action: dto.action,
        request_id: dto.request_id,
        risk_signal: dto.risk_signal,
    };
    Ok(AccessRequest { subject, resource: dto.resource, context })
}

// --- Server status ---
#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<Policy>,  // one resource, many readers
    pub crl: Arc<CrlSet>,
    pub sessions: Arc<SessionStore>,
}

// --- Handler: verify ---
#[axum::debug_handler]
async fn verify(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCerts>,  // extensions first! (FromRequestParts)
    Json(dto): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let request = build_request(dto, &state.crl, &peer)?;
    let decision = evaluate(&request, &state.policy);    // PE issued a decision

    let response = match decision {
        // repackaged, just like From        
        Decision::Allow { ttl_secs, auth_level } => {
            let session = state.sessions.create(&request.subject, ttl_secs);
            VerifyResponse::Allow {
                ttl_secs,
                auth_level,
                session_id: session.id.as_str().to_string(),
            }
        }
        Decision::Deny { reason } => VerifyResponse::Deny { reason },
        Decision::Redirect { honeypot, reason } => VerifyResponse::Redirect { honeypot, reason },
    };

    Ok(Json(response))
}

// --- Handler: check ---
async fn check(
    State(state): State<AppState>,
    Json(dto): Json<SessionCheckRequest>,
) -> Result<Json<SessionCheckResponse>, ApiError> {
    let session = state.sessions.get(&dto.session_id).ok_or(ApiError::SessionInvalid)?;
    let session_check_response = SessionCheckResponse {
        subject_id: session.subject_id.clone(),
        ttl_remaining_secs: session.remaining().as_secs(),
    };
    Ok(Json(session_check_response))
}

// --- Route table ---
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/verify", post(verify))
        .route("/v1/session/check", post(check))
        .with_state(state)
}
