#![warn(clippy::pedantic)]
use axum::{routing::post, Json, Router, extract::State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use zta_policy::{AccessRequest, ActionKind, AuthLevel, Decision, DenyReason, Honeypot, Policy, RequestContext, Resource, RiskSignal, evaluate};
use std::sync::Arc;
use crate::identity::{CrlSet, IdentityError, parse_identity};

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
    Allow { ttl_secs: u64, auth_level: AuthLevel },
    Deny { reason: DenyReason },
    Redirect { honeypot: Honeypot, reason: DenyReason },
}

#[derive(Debug)]
pub enum ApiError { Identity(IdentityError) }

// --- Convert & Error handling ---
impl From<Decision> for VerifyResponse {
    fn from(value: Decision) -> Self {
        match value {
            Decision::Allow { ttl_secs, auth_level } => VerifyResponse::Allow { ttl_secs, auth_level },
            Decision::Deny { reason } => VerifyResponse::Deny { reason },
            Decision::Redirect { honeypot, reason } => VerifyResponse::Redirect { honeypot, reason },
        }
    }
}

impl From<IdentityError> for ApiError {
    fn from(err: IdentityError) -> Self {
        ApiError::Identity(err)
    }
}


impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Identity(err) => (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
        }
    }
}

// --- Make a request, assembling subject & context
pub fn build_request(dto: VerifyRequest, crl: &CrlSet) -> Result<AccessRequest, ApiError> {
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
}

// --- Handler ---
async fn handler(
    State(state): State<AppState>,
    Json(dto): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let request = build_request(dto, &state.crl)?;
    Ok(Json(evaluate(&request, &state.policy).into()))
}

// --- Route table ---
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/verify", post(handler))
        .with_state(state)
}
