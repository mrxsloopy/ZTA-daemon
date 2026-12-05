#![warn(clippy::pedantic)]
use axum::{routing::post, Json, Router, extract::State};
use zta_policy::{AccessRequest, Decision, Policy, evaluate};
use std::sync::Arc;

// --- Server status ---
#[derive(Clone)]
#[allow(dead_code)]
pub struct AppState {
    pub policy: Arc<Policy>,  // one resource, many readers
}

// --- Handler ---
#[allow(dead_code)]
async fn handler(
    State(state): State<AppState>,
    Json(request): Json<AccessRequest>,
) -> Json<Decision> {
    Json(evaluate(&request, &state.policy))
}

// --- Route table ---
#[allow(dead_code)]
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/verify", post(handler))
        .with_state(state)
}
