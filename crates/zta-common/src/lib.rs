#![warn(clippy::pedantic)]
//! Wire types: message formats exchanged between PEP and PDP (JSON data)
use serde::{Deserialize, Serialize};
pub use zta_policy::{ActionKind, AuthLevel, DenyReason, Honeypot, Resource, RiskSignal, Sensitivity};
pub mod tls;

// --- Verify: PEP -> PDP ---
#[derive(Debug, Deserialize, Serialize)]
pub struct VerifyRequest {
    pub cert_pem: String,
    pub resource: Resource,
    pub action: ActionKind,
    pub risk_signal: RiskSignal,
    pub request_id: String,
}

// --- Verdict: PDP -> PEP (pass, slam the gate, or spring the trap) ---
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum VerifyResponse {
    Allow { ttl_secs: u64, auth_level: AuthLevel, session_id: String },
    Deny { reason: DenyReason },
    Redirect { honeypot: Honeypot, reason: DenyReason },
}


// --- Session check: PEP -> PDP ---
#[derive(Debug, Deserialize, Serialize)]
pub struct SessionCheckRequest {
    pub session_id: String,
    pub resource: Resource,
    pub action: ActionKind,
    pub request_id: String,
}
