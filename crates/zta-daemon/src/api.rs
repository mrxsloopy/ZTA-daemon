#![warn(clippy::pedantic)]
use crate::identity::{CrlCache, CrlSet, IdentityError, parse_identity, pem_to_single_der, unix_now};
use crate::session::{Session, SessionStore};
use axum::Extension;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, extract::State, routing::post};
use data_encoding::HEXLOWER;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use zta_common::tls::PeerCerts;
use zta_common::{SessionCheckRequest, VerifyRequest, VerifyResponse};
use zta_policy::{AccessRequest, CertStatus, Decision, Policy, RequestContext, RiskSignal, Subject, evaluate};

/// API boundary errors: malformed envelope -> (400); dead session -> (401); forgery -> (401)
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

/// Atomic JSONL write
fn write_jsonl(file: &mut File, value: &serde_json::Value) -> std::io::Result<()> {
    let mut buf = value.to_string();
    buf.push('\n');
    file.write_all(buf.as_bytes())?;
    Ok(())
}

/// Session snapshots cert status at issue time, but revocation can happen
/// while the session is alive — this re-checks the snapshot against live CRL
fn revalidate_cert(snapshot: &CertStatus, crl: &CrlSet) -> Result<CertStatus, IdentityError> {
    if let CertStatus::Valid { fingerprint, .. } = snapshot && crl.contains(fingerprint) {
        return Ok(CertStatus::Revoked {
            revoked_at: unix_now()?,
            reason: "revoked after session issue".to_string(),
        });
    }
    Ok(snapshot.clone())
}

/// Short session id for audit logs: full id stays in memory, log gets a prefix
fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// Appends one JSONL audit record for a PDP decision (best-effort audit, like `record` in a honeypot)
fn log_event(
    log: &Path,
    endpoint: &str,
    subject: &str,
    resource: &str,
    verdict: &str,
    request_id: &str,
    session_id: &str,
) -> std::io::Result<()> {
    // Get current time
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let line = json!({
        "ts": now,
        "event": endpoint,
        "subject": subject,
        "resource": resource,
        "verdict": verdict,
        "request_id": request_id,
        "session_id": session_id,
    });

    let mut file = OpenOptions::new().create(true).append(true).open(log)?;
    write_jsonl(&mut file, &line)
}

/// Logs an error to stderr only if writing to the JSONL log failed
fn record_event(
    state: &AppState,
    endpoint: &str,
    subject: &str,
    resource: &str,
    verdict: &str,
    request_id: &str,
    session_id: &str
) {
    if let Err(e) = log_event(&state.events, endpoint, subject, resource, verdict, request_id, session_id) {
        eprintln!("event log write failed: {e}");
    }
}

// --- Build domain request: bind body evidence to the TLS channel ---
/// Verifies that claims are bound to the TLS channel (claims bound to channel)
pub fn build_request(
    dto: VerifyRequest,
    crl: &CrlSet,
    peer: &PeerCerts,
    trusted_pep: Option<&str>,
) -> Result<AccessRequest, ApiError> {
    // Leaf cert from the TLS handshake, no chain -> fail closed.
    let peer_cert = peer.0.as_deref().ok_or(ApiError::CertMismatch)?
        .first().ok_or(ApiError::CertMismatch)?;

    // Cert from the body (client claims). Malformed PEM = bad envelope, not a forgery.
    let body_der = single_block_der(&dto.cert_pem)?;

    // --- Bind claims to channel ---
    let peer_hash = Sha256::digest(peer_cert);
    let dto_hash = Sha256::digest(&body_der);
    let peer_fp = HEXLOWER.encode(&peer_hash);

    let direct = peer_hash == dto_hash; // subject
    let attested = trusted_pep == Some(peer_fp.as_str()); // PEP provided a guarantee

    if !direct && !attested {
        return Err(ApiError::CertMismatch);
    }

    // Channel is bound, assemble the domain request as before
    let subject = parse_identity(&body_der, crl)?;
    let context = RequestContext {
        action: dto.action,
        request_id: dto.request_id,
        risk_signal: dto.risk_signal,
    };
    Ok(AccessRequest { subject, resource: dto.resource, context })
}

/// Adapter: collapses all envelope errors into `BadPem`, leaks no parser internals to the client
fn single_block_der(pem: &str) -> Result<Vec<u8>, ApiError> {
    pem_to_single_der(pem.as_bytes()).map_err(|_| ApiError::BadPem)
}

// --- App state: shared services (policy, CRL, sessions) ---
/// Shared state injected into every handler (this is how every `AppState` behaves)
#[derive(Clone)]
pub struct AppState {
    pub(crate) policy: Arc<Policy>, // one resource, many readers
    pub(crate) crl: Arc<RwLock<CrlCache>>,
    pub(crate) sessions: Arc<SessionStore>,
    pub(crate) trusted_pep: Option<String>,
    pub(crate) events: PathBuf,
}

// --- Handler: verify ---
#[axum::debug_handler]
async fn verify(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCerts>, // extensions first! (FromRequestParts)
    Json(dto): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    // Parse and validate client cert, check CRL / trusted PEP, and build the AccessRequest
    // write() not read(), current() may reload the file
    let mut cache = state.crl.write().expect("crl cache lock poisoned");
    let crl = cache.current()?;
    let request = build_request(dto, crl, &peer, state.trusted_pep.as_deref())?;
    let decision = evaluate(&request, &state.policy); // PE issued a decision

    // Response to the triggering of a Policy Engine evaluation for a loaded policy
    let response = match decision {
        // repackaged, just like From
        Decision::Allow { ttl_secs, auth_level } => {
            record_event(&state,
                "verify",
                &request.subject.id,
                &request.resource.name,
                "allow",
                &request.context.request_id,
                "");
            let session = state.sessions.create(&request.subject, ttl_secs);
            VerifyResponse::Allow {
                ttl_secs,
                auth_level,
                session_id: session.id.as_str().to_string(),
            }
        }
        Decision::Deny { reason } => {
            record_event(
                &state,
                "verify",
                &request.subject.id,
                &request.resource.name,
                "deny",
                &request.context.request_id,
                "");
            VerifyResponse::Deny { reason }
        }
        Decision::Redirect { honeypot, reason } => {
            record_event(&state,
                "verify",
                &request.subject.id,
                &request.resource.name,
                "redirect",
                &request.context.request_id,
                "");
            VerifyResponse::Redirect { honeypot, reason }
        }
    };

    Ok(Json(response))
}

// --- Handler: check ---
async fn check(
    State(state): State<AppState>,
    Json(dto): Json<SessionCheckRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    // write() not read(): current() may reload the file
    let mut cache = state.crl.write().expect("crl cache lock poisoned");
    let crl = cache.current()?;

    // Looking for an active session in the store
    let session = state.sessions.get(&dto.session_id).ok_or(ApiError::SessionInvalid)?;

    // Reconstruct the Subject from the session snapshot
    let ttl_remaining = session.remaining().as_secs();
    // Unboxing (move)
    let Session { id, subject_id, role, cert, .. } = session;

    let cert = revalidate_cert(&cert, crl)?;
    let subject = Subject { id: subject_id, role, cert };

    // Assemble an AccessRequest: identity (from the session) + the request's purpose (from the DTO)
    let access_req = AccessRequest {
        resource: dto.resource,
        subject,
        context: RequestContext {
            action: dto.action,
            request_id: dto.request_id,
            risk_signal: RiskSignal::Normal,  // For MVP RiskSignal -> Normal
        },
    };

    // Check via the PE and map the Decision into the VerifyResponse
    let decision = evaluate(&access_req, &state.policy);
    let response = match decision {
        Decision::Allow { auth_level, .. } => {
            record_event(&state,
                "check",
                &access_req.subject.id,
                &access_req.resource.name,
                "allow",
                &access_req.context.request_id,
                short_id(id.as_str()));
            VerifyResponse::Allow {
                ttl_secs: ttl_remaining,
                auth_level,
                session_id: id.as_str().to_string(),
            }
        },
        Decision::Deny { reason } => {
            record_event(&state,
                "check",
                &access_req.subject.id,
                &access_req.resource.name,
                "deny",
                &access_req.context.request_id,
                short_id(id.as_str()));
            VerifyResponse::Deny { reason }
        }
        Decision::Redirect { honeypot, reason } => {
            record_event(&state,
                "check",
                &access_req.subject.id,
                &access_req.resource.name,
                "redirect",
                &access_req.context.request_id,
                short_id(id.as_str()));
            VerifyResponse::Redirect { honeypot, reason }
        }
    };
    Ok(Json(response))
}

// --- Route table ---
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/verify", post(verify))
        .route("/v1/session/check", post(check))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use std::fs;
    use zta_policy::{ActionKind, Resource, Sensitivity};
    use crate::identity::CrlSet;
    // Helpers
    fn certs_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../lab/certs")
    }

    fn read_lab_pem(name: &str) -> String {
        let path = certs_dir().join(name);
        fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
    }

    fn as_foreign_block(pem: &str) -> String {
        pem.replace("-----BEGIN CERTIFICATE-----", "-----BEGIN ZTA-NOTE-----")
            .replace("-----END CERTIFICATE-----", "-----END ZTA-NOTE-----")
    }

    fn der_of_cert(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem.as_bytes()).expect("failed to get DER from cert")
    }

    #[test]
    fn identity_comes_only_from_bound_cert() {
        // Get 2 blocks (.pem)
        let combined_pem = format!(
            "{}\n{}",
            as_foreign_block(&read_lab_pem("admin.pem")),
            read_lab_pem("alice.pem")
        );
        let peer_certs = PeerCerts(Some(vec![der_of_cert(&read_lab_pem("alice.pem"))]));

        let crl = CrlSet::empty();
        let dto = VerifyRequest {
            cert_pem: combined_pem,
            resource: Resource {
                name: "smth".to_string(),
                sensitivity: Sensitivity::Internal,
            },
            action: ActionKind::Read,
            risk_signal: RiskSignal::Normal,
            request_id: "req-test".into(),
        };

        match build_request(dto, &crl, &peer_certs, None) {
            Ok(req) => {
                assert_eq!(req.subject.id, "alice");
            }
            Err(_) => { /*fail-closed*/ }
        }
    }

    #[test]
    fn single_block_alice_binds_ok() {
        let alice_pem = read_lab_pem("alice.pem");

        let alice_der = single_block_der(&alice_pem).expect("error while decoding to DER");
        let peer_certs = PeerCerts(Some(vec![CertificateDer::from(alice_der)]));

        let crl = CrlSet::empty();
        let dto = VerifyRequest {
            cert_pem: alice_pem,
            resource: Resource {
                name: "blabla".to_string(),
                sensitivity: Sensitivity::Internal,
            },
            action: ActionKind::Read,
            risk_signal: RiskSignal::Normal,
            request_id: "1234".to_string(),
        };

        let req = build_request(dto, &crl, &peer_certs, None)
            .expect("legit single-block alice must bind");
        assert_eq!(req.subject.id, "alice");
    }

    fn valid_cert() -> CertStatus {
        CertStatus::Valid {
            expires_in_secs: 3600,
            fingerprint: "a".repeat(64),
            trusted_ca: "test-ca".to_string(),
        }
    }

    #[test]
    fn revalidate_flags_revoked_fingerprint() {
        let cert = valid_cert();
        let crl = CrlSet::parse(&"a".repeat(64)).unwrap();
        let result = revalidate_cert(&cert, &crl).unwrap();
        let CertStatus::Revoked { reason, .. } = result else {
            panic!("expected Revoked, got {result:?}");
        };
        assert_eq!(reason, "revoked after session issue");
    }

    #[test]
    fn revalidate_keeps_valid_snapshot() {
        let cert = valid_cert();
        let crl = CrlSet::empty();
        let result = revalidate_cert(&cert, &crl).unwrap();
        assert_eq!(result, cert);
    }

    #[test]
    fn revalidate_passes_through_non_valid() {
        let crl = CrlSet::empty();
        let expired = CertStatus::Expired {
            expired_at: 12345,
            reason: "certificate expired".to_string(),
        };
        let unknown = CertStatus::Unknown;
        assert_eq!(revalidate_cert(&expired, &crl).unwrap(), expired);
        assert_eq!(revalidate_cert(&unknown, &crl).unwrap(), unknown);
    }

    #[test]
    fn short_id_caps_prefix() {
        assert_eq!(short_id("0123456789abcdef"), "01234567");
        assert_eq!(short_id("abc"), "abc");   // короткая — не паникуем
    }
}
