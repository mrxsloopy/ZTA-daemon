#![warn(clippy::pedantic)]
use data_encoding::HEXLOWER;
use rand::TryRng;
use rand::rngs::SysRng;
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use zta_policy::{CertStatus, Role, Subject};

// --- 'newtype' struct for incapsulation id
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

// --- Session configuration ---
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub subject_id: String,
    pub role: Role,
    pub cert: CertStatus,
    pub created_at: Instant,
    pub ttl: Duration,
}

// --- Generate unique id & read SessionId ---
impl SessionId {
    #[must_use]
    fn generate() -> Self {
        let mut raw = [0_u8; 16];
        SysRng.try_fill_bytes(&mut raw).expect("OS RNG failed");
        Self(HEXLOWER.encode(&raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// --- TTL check ---
/// Remaining TTL, `saturating_sub` does not panic after expiration
impl Session {
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.ttl.saturating_sub(self.created_at.elapsed())
    }
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.remaining().is_zero()
    }
}

// --- Session store, key -> SessionId.as_str ---
pub struct SessionStore {
    sessions: RwLock<HashMap<String, Session>>,
}

impl Default for SessionStore {
    fn default() -> Self { Self::new() }
}

// TODO: revoke endpoint (logout) + len for SIEM
#[allow(dead_code)]
impl SessionStore {
    // --- How many sessions are in the storage ---
    #[must_use]
    pub fn len(&self) -> usize {
        let map = self.sessions.read().expect("failed to check count of sessions");
        map.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // --- Сreating an empty repository ---
    /// initializes a `HashMap` and wraps it in an `RwLock`
    #[must_use]
    pub fn new() -> Self {
        Self { sessions: RwLock::new(HashMap::new()) }
    }

    // --- Creates a new session ---
    pub fn create(&self, subject: &Subject, ttl_secs: u64) -> Session {
        self.cleanup();
        let id = SessionId::generate();
        let session = Session {
            id,
            subject_id: subject.id.clone(),
            role: subject.role.clone(),
            cert: subject.cert.clone(),
            created_at: Instant::now(),
            ttl: Duration::from_secs(ttl_secs),
        };

        // Exclusive write lock
        let mut map = self.sessions.write().expect("session store lock poisoned");
        // Session into HashMap & return it
        map.insert(session.id.as_str().to_string(), session.clone());
        session
    }

    // --- Returns a copy of the session ---
    #[must_use]
    /// Only active sessions, expired ones are filtered out (defunct sessions await `cleanup`)
    pub fn get(&self, id: &str) -> Option<Session> {
        let map = self.sessions.read().expect("session store lock poisoned");
        map.get(id).filter(|s| !s.is_expired()).cloned()
    }

    // --- Remove session (if 'true' = the session existed and was deleted) ---
    pub fn revoke(&self, id: &str) -> bool {
        let mut map = self.sessions.write().expect("session store lock poisoned");
        map.remove(id).is_some()
    }

    // --- Removes all expired sessions from the storage ---
    fn cleanup(&self) {
        let mut map = self.sessions.write().expect("session store lock poisoned");
        map.retain(|_, s: &mut Session| !s.is_expired());
    }
}

// --- Tests ---
#[cfg(test)]
mod tests {
    use super::*;
    use zta_policy::{CertStatus, Role, Subject};

    // --- Fabrics ---
    fn subject() -> Subject {
        Subject {
            id: "alice".to_string(),
            role: Role::Employee,
            cert: CertStatus::Valid {
                expires_in_secs: 300,
                fingerprint: "aa:bb:cc".to_string(),
                trusted_ca: "ZTA Demo Root CA".to_string(),
            },
        }
    }
    fn store() -> SessionStore {
        SessionStore::new()
    }

    #[test]
    fn create_and_get_returns_live_session() {
        let store = store();
        let session = store.create(&subject(), 300);
        let id = session.id.as_str();
        assert!(store.get(id).is_some());
    }

    #[test]
    fn each_create_mints_unique_id() {
        let store = store();
        let session1 = store.create(&subject(), 300);
        let session2 = store.create(&subject(), 300);
        assert_ne!(session1.id, session2.id);
    }

    #[test]
    fn get_returns_none_for_unknown_id() {
        let store = store();
        assert!(store.get("invalid-id").is_none());
    }

    #[test]
    fn get_returns_none_for_expired_session() {
        let store = store();
        let session = store.create(&subject(), 0);
        let id = session.id.as_str();
        assert!(store.get(id).is_none());
    }

    #[test]
    fn expired_session_lingers_until_cleanup() {
        let store = store();
        let session = store.create(&subject(), 0);
        let id = session.id.as_str();
        assert!(store.get(id).is_none());
        assert_eq!(store.len(), 1);
        store.cleanup();
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn cleanup_keeps_live_sessions() {
        let store = store();
        let session_alive = store.create(&subject(), 300);
        store.create(&subject(), 0);
        store.cleanup();
        assert!(store.get(session_alive.id.as_str()).is_some());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn revoke_removes_existing_session() {
        let store = store();
        let session = store.create(&subject(), 300);
        let id = session.id.as_str();
        assert!(store.revoke(id));
        assert!(store.get(id).is_none());
    }

    #[test]
    fn revoke_unknown_id_returns_false() {
        let store = store();
        assert!(!store.revoke("no-such-id"));
    }

    #[test]
    fn remaining_never_underflows() {
        let store = store();
        let session = store.create(&subject(), 0);
        assert!(session.remaining().is_zero());
        assert!(session.is_expired());
    }
}
