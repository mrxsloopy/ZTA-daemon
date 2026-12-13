use std::time::{Duration, Instant};
use zta_policy::{Role, Subject};
use std::sync::RwLock;
use std::collections::HashMap;
use rand::rngs::SysRng;
use rand::TryRng;
use data_encoding::HEXLOWER; 

// --- 'newtype' struct for incapsulation id
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

// --- Session coonfiguration ---
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub subject_id: String,
    pub role: Role,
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
#[allow(dead_code)]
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

#[allow(dead_code)]
impl SessionStore {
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
        let mut map = self.sessions.write().expect("the session existed and was deleted");
        map.retain(|_, s: &mut Session| !s.is_expired());
    }
}
