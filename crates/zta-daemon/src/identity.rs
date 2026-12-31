#![warn(clippy::pedantic)]
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x509_parser::asn1_rs::{self as Asn1Err, FromDer};
use x509_parser::certificate::X509Certificate;
use x509_parser::error::{PEMError, X509Error};
use x509_parser::pem::parse_x509_pem;
use zta_policy::{CertStatus, Role, Subject};

// --- Identity Errors ---
#[derive(Debug)]
#[allow(dead_code)]
pub enum IdentityError {
    Io(std::io::Error),
    Parse(X509Error),
    Pem(PEMError),
    InvalidRole(String),
    MissingField(String), // for CN and OU
    NotSingleBlock,
    BadCrlLine(usize),
    Clock,
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::Io(err) => write!(f, "file reading error: {err}"),
            IdentityError::Parse(err) => write!(f, "certificate parse error: {err}"),
            IdentityError::Pem(err) => write!(f, "pem validate error: {err}"),
            IdentityError::InvalidRole(err) => write!(f, "unknown role in OU: {err}"),
            IdentityError::MissingField(err) => write!(f, "missing attribute in certificate: {err}"),
            IdentityError::NotSingleBlock => write!(f, "expected exactly one PEM block"),
            IdentityError::BadCrlLine(err) => write!(f, "line number containing junk data: {err}"),
            IdentityError::Clock => write!(f, "failed to get current time"),
        }
    }
}

impl std::error::Error for IdentityError {}
impl From<std::io::Error> for IdentityError {
    fn from(err: std::io::Error) -> Self { IdentityError::Io(err) }
}

impl From<Asn1Err::Err<PEMError>> for IdentityError {
    fn from(err: Asn1Err::Err<PEMError>) -> Self {
        let inner = match err {
            Asn1Err::Err::Error(e) | Asn1Err::Err::Failure(e) => e,
            Asn1Err::Err::Incomplete(_) => PEMError::IncompletePEM,
        };
        IdentityError::Pem(inner)
    }
}

impl From<Asn1Err::Err<X509Error>> for IdentityError {
    fn from(err: Asn1Err::Err<X509Error>) -> Self {
        let inner = match err {
            Asn1Err::Err::Error(e) | Asn1Err::Err::Failure(e) => e,
            Asn1Err::Err::Incomplete(_) => X509Error::InvalidCertificate,
        };
        IdentityError::Parse(inner)
    }
}

/// Single source of "now", so every time check handles a broken clock the same way
pub fn unix_now() -> Result<i64, IdentityError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| IdentityError::Clock)?
        .as_secs();
    i64::try_from(secs).map_err(|_| IdentityError::Clock)
}

// --- Parse String OU to enum Role ---
fn parse_role(ou: &str) -> Result<Role, IdentityError> {
    match ou.trim() {
        "admin" => Ok(Role::Admin),
        "employee" => Ok(Role::Employee),
        "serviceaccount" => Ok(Role::ServiceAccount),
        "contractor" => Ok(Role::Contractor),
        other => Err(IdentityError::InvalidRole(other.to_string())),
    }
}

pub struct CrlSet(HashSet<String>); // basic encapsulation 'newtype' pattern

impl CrlSet {
    /// Empty set for tests / "no revocations" runs
    #[must_use]
    #[allow(dead_code)]
    pub fn empty() -> Self {
        Self(HashSet::new())
    }

    // --- Load CRL & extract revoked fingerprint
    // NOTE: For MVP we use .txt CRL file, not X.509
    pub fn load(path: impl AsRef<Path>) -> Result<Self, IdentityError> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    pub(crate) fn parse(text: &str) -> Result<Self, IdentityError> {
        let mut revoked = HashSet::new();
        
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            
            let fingerprint = line.replace(':', "").to_lowercase();
            if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(IdentityError::BadCrlLine(i + 1));
            }
            revoked.insert(fingerprint);
        }
    
        Ok(Self(revoked))
    }

    // --- Summarize & check contains (from load) ---
    #[must_use]
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.0.contains(&fingerprint.replace(':', "").to_lowercase()) // pattern 'newtype -> self.0 -> CrlSet'
    }
}

/// Live CRL with bounded staleness: reloads on mtime change,
/// serves the last good set for at most `max_stale`, then fails closed
pub struct CrlCache {
    path: PathBuf,
    mtime: Option<SystemTime>,
    set: CrlSet,
    stale_since: Option<Instant>,  // when reloads started failing, None = fresh
    max_stale: Duration,
}

impl CrlCache {
    /// Single read point: parse + mtime snapshot, so `load()` and `current()` cannot diverge
    fn read_both(path: &Path) -> Result<(CrlSet, Option<SystemTime>), IdentityError> {
        let mtime = std::fs::metadata(path)?.modified().ok();
        let set = CrlSet::load(path)?;
        Ok((set, mtime))
    }

    /// Initial load CRL
    pub fn load(path: impl Into<PathBuf>, max_stale: Duration) -> Result<Self, IdentityError> {
        let path = path.into();
        let (set, mtime) = Self::read_both(&path)?;
        Ok(Self { path, mtime, set, max_stale, stale_since: None })
    }

    /// Fast path is a `stat()` call; re-read only when mtime moves.
    /// Only after `max_stale` of broken reloads — otherwise stale-but-trusted set
    pub fn current(&mut self) -> Result<&CrlSet, IdentityError> {
        let fresh = fs::metadata(&self.path).ok().and_then(|m| m.modified().ok());
        if self.mtime.is_some() && fresh == self.mtime {
            return Ok(&self.set);
        }
        match Self::read_both(&self.path) {
            Ok((set, mtime)) => {
                self.set = set;
                self.mtime = mtime;
                self.stale_since = None;
                Ok(&self.set)
            }
            Err(e) => {
                let since = self.stale_since.get_or_insert(Instant::now());
                if since.elapsed() > self.max_stale {
                    Err(e)
                } else {
                    eprintln!("crl reload failed: {e}, keeping stale set");
                    Ok(&self.set)
                }
            }
        }
    }
}

// Main function: cert + CRL → Subject
/// Pure parsing: DER + CRL -> Subject. Without I/O
pub fn parse_identity(der: &[u8], crl: &CrlSet) -> Result<Subject, IdentityError> {
    // --- Parsing raw bytes (DER) & get cert ---
    let (_, cert) = X509Certificate::from_der(der)?;

    // --- Get CN, OU, dates, fingerprint ---
    let cn: String = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .ok_or_else(|| IdentityError::MissingField("CN".to_string()))?
        .to_string();

    let ou: String = cert
        .subject()
        .iter_organizational_unit()
        .find_map(|ou| ou.as_str().ok())
        .ok_or_else(|| IdentityError::MissingField("OU".to_string()))?
        .to_string();

    let not_before: i64 = cert.validity().not_before.timestamp();
    let not_after: i64 = cert.validity().not_after.timestamp();

    let hash = Sha256::digest(der);
    let fingerprint = HEXLOWER.encode(&hash);
    let is_revoked = crl.contains(&fingerprint);

    // Trusted CA (Issuer & CN)
    let trusted_ca = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("Unknown CA")
        .to_string();

    // --- Get current time ---
    let now = unix_now()?;

    // --- Determinate CertStatus (for passing to Subject) ---
    let cert_status = if is_revoked {
        CertStatus::Revoked { revoked_at: now, reason: "found in CRL".to_string() }
    } else if not_after < now {
        CertStatus::Expired { expired_at: not_after, reason: "certificate expired".to_string() }
    } else if not_before <= now && not_after >= now {
        CertStatus::Valid { expires_in_secs: (not_after - now).cast_unsigned(), fingerprint, trusted_ca }
    } else {
        CertStatus::Unknown
    };

    // Get role from parser function (OU: String -> Role)
    let role = parse_role(&ou)?;

    // Assembly Subject
    let subject = Subject {
        id: cn,
        role,
        cert: cert_status,
    };

    // Subject ready
    Ok(subject)
}

#[allow(dead_code)]
// NOTE: Set up cli 'zta-daemon inspect <cert>' based on 'load_identity', now used it test's
/// Loads the CRL once at startup; normalizes the fingerprint format (call to `parse_identity`)
pub fn load_identity(
    cert_path: impl AsRef<Path>,
    crl_path: impl AsRef<Path>,
) -> Result<Subject, IdentityError> {
    // Read PEM & CRL text file
    let cert_pem = std::fs::read(cert_path.as_ref())?;
    let der = pem_to_single_der(&cert_pem)?;
    let crl = CrlSet::load(crl_path)?;
    parse_identity(&der, &crl)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    // needle must be non-empty
    haystack.windows(needle.len()).filter(|w| *w == needle).count()
}

/// Strict PEM to DER: exactly one block, no trailing data
/// Single parse point feeding both hashing and identity
pub fn pem_to_single_der(pem: &[u8]) -> Result<Vec<u8>, IdentityError> {
    // Markers in X509 & BEGIN and END should only happen once
    if !(count_subslice(pem, b"-----BEGIN") == 1 && count_subslice(pem, b"-----END") == 1) {
        return Err(IdentityError::NotSingleBlock);
    }

    // PEM is decoded into DER
    let (rem, pem_obj) = parse_x509_pem(pem)?;
    if !rem.trim_ascii().is_empty() {
        return Err(IdentityError::NotSingleBlock);
    }

    // Verify that the PEM block contains exactly one valid ASN.1 structure, with no trailing data
    let (rest, _cert) = X509Certificate::from_der(&pem_obj.contents)?;
    if !rest.is_empty() {
        return Err(IdentityError::NotSingleBlock);
    }

    Ok(pem_obj.contents)
}

// --- Tests ---
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::fs;
    use std::time::{Duration, SystemTime};

    // Fabrics
    fn certs_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../lab/certs")
    }
    fn cert_path(file_name: &str) -> PathBuf {
        certs_dir().join(file_name)
    }
    fn crl_path() -> PathBuf {
        certs_dir().join("crl.txt")
    }

    #[test]
    fn alice_has_valid_cert() {
        let subject = &load_identity(cert_path("alice.pem"), crl_path()).unwrap();
        assert_eq!(subject.id, "alice");
        assert_eq!(subject.role, Role::Employee);
        assert!(matches!(subject.cert, CertStatus::Valid { .. }));
    }

    #[test]
    fn admin_has_valid_cert() {
        let subject = &load_identity(cert_path("admin.pem"), crl_path()).unwrap();
        assert_eq!(subject.id, "admin");
        assert_eq!(subject.role, Role::Admin);
        assert!(matches!(subject.cert, CertStatus::Valid { .. }));
    }

    #[test]
    fn dan_has_revoked_cert() {
        let subject = &load_identity(cert_path("dan-revoked.pem"), crl_path()).unwrap();
        assert_eq!(subject.id, "dan");
        assert_eq!(subject.role, Role::Contractor);
        assert!(matches!(subject.cert, CertStatus::Revoked { .. }));
    }

    #[test]
    fn bob_has_expired_cert() {
        let subject = &load_identity(cert_path("bob-expired.pem"), crl_path()).unwrap();
        assert_eq!(subject.id, "bob");
        assert_eq!(subject.role, Role::Employee);
        assert!(matches!(subject.cert, CertStatus::Expired { .. }));
    }

    #[test]
    fn unknown_cert() {
        let subject = &load_identity(cert_path("unknown.pem"), crl_path()).unwrap();
        assert_eq!(subject.id, "unknown-user");
        assert!(matches!(subject.cert, CertStatus::Unknown));
    }

    #[test]
    fn contains_normalizes_colons_and_case() {
        let crl = CrlSet(HashSet::from(["aabbcc".to_string()]));
        assert!(crl.contains("AA:BB:CC"));
        assert!(!crl.contains("aa:bb:dd"));
    }

    fn fake_fp() -> String {
        "aabbccdd".repeat(8)
    }

    fn fake_fp_colonized() -> String {
        fake_fp().as_bytes().chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":")
    }

    fn tmp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zta-crl-{}-{tag}.txt", std::process::id()))
    }

    fn bump_mtime(path: &Path) {
        let f = fs::File::options().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn parse_normalizes_colon_fingerprint() {
        // strict format: exactly 64 hex chars, junk breaks loading
        let crl = CrlSet::parse(&fake_fp_colonized()).unwrap();
        assert!(crl.contains(&fake_fp()));
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(matches!(
            CrlSet::parse("hello world"),
            Err(IdentityError::BadCrlLine(1))
        ));
    }

    #[test]
    fn parse_rejects_short_fingerprint() {
        assert!(matches!(
            CrlSet::parse("aabbccdd"),
            Err(IdentityError::BadCrlLine(1))
        ));
    }

    #[test]
    fn cache_reloads_when_file_changes() {
        let path = tmp_path("reload");
        fs::write(&path, fake_fp()).unwrap();
        let mut cache = CrlCache::load(&path, Duration::from_secs(1000)).unwrap();
        assert!(cache.current().expect("cache not reloaded").contains(&fake_fp()));

        let fp2 = "11223344".repeat(8);
        fs::write(&path, &fp2).unwrap();
        bump_mtime(&path);
        assert!(cache.current().expect("failed to check").contains(&fp2));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn cache_keeps_stale_set_on_broken_file() {
        let path = tmp_path("stale");
        fs::write(&path, fake_fp()).unwrap();
        let mut cache = CrlCache::load(&path, Duration::from_secs(1000)).unwrap();

        fs::write(&path, "not a crl at all").unwrap();
        bump_mtime(&path);

        assert!(cache.current().expect("failed to check").contains(&fake_fp()));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn cache_load_fails_on_missing_file() {
        assert!(CrlCache::load(tmp_path("missing"), Duration::from_secs(1000)).is_err());
    }

    #[test]
    fn cache_fails_closed_after_max_stale() {
        let path = tmp_path("failclosed");
        fs::write(&path, fake_fp()).unwrap();
        let mut cache = CrlCache::load(&path, Duration::ZERO).unwrap();

        fs::write(&path, "not a crl at all").unwrap();
        bump_mtime(&path);

        assert!(cache.current().is_err());
        let _ = fs::remove_file(&path);
    }

}
