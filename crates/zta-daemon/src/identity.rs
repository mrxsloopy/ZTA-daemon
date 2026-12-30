#![warn(clippy::pedantic)]
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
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
    NotSingleBlock,       // more than one - fail closed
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
        let crl_data = std::fs::read_to_string(path.as_ref())?;
        let mut revoked_fingerprint = HashSet::new();
        for line in crl_data.lines() {
            let clean_line = line.trim();
            if clean_line.is_empty() || clean_line.starts_with('#') {
                continue;
            }
            revoked_fingerprint.insert(clean_line.replace(':', "").to_lowercase());
        }
        Ok(CrlSet(revoked_fingerprint))
    }

    // --- Summarize & check contains (from load) ---
    #[must_use]
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.0.contains(&fingerprint.replace(':', "").to_lowercase()) // pattern 'newtype -> self.0 -> CrlSet'
    }
}

// Main function: cert + CRL → Subject
/// Pure parsing: DER + CRL -> Subject. Without I/O
pub fn parse_identity(der: &[u8], crl: &CrlSet) -> Result<Subject, IdentityError> {
    // --- Parsing raw bytes (removing the PEM wrapper) & get cert ---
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .cast_signed();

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

    // Parse DER bytes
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
}
