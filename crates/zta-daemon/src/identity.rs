#![warn(clippy::pedantic)]
use std::collections::HashSet;
use data_encoding::HEXLOWER;
use sha2::{Sha256, Digest};
use zta_policy::{Subject, Role, CertStatus};
use x509_parser::error::{PEMError, X509Error};
use x509_parser::pem::parse_x509_pem;
use x509_parser::asn1_rs as Asn1Err;

// --- Identity structures ---
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCert {
    pub id_cn: String,
    pub role_ou: String,
    pub fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
}

// --- Identity Errors ---
#[derive(Debug)]
pub enum IdentityError {
    Io(std::io::Error),
    Parse(X509Error),
    Pem(PEMError),
    InvalidRole(String),
    MissingField(String),  // for CN and OU
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::Io(err) => write!(f, "file reading error: {err}"),
            IdentityError::Parse(err) => write!(f, "certificate parse error: {err}"),
            IdentityError::Pem(err) => write!(f, "pem validate error: {err}"),
            IdentityError::InvalidRole(err) => write!(f, "unknown role in OU: {err}"),
            IdentityError::MissingField(err) => write!(f, "missing attribute in certificate: {err}"),
        }
    }
}

impl std::error::Error for IdentityError {}
impl From<std::io::Error> for IdentityError {
    fn from(err: std::io::Error) -> Self { IdentityError::Io(err) }
}

/*impl From<X509Error> for IdentityError {
    fn from(err: X509Error) -> Self { IdentityError::Parse(err) }
}

impl From<PEMError> for IdentityError {
    fn from(err: PEMError) -> Self { IdentityError::Pem(err) }
}*/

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

// Main function: cert + CRL → Subject
pub fn load_identity(
    cert_path: impl AsRef<std::path::Path>,
    crl_path: impl AsRef<std::path::Path>,
) -> Result<Subject, IdentityError> {
    // Read PEM & CRL text file
    let cert_data = std::fs::read(cert_path.as_ref())?;
    let crl_data = std::fs::read_to_string(crl_path.as_ref())?;  

    // NOTE: For MVP we use .txt CRL file, not X.509

    // Parsing raw bytes (removing thr PEM wrapper) & get cert
    let (_, cert_pem) = parse_x509_pem(&cert_data)?;
    let cert = cert_pem.parse_x509()?;

    // Load revoked CRL from file
    let mut revoked_fingerprint = HashSet::new();
    for line in crl_data.lines() {
        let clean_line = line.trim();

        if clean_line.is_empty() || clean_line.starts_with('#') {
            continue;
        }
        revoked_fingerprint.insert(clean_line.replace(':', "").to_lowercase());
    }

    // --- Get CN, OU, dates, fingerprint ---
    let cn = cert.subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .ok_or_else(|| IdentityError::MissingField("CN".to_string()))?
        .to_string();
    
    let ou = cert.subject()
        .iter_organizational_unit()
        //.filter_map(|ou| ou.as_str().ok())
        .find_map(|ou| ou.as_str().ok())
        //.next()
        .ok_or_else(|| IdentityError::MissingField("OU".to_string()))?
        .to_string();
    
    let not_before: i64 = cert.validity().not_before.timestamp();
    let not_after: i64 = cert.validity().not_after.timestamp();

    let hash = Sha256::digest(&cert_pem.contents);
    let fingerprint = HEXLOWER.encode(&hash);
    let is_revoked = revoked_fingerprint.contains(&fingerprint);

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

    // --- Get current time ---
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs().cast_signed();

    // --- Determinate CertStatus (for passing to Subject) ---
    let cert_status = if is_revoked {
        CertStatus::Revoked { revoked_at: now, reason: "found in CRL".to_string() }
    } else if not_after < now {
        CertStatus::Expired { expired_at: not_after, reason: "certificate expired".to_string() }
    } else if not_before <= now && not_after >= now {
        CertStatus::Valid { expires_in_secs: (not_after - now).cast_unsigned(), fingerprint, trusted_ca: "ZTA Demo Root CA".to_string() }
    } else {
        CertStatus::Unknown
    };

    // Get role from parser function (OU: String -> Role)
    let role = parse_role(&ou)?;    

    // Assemmbly Subject
    let subject = Subject {
        id: cn,
        role,
        cert: cert_status,
    };

    // Subject ready
    Ok(subject)
}
