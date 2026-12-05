//! TLS configuration (rustls + rcgen self-signed cert generation) and constant-time Bearer token
//! authentication for `osbxd` and `osbx-secretsd`.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Output of generating (or reusing) a self-signed TLS CA + server leaf certificate on disk.
#[derive(Debug, Clone)]
pub struct GeneratedTls {
    /// Path to the CA PEM file (distribute this to clients for `--tls-ca`).
    pub ca_path: PathBuf,
    /// Path to the server leaf + CA chain PEM file.
    pub cert_path: PathBuf,
    /// Path to the server private key PEM file (`0600` on Unix).
    pub key_path: PathBuf,
    /// CA PEM text.
    pub ca_pem: String,
    /// Server certificate chain PEM text.
    pub cert_pem: String,
    /// Server private key PEM text.
    pub key_pem: String,
    /// Lowercase hex SHA-256 fingerprint of the CA certificate DER.
    pub fingerprint_sha256: String,
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Write a file readable only by the current user (`0600` on Unix).
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)
}

/// Create a directory (and parents) with mode `0700` on Unix.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Generate a cryptographically random 256-bit hex bearer token (64 hex chars).
pub fn generate_bearer_token() -> io::Result<String> {
    // rcgen::KeyPair::generate uses ring's SystemRandom CSPRNG; hashing two fresh key pairs
    // produces 256 bits of high-entropy random material with zero extra crate dependencies.
    let k1 = KeyPair::generate().map_err(|e| io::Error::other(e.to_string()))?;
    let k2 = KeyPair::generate().map_err(|e| io::Error::other(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(k1.serialize_der());
    hasher.update(k2.serialize_der());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Load or create a random bearer token at `path` (mode `0600`).
pub fn load_or_generate_token(path: &Path) -> io::Result<String> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        let trimmed = existing.trim().to_owned();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    let token = generate_bearer_token()?;
    write_private(path, format!("{token}\n").as_bytes())?;
    Ok(token)
}

/// Generate (or reuse if already present) a local CA (`ca.pem`) and a signed TLS server leaf
/// certificate (`cert.pem` + `key.pem`) in `dir` with `sans` (`localhost`, `127.0.0.1`, `::1` are
/// always included).
pub fn ensure_self_signed(
    dir: &Path,
    common_name: &str,
    extra_sans: &[String],
) -> io::Result<GeneratedTls> {
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if ca_path.exists() && cert_path.exists() && key_path.exists() {
        let ca_pem = std::fs::read_to_string(&ca_path)?;
        let cert_pem = std::fs::read_to_string(&cert_path)?;
        let key_pem = std::fs::read_to_string(&key_path)?;
        let fp = cert_fingerprint_sha256(&ca_pem)?;
        return Ok(GeneratedTls {
            ca_path,
            cert_path,
            key_path,
            ca_pem,
            cert_pem,
            key_pem,
            fingerprint_sha256: fp,
        });
    }

    // 1. Local CA certificate.
    let ca_key = KeyPair::generate().map_err(|e| io::Error::other(e.to_string()))?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| io::Error::other(e.to_string()))?;
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("{common_name} CA"));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let ca_pem = ca_cert.pem();
    let fp = sha256_hex(ca_cert.der().as_ref());
    let issuer =
        Issuer::from_ca_cert_pem(&ca_pem, ca_key).map_err(|e| io::Error::other(e.to_string()))?;

    // 2. End-entity server certificate signed by that CA (required by rustls-webpki).
    let leaf_key = KeyPair::generate().map_err(|e| io::Error::other(e.to_string()))?;
    let mut leaf_params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| io::Error::other(e.to_string()))?;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut sans = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    for s in extra_sans {
        let s = s.trim();
        if !s.is_empty() && !sans.iter().any(|x| x == s) {
            sans.push(s.to_owned());
        }
    }
    leaf_params.subject_alt_names = sans
        .into_iter()
        .filter_map(|s| match s.parse::<std::net::IpAddr>() {
            Ok(ip) => Some(SanType::IpAddress(ip)),
            Err(_) => s.try_into().ok().map(SanType::DnsName),
        })
        .collect();

    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let cert_pem = format!("{}\n{}", leaf_cert.pem(), ca_pem);
    let key_pem = leaf_key.serialize_pem();

    create_private_dir(dir)?;
    std::fs::write(&ca_path, &ca_pem)?;
    std::fs::write(&cert_path, &cert_pem)?;
    write_private(&key_path, key_pem.as_bytes())?;

    Ok(GeneratedTls {
        ca_path,
        cert_path,
        key_path,
        ca_pem,
        cert_pem,
        key_pem,
        fingerprint_sha256: fp,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Compute the SHA-256 fingerprint of the first certificate in `cert_pem`.
pub fn cert_fingerprint_sha256(cert_pem: &str) -> io::Result<String> {
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("invalid cert PEM: {e}"))
    })?;
    Ok(sha256_hex(cert.as_ref()))
}

/// Build a `rustls::ServerConfig` from PEM-encoded certificate chain and private key.
pub fn build_server_config(cert_pem: &str, key_pem: &str) -> io::Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid TLS certificate PEM: {e}"),
            )
        })?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS certificate PEM contains no certificates",
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid TLS private key PEM: {e}"),
        )
    })?;
    let cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS server config: {e}"),
            )
        })?;
    Ok(Arc::new(cfg))
}

/// Build a `rustls::ClientConfig` trusting `ca_pem` (when provided) or Mozilla WebPKI roots.
pub fn build_client_config(ca_pem: Option<&str>) -> io::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(pem) = ca_pem {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid TLS CA PEM: {e}"),
                )
            })?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS CA PEM contains no certificates",
            ));
        }
        for c in certs {
            roots.add(c).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid CA cert: {e}"))
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Constant-time byte slice equality to avoid bearer token timing side-channels.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Check `Authorization: Bearer <token>` against `expected`. Returns `true` when `expected` is
/// `None` (local IPC without token) or when the header matches in constant time.
pub fn check_bearer_auth(headers: &hyper::HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(val) = headers.get(hyper::header::AUTHORIZATION) else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let Some(token) = s.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(token.as_bytes(), expected.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_cert_builds_server_and_client_configs() {
        let dir = std::env::temp_dir().join(format!(
            "osbx-api-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cert = ensure_self_signed(&dir, "osbxd-test", &["192.168.1.5".into()]).unwrap();
        assert_eq!(cert.fingerprint_sha256.len(), 64);
        assert!(build_server_config(&cert.cert_pem, &cert.key_pem).is_ok());
        assert!(build_client_config(Some(&cert.ca_pem)).is_ok());

        // Second call reuses the exact same cert on disk.
        let cert2 = ensure_self_signed(&dir, "osbxd-test", &[]).unwrap();
        assert_eq!(cert.fingerprint_sha256, cert2.fingerprint_sha256);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bearer_auth_checks_constant_time() {
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret", b"secret1"));

        let mut headers = hyper::HeaderMap::new();
        assert!(check_bearer_auth(&headers, None));
        assert!(!check_bearer_auth(&headers, Some("tok")));
        headers.insert(
            hyper::header::AUTHORIZATION,
            "Bearer wrong".parse().unwrap(),
        );
        assert!(!check_bearer_auth(&headers, Some("tok")));
        headers.insert(hyper::header::AUTHORIZATION, "Bearer tok".parse().unwrap());
        assert!(check_bearer_auth(&headers, Some("tok")));
    }
}
