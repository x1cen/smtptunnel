//! Self-signed CA and server TLS certificate generation (ECDSA P-256 / P-384 via `rcgen` + `ring`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use thiserror::Error;
use time::{Duration, OffsetDateTime};

use crate::config::write_secret_file;

/// Certificate generation options.
#[derive(Debug, Clone)]
pub struct CertOptions {
    pub hostname: String,
    pub output_dir: String,
    pub days: u32,
    /// Key size hint (256 -> P-256, 384 -> P-384; legacy RSA sizes like 2048/4096 map to P-256/P-384).
    pub key_size: u32,
}

/// Certificate generation errors.
#[derive(Debug, Error)]
pub enum CertError {
    #[error("invalid hostname {0:?}")]
    InvalidHostname(String),
    #[error("invalid validity days: {0}")]
    InvalidDays(u32),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
}

/// Validates a hostname or IP string to prevent path traversal or CRLF injection.
pub fn validate_hostname(hostname: &str) -> Result<(), CertError> {
    if hostname.is_empty() || hostname.len() > 253 {
        return Err(CertError::InvalidHostname(hostname.to_string()));
    }
    // Accept valid IPv4 or IPv6 literals directly.
    if hostname.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if hostname.starts_with('.')
        || hostname.starts_with('-')
        || hostname.ends_with('.')
        || hostname.contains("..")
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(CertError::InvalidHostname(hostname.to_string()));
    }
    Ok(())
}

/// Generates a self-signed CA (`ca.key`, `ca.crt`) and a CA-signed server certificate
/// (`server.key`, `server.crt`) in `opts.output_dir`.
///
/// Private keys are created with `0600` permissions on Unix.
pub fn generate(opts: &CertOptions) -> Result<Vec<String>, CertError> {
    validate_hostname(&opts.hostname)?;
    let days = if opts.days == 0 { 1095 } else { opts.days };
    if days > 3650 {
        return Err(CertError::InvalidDays(days));
    }

    let alg = if opts.key_size >= 384 && opts.key_size != 2048 {
        &PKCS_ECDSA_P384_SHA384
    } else {
        &PKCS_ECDSA_P256_SHA256
    };

    let out_dir = Path::new(&opts.output_dir);
    fs::create_dir_all(out_dir)?;

    let now = OffsetDateTime::now_utc();
    let not_before = now - Duration::hours(1);

    // --- CA Certificate ---
    let ca_key = KeyPair::generate_for(alg)?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    ca_params.not_before = not_before;
    ca_params.not_after = now + Duration::days(i64::from(days).saturating_mul(3).min(7300));
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CountryName, "US");
    ca_dn.push(DnType::StateOrProvinceName, "California");
    ca_dn.push(DnType::LocalityName, "San Francisco");
    ca_dn.push(DnType::OrganizationName, "SMTP Tunnel");
    ca_dn.push(DnType::CommonName, "SMTP Tunnel CA");
    ca_params.distinguished_name = ca_dn;

    let ca_cert = ca_params.self_signed(&ca_key)?;

    // --- Server Certificate ---
    let server_key = KeyPair::generate_for(alg)?;
    let mut srv_params = CertificateParams::default();
    srv_params.is_ca = IsCa::NoCa;
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    srv_params.not_before = not_before;
    srv_params.not_after = now + Duration::days(i64::from(days));

    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CountryName, "US");
    srv_dn.push(DnType::StateOrProvinceName, "California");
    srv_dn.push(DnType::LocalityName, "San Francisco");
    srv_dn.push(DnType::OrganizationName, "Example Mail Services");
    srv_dn.push(DnType::CommonName, opts.hostname.clone());
    srv_params.distinguished_name = srv_dn;

    let mut sans = Vec::new();
    if let Ok(ip) = opts.hostname.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    } else if let Ok(dns) = opts.hostname.clone().try_into() {
        sans.push(SanType::DnsName(dns));
        // Only synthesize `smtp.<parent>` when parent still has at least two labels (e.g., mail.example.com -> smtp.example.com).
        if let Some((_, rest)) = opts.hostname.split_once('.') {
            if rest.contains('.') {
                if let Ok(smtp_dns) = format!("smtp.{rest}").try_into() {
                    sans.push(SanType::DnsName(smtp_dns));
                }
            }
        }
    }
    if let Ok(lh) = "localhost".to_string().try_into() {
        sans.push(SanType::DnsName(lh));
    }
    sans.push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    srv_params.subject_alt_names = sans;

    let server_cert = srv_params.signed_by(&server_key, &ca_cert, &ca_key)?;

    // --- Write files ---
    let ca_key_path = out_dir.join("ca.key");
    let ca_crt_path = out_dir.join("ca.crt");
    let srv_key_path = out_dir.join("server.key");
    let srv_crt_path = out_dir.join("server.crt");

    write_secret_file(&ca_key_path, ca_key.serialize_pem().as_bytes())?;
    fs::write(&ca_crt_path, ca_cert.pem())?;
    write_secret_file(&srv_key_path, server_key.serialize_pem().as_bytes())?;
    fs::write(&srv_crt_path, server_cert.pem())?;

    Ok(vec![
        ca_key_path.display().to_string(),
        ca_crt_path.display().to_string(),
        srv_key_path.display().to_string(),
        srv_crt_path.display().to_string(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientConfig, ServerConfig};
    use crate::netutil::{build_client_tls_config, build_server_tls_config};

    #[test]
    fn generates_valid_ca_and_server_certs_accepted_by_rustls() {
        let dir = tempfile::tempdir().unwrap();
        let written = generate(&CertOptions {
            hostname: "mail.example.com".to_string(),
            output_dir: dir.path().display().to_string(),
            days: 365,
            key_size: 256,
        })
        .unwrap();
        assert_eq!(written.len(), 4);

        let srv_cfg = ServerConfig {
            cert_file: dir.path().join("server.crt").display().to_string(),
            key_file: dir.path().join("server.key").display().to_string(),
            ..Default::default()
        };
        build_server_tls_config(&srv_cfg).unwrap();

        let cli_cfg = ClientConfig {
            ca_cert: dir.path().join("ca.crt").display().to_string(),
            ..Default::default()
        };
        build_client_tls_config(&cli_cfg).unwrap();
    }

    #[test]
    fn rejects_path_traversal_hostname() {
        assert!(validate_hostname("../../etc/cron.d").is_err());
        assert!(validate_hostname("mail.example.com\r\n").is_err());
    }
}
