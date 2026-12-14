//! Network utilities: TCP socket tuning, IP/CIDR whitelist matching, and fail-closed TLS setup.

use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, RootCertStore,
    ServerConfig as RustlsServerConfig, SignatureScheme,
};
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use tokio::net::TcpStream;

use crate::config::{ClientConfig, ServerConfig};

/// Network and TLS configuration errors.
#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("invalid server name {0:?}")]
    InvalidServerName(String),
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[expect(
        deprecated,
        reason = "ring provider avoids aws-lc-rs CMake/bindgen cross-compilation overhead"
    )]
    {
        Arc::new(rustls::crypto::ring::default_provider())
    }
}

/// Ensures the global `rustls` ring crypto provider is installed once.
pub fn ensure_crypto_provider() {
    #[expect(
        deprecated,
        reason = "ring provider avoids aws-lc-rs CMake/bindgen cross-compilation overhead"
    )]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Configures a [`TcpStream`] for low-latency, resilient WAN tunneling:
/// - `TCP_NODELAY = true` (eliminates Nagle + delayed-ACK 40ms stalls)
/// - OS TCP keepalive (idle 15s, interval 5s, retries 3) for NAT & dead-peer detection.
pub fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let keepalive = keepalive.with_retries(3);
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) into their IPv4 form.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns `true` if `client_ip` matches any CIDR or single IP in `whitelist` (or if `whitelist` is empty).
pub fn is_ip_allowed(client_ip: IpAddr, whitelist: &[String]) -> bool {
    if whitelist.is_empty() {
        return true;
    }
    let normalized = normalize_ip(client_ip);
    for entry in whitelist {
        if entry == "0.0.0.0/0" || entry == "::/0" {
            return true;
        }
        if let Ok(net) = entry.parse::<IpNet>() {
            if net.contains(&normalized) {
                return true;
            }
            if let IpAddr::V4(v4) = normalized {
                let mapped = IpAddr::V6(v4.to_ipv6_mapped());
                if net.contains(&mapped) {
                    return true;
                }
            }
            continue;
        }
        if let Ok(ip) = entry.parse::<IpAddr>() {
            if normalize_ip(ip) == normalized {
                return true;
            }
        }
    }
    false
}

/// Extracts the hostname (without brackets or port) from a `host:port` or `[ipv6]:port` string.
pub fn host_from_addr(addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    if let Some((host, _port)) = addr.rsplit_once(':') {
        // Avoid splitting bare IPv6 without brackets.
        if !host.contains(':') {
            return host.to_string();
        }
    }
    addr.to_string()
}

/// Parses a `host:port` string into `(host, port)`, properly handling IPv6 bracket notation.
pub fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid bracketed address: {addr:?}"))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("invalid port in {addr:?}"))?;
        if port == 0 {
            return Err("port cannot be 0".to_string());
        }
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("missing port in {addr:?}"))?;
    if host.is_empty() || host.contains(':') {
        return Err(format!("invalid host in {addr:?}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in {addr:?}"))?;
    if port == 0 {
        return Err("port cannot be 0".to_string());
    }
    Ok((host.to_string(), port))
}

/// Loads TLS certificates and private key from PEM files and builds a [`RustlsServerConfig`]
/// honoring `server.tls.min_version` (`"1.2"` or `"1.3"`).
pub fn build_server_tls_config(cfg: &ServerConfig) -> Result<Arc<RustlsServerConfig>, NetError> {
    ensure_crypto_provider();
    let certs = load_certs(Path::new(&cfg.cert_file))?;
    let key = load_private_key(Path::new(&cfg.key_file))?;

    let versions: &[&'static rustls::SupportedProtocolVersion] = match cfg.tls.min_version.as_str()
    {
        "1.3" => &[&rustls::version::TLS13],
        "1.2" | "" => &[&rustls::version::TLS13, &rustls::version::TLS12],
        other => {
            return Err(NetError::Tls(format!(
                "unsupported server.tls.min_version: {other:?}"
            )))
        }
    };

    let server_cfg = RustlsServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)
        .map_err(|e| NetError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| NetError::Tls(e.to_string()))?;

    Ok(Arc::new(server_cfg))
}

/// Builds a fail-closed [`RustlsClientConfig`].
///
/// Unlike the legacy Go implementation, this NEVER silently falls back to skipping certificate
/// verification when `ca_cert` is missing or unreadable!
pub fn build_client_tls_config(cfg: &ClientConfig) -> Result<Arc<RustlsClientConfig>, NetError> {
    ensure_crypto_provider();
    let provider = ring_provider();

    if cfg.insecure_skip_verify {
        tracing::warn!(
            "TLS certificate verification is DISABLED (insecure_skip_verify = true); vulnerable to MITM"
        );
        let client_cfg = RustlsClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth();
        return Ok(Arc::new(client_cfg));
    }

    let mut root_store = RootCertStore::empty();
    if cfg.ca_cert.trim().is_empty() {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        let ca_certs = load_certs(Path::new(&cfg.ca_cert))?;
        let (added, _ignored) = root_store.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(NetError::Tls(format!(
                "no valid CA certificates found in {}",
                cfg.ca_cert
            )));
        }
    }

    let client_cfg = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetError::Tls(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(client_cfg))
}

/// Resolves the TLS [`ServerName`] for client verification.
pub fn resolve_tls_server_name(cfg: &ClientConfig) -> Result<ServerName<'static>, NetError> {
    let raw = if cfg.server_name.trim().is_empty() {
        host_from_addr(&cfg.server)
    } else {
        cfg.server_name.trim().to_string()
    };
    ServerName::try_from(raw.clone()).map_err(|_| NetError::InvalidServerName(raw))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, NetError> {
    let file = File::open(path)
        .map_err(|e| NetError::Tls(format!("open certificate file {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| NetError::Tls(format!("parse PEM certs {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(NetError::Tls(format!(
            "no certificates found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, NetError> {
    let file = File::open(path)
        .map_err(|e| NetError::Tls(format!("open private key file {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| NetError::Tls(format!("parse PEM private key {}: {e}", path.display())))?
        .ok_or_else(|| NetError::Tls(format!("no private key found in {}", path.display())))
}

/// Explicit opt-in verifier used ONLY when `client.insecure_skip_verify = true`.
#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_handles_ipv4_mapped_ipv6_and_cidrs() {
        let wl = vec!["10.0.0.0/8".to_string(), "192.168.1.5".to_string()];
        assert!(is_ip_allowed("10.1.2.3".parse().unwrap(), &wl));
        assert!(is_ip_allowed("::ffff:10.1.2.3".parse().unwrap(), &wl));
        assert!(is_ip_allowed("192.168.1.5".parse().unwrap(), &wl));
        assert!(is_ip_allowed("::ffff:192.168.1.5".parse().unwrap(), &wl));
        assert!(!is_ip_allowed("172.16.0.1".parse().unwrap(), &wl));
    }

    #[test]
    fn split_host_port_handles_ipv4_ipv6_and_domain() {
        assert_eq!(
            split_host_port("example.com:587").unwrap(),
            ("example.com".to_string(), 587)
        );
        assert_eq!(
            split_host_port("[::1]:587").unwrap(),
            ("::1".to_string(), 587)
        );
        assert!(split_host_port("example.com:0").is_err());
        assert!(split_host_port("::1:587").is_err());
    }

    #[test]
    fn client_tls_fails_closed_on_missing_ca_cert() {
        let cfg = ClientConfig {
            ca_cert: "/nonexistent/path/ca.crt".to_string(),
            insecure_skip_verify: false,
            ..Default::default()
        };
        assert!(build_client_tls_config(&cfg).is_err());
    }
}
