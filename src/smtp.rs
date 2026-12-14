//! SMTP STARTTLS cover handshake (Postfix mimicry) with zero-byte-loss binary upgrade,
//! bounded line reads, STARTTLS command-injection rejection, and session nonce exchange.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};

use crate::crypto::{
    generate_auth_token, generate_session_nonce, verify_auth_token, ReplayCache, AUTH_MAX_AGE_SECS,
    SESSION_NONCE_LEN,
};

/// Maximum permitted length of a single SMTP line during handshake (prevents pre-auth OOM `DoS`).
const MAX_SMTP_LINE_LEN: usize = 4096;
/// Maximum number of multiline `250-` lines accepted from a peer.
const MAX_MULTILINE_RESPONSES: usize = 32;
/// Overall deadline for completing the entire SMTP + TLS + AUTH + BINARY handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// SMTP handshake errors.
#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("handshake timed out")]
    Timeout,
    #[error("SMTP line exceeded maximum length ({MAX_SMTP_LINE_LEN} bytes)")]
    LineTooLong,
    #[error("unexpected EOF during SMTP handshake")]
    UnexpectedEof,
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("authentication failed")]
    AuthFailed,
    #[error("plaintext pipelining detected before STARTTLS")]
    StartTlsPipelining,
}

/// Output of a completed server-side SMTP handshake.
pub struct ServerHandshakeResult {
    pub username: String,
    pub stream: server::TlsStream<TcpStream>,
    /// Any bytes already read into the post-TLS line buffer after `BINARY\r\n`.
    /// Must be handed directly to [`crate::proto::FrameReader`] so ZERO bytes are lost!
    pub leftover: BytesMut,
    pub client_nonce: [u8; SESSION_NONCE_LEN],
    pub server_nonce: [u8; SESSION_NONCE_LEN],
}

/// Output of a completed client-side SMTP handshake.
pub struct ClientHandshakeResult {
    pub stream: client::TlsStream<TcpStream>,
    /// Any bytes already read into the post-TLS line buffer after `299 Binary mode activated ...`.
    /// Must be handed directly to [`crate::proto::FrameReader`] so ZERO bytes are lost!
    pub leftover: BytesMut,
    pub client_nonce: [u8; SESSION_NONCE_LEN],
    pub server_nonce: [u8; SESSION_NONCE_LEN],
}

/// Reads a single `\n`-terminated SMTP line capped at [`MAX_SMTP_LINE_LEN`] bytes.
async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<String, HandshakeError> {
    let mut line = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(HandshakeError::UnexpectedEof);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if line.len() + pos + 1 > MAX_SMTP_LINE_LEN {
                return Err(HandshakeError::LineTooLong);
            }
            line.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            break;
        }
        let chunk_len = available.len();
        if line.len() + chunk_len > MAX_SMTP_LINE_LEN {
            return Err(HandshakeError::LineTooLong);
        }
        line.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    // Strip trailing \r\n or \n.
    if line.ends_with(b"\n") {
        line.pop();
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    String::from_utf8(line)
        .map_err(|_| HandshakeError::Protocol("non-UTF-8 SMTP command".to_string()))
}

async fn write_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    line: &str,
) -> Result<(), HandshakeError> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await?;
    Ok(())
}

/// Performs the server-side SMTP STARTTLS handshake, authenticating the client, checking
/// per-user IP whitelist before acknowledging auth, and upgrading to binary mode without
/// dropping a single byte.
pub async fn server_handshake<S, F>(
    stream: TcpStream,
    hostname: &str,
    tls_config: Arc<RustlsServerConfig>,
    users: &HashMap<String, String, S>,
    replay_cache: &ReplayCache,
    is_user_allowed: F,
) -> Result<ServerHandshakeResult, HandshakeError>
where
    S: std::hash::BuildHasher,
    F: Fn(&str) -> bool,
{
    timeout(
        HANDSHAKE_TIMEOUT,
        server_handshake_inner(
            stream,
            hostname,
            tls_config,
            users,
            replay_cache,
            is_user_allowed,
        ),
    )
    .await
    .map_err(|_| HandshakeError::Timeout)?
}

async fn server_handshake_inner<S, F>(
    stream: TcpStream,
    hostname: &str,
    tls_config: Arc<RustlsServerConfig>,
    users: &HashMap<String, String, S>,
    replay_cache: &ReplayCache,
    is_user_allowed: F,
) -> Result<ServerHandshakeResult, HandshakeError>
where
    S: std::hash::BuildHasher,
    F: Fn(&str) -> bool,
{
    let mut reader = BufReader::new(stream);

    // Phase 1: Plaintext Postfix SMTP mimicry
    write_line(
        reader.get_mut(),
        &format!("220 {hostname} ESMTP Postfix (Ubuntu)"),
    )
    .await?;

    let ehlo = read_bounded_line(&mut reader).await?;
    let ehlo_upper = ehlo.to_ascii_uppercase();
    if !ehlo_upper.starts_with("EHLO") && !ehlo_upper.starts_with("HELO") {
        return Err(HandshakeError::Protocol(format!(
            "expected EHLO, got {ehlo:?}"
        )));
    }

    let caps = format!(
        "250-{hostname}\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n"
    );
    reader.get_mut().write_all(caps.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let starttls = read_bounded_line(&mut reader).await?;
    if !starttls.eq_ignore_ascii_case("STARTTLS") {
        return Err(HandshakeError::Protocol(format!(
            "expected STARTTLS, got {starttls:?}"
        )));
    }

    // Security (CVE-2011-0411): reject any smuggled plaintext bytes buffered after STARTTLS!
    if !reader.buffer().is_empty() {
        return Err(HandshakeError::StartTlsPipelining);
    }

    write_line(reader.get_mut(), "220 2.0.0 Ready to start TLS").await?;

    // Phase 2: TLS upgrade
    let raw_stream = reader.into_inner();
    let acceptor = TlsAcceptor::from(tls_config);
    let tls_stream = acceptor.accept(raw_stream).await?;

    // Phase 3: Encrypted EHLO, AUTH PLAIN, BINARY upgrade
    let mut tls_reader = BufReader::new(tls_stream);

    let post_ehlo = read_bounded_line(&mut tls_reader).await?;
    let post_ehlo_upper = post_ehlo.to_ascii_uppercase();
    if !post_ehlo_upper.starts_with("EHLO") && !post_ehlo_upper.starts_with("HELO") {
        return Err(HandshakeError::Protocol(format!(
            "expected post-TLS EHLO, got {post_ehlo:?}"
        )));
    }

    let post_caps = format!("250-{hostname}\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n");
    tls_reader.get_mut().write_all(post_caps.as_bytes()).await?;
    tls_reader.get_mut().flush().await?;

    let auth_line = read_bounded_line(&mut tls_reader).await?;
    let mut parts = auth_line.splitn(3, ' ');
    let cmd = parts.next().unwrap_or("");
    let mech = parts.next().unwrap_or("");
    let token = parts.next().unwrap_or("");

    if !cmd.eq_ignore_ascii_case("AUTH") || !mech.eq_ignore_ascii_case("PLAIN") || token.is_empty()
    {
        let _ = write_line(tls_reader.get_mut(), "535 5.7.8 Authentication failed").await;
        return Err(HandshakeError::AuthFailed);
    }

    let Ok(verified) = verify_auth_token(token, users, AUTH_MAX_AGE_SECS, replay_cache) else {
        let _ = write_line(tls_reader.get_mut(), "535 5.7.8 Authentication failed").await;
        return Err(HandshakeError::AuthFailed);
    };

    // Enforce IP whitelist BEFORE acknowledging auth (prevents credential-validity oracle).
    if !is_user_allowed(&verified.username) {
        let _ = write_line(tls_reader.get_mut(), "535 5.7.8 Authentication failed").await;
        return Err(HandshakeError::AuthFailed);
    }

    write_line(tls_reader.get_mut(), "235 2.7.0 Authentication successful").await?;

    let binary_line = read_bounded_line(&mut tls_reader).await?;
    if binary_line != "BINARY" {
        return Err(HandshakeError::Protocol(format!(
            "expected BINARY, got {binary_line:?}"
        )));
    }

    let server_nonce = generate_session_nonce();
    let nonce_hex = hex::encode(server_nonce);
    write_line(
        tls_reader.get_mut(),
        &format!("299 Binary mode activated {nonce_hex}"),
    )
    .await?;

    // CRITICAL FIX: Preserve EVERY buffered byte read past `BINARY\r\n`!
    let leftover = BytesMut::from(tls_reader.buffer());
    let tls_stream = tls_reader.into_inner();

    Ok(ServerHandshakeResult {
        username: verified.username,
        stream: tls_stream,
        leftover,
        client_nonce: verified.client_nonce,
        server_nonce,
    })
}

/// Performs the client-side SMTP STARTTLS handshake and upgrades to binary mode without
/// dropping a single buffered byte.
pub async fn client_handshake(
    stream: TcpStream,
    server_name: ServerName<'static>,
    username: &str,
    secret: &str,
    tls_config: Arc<RustlsClientConfig>,
) -> Result<ClientHandshakeResult, HandshakeError> {
    timeout(
        HANDSHAKE_TIMEOUT,
        client_handshake_inner(stream, server_name, username, secret, tls_config),
    )
    .await
    .map_err(|_| HandshakeError::Timeout)?
}

async fn expect_prefix<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    prefix: &str,
) -> Result<String, HandshakeError> {
    let line = read_bounded_line(reader).await?;
    if !line.starts_with(prefix) {
        return Err(HandshakeError::Protocol(format!(
            "expected {prefix:?}, got {line:?}"
        )));
    }
    Ok(line)
}

async fn expect_multiline_250<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<(), HandshakeError> {
    for _ in 0..MAX_MULTILINE_RESPONSES {
        let line = read_bounded_line(reader).await?;
        if line.starts_with("250 ") {
            return Ok(());
        }
        if line.starts_with("250-") {
            continue;
        }
        return Err(HandshakeError::Protocol(format!(
            "unexpected EHLO response: {line:?}"
        )));
    }
    Err(HandshakeError::Protocol(
        "too many EHLO response lines".to_string(),
    ))
}

async fn client_handshake_inner(
    stream: TcpStream,
    server_name: ServerName<'static>,
    username: &str,
    secret: &str,
    tls_config: Arc<RustlsClientConfig>,
) -> Result<ClientHandshakeResult, HandshakeError> {
    let mut reader = BufReader::new(stream);

    // Phase 1: Plaintext SMTP
    expect_prefix(&mut reader, "220").await?;
    write_line(reader.get_mut(), "EHLO tunnel-client.local").await?;
    expect_multiline_250(&mut reader).await?;
    write_line(reader.get_mut(), "STARTTLS").await?;
    expect_prefix(&mut reader, "220").await?;

    if !reader.buffer().is_empty() {
        return Err(HandshakeError::StartTlsPipelining);
    }

    // Phase 2: TLS upgrade
    let raw_stream = reader.into_inner();
    let connector = TlsConnector::from(tls_config);
    let tls_stream = connector.connect(server_name, raw_stream).await?;

    // Phase 3: Encrypted EHLO, AUTH PLAIN, BINARY
    let mut tls_reader = BufReader::new(tls_stream);

    write_line(tls_reader.get_mut(), "EHLO tunnel-client.local").await?;
    expect_multiline_250(&mut tls_reader).await?;

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| HandshakeError::Protocol("system clock before UNIX epoch".to_string()))?
        .as_secs();
    let timestamp = i64::try_from(secs)
        .map_err(|_| HandshakeError::Protocol("system clock overflow".to_string()))?;
    let client_nonce = generate_session_nonce();
    let token = generate_auth_token(secret, username, timestamp, &client_nonce);
    write_line(tls_reader.get_mut(), &format!("AUTH PLAIN {token}")).await?;
    expect_prefix(&mut tls_reader, "235").await?;

    write_line(tls_reader.get_mut(), "BINARY").await?;
    let bin_resp = expect_prefix(&mut tls_reader, "299").await?;

    // Parse server nonce from "299 Binary mode activated <32-hex-chars>"
    let nonce_hex = bin_resp
        .split_whitespace()
        .last()
        .ok_or_else(|| HandshakeError::Protocol("missing server session nonce".to_string()))?;
    let nonce_bytes = hex::decode(nonce_hex)
        .map_err(|_| HandshakeError::Protocol("invalid server session nonce hex".to_string()))?;
    let server_nonce: [u8; SESSION_NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| HandshakeError::Protocol("invalid server session nonce length".to_string()))?;

    // CRITICAL FIX: Preserve EVERY buffered byte read past `299 ...\r\n`!
    let leftover = BytesMut::from(tls_reader.buffer());
    let tls_stream = tls_reader.into_inner();

    Ok(ClientHandshakeResult {
        stream: tls_stream,
        leftover,
        client_nonce,
        server_nonce,
    })
}
