//! RFC 1928 / RFC 1929 SOCKS5 proxy listener backed by [`TunnelClient`].

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::crypto::ct_eq;
use crate::netutil::configure_tcp_stream;
use crate::proto::ChannelProto;
use crate::tunnel::client::TunnelClient;
use crate::tunnel::mux::relay_tcp_stream;

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_PASSWORD: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCESS: u8 = 0x00;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDR_NOT_SUPPORTED: u8 = 0x08;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Persistent SOCKS5 proxy server.
pub struct Socks5Server {
    pub listen_addr: String,
    pub username: String,
    pub password: String,
    pub tunnel: TunnelClient,
}

impl Socks5Server {
    /// Binds to `listen_addr` and serves SOCKS5 connections forever (until task cancellation).
    pub async fn listen_and_serve(self) -> std::io::Result<()> {
        let listener = TcpListener::bind(&self.listen_addr).await?;
        let local = listener.local_addr()?;
        let has_auth = !self.username.is_empty() && !self.password.is_empty();
        tracing::info!(
            listen = %local,
            auth = if has_auth { "user/pass" } else { "none" },
            "SOCKS5 proxy listening"
        );
        self.serve_listener(listener).await
    }

    /// Serves SOCKS5 connections on an already-bound [`TcpListener`].
    pub async fn serve_listener(self, listener: TcpListener) -> std::io::Result<()> {
        let username = std::sync::Arc::new(self.username);
        let password = std::sync::Arc::new(self.password);
        let tunnel = self.tunnel;

        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!("SOCKS5 accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let u = std::sync::Arc::clone(&username);
            let p = std::sync::Arc::clone(&password);
            let t = tunnel.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_socks5_conn(stream, &u, &p, t).await {
                    tracing::debug!(peer = %peer, "SOCKS5 connection ended: {e}");
                }
            });
        }
    }
}

async fn handle_socks5_conn(
    mut stream: TcpStream,
    expected_user: &str,
    expected_pass: &str,
    tunnel: TunnelClient,
) -> std::io::Result<()> {
    configure_tcp_stream(&stream);

    // Phase 1: Auth negotiation + CONNECT request under bounded handshake timeout.
    let target = match timeout(
        HANDSHAKE_TIMEOUT,
        negotiate_socks5(&mut stream, expected_user, expected_pass),
    )
    .await
    {
        Ok(Ok(Some(t))) => t,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "SOCKS5 handshake timeout",
            ))
        }
    };

    let (host, port) = target;
    tracing::debug!(target = %format!("{host}:{port}"), "SOCKS5 CONNECT");

    let mux_stream = match tunnel.open_channel(ChannelProto::Tcp, &host, port).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(target = %format!("{host}:{port}"), "SOCKS5 tunnel connect failed: {e}");
            let _ = send_reply(&mut stream, REP_HOST_UNREACHABLE).await;
            return Ok(());
        }
    };

    send_reply(&mut stream, REP_SUCCESS).await?;
    relay_tcp_stream(stream, mux_stream).await;
    Ok(())
}

async fn negotiate_socks5(
    stream: &mut TcpStream,
    expected_user: &str,
    expected_pass: &str,
) -> std::io::Result<Option<(String, u16)>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION {
        return Ok(None);
    }

    let nmethods = usize::from(hdr[1]);
    if nmethods == 0 {
        let _ = stream
            .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
            .await;
        return Ok(None);
    }

    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let require_auth = !expected_user.is_empty() || !expected_pass.is_empty();
    if require_auth {
        if !methods.contains(&AUTH_PASSWORD) {
            stream
                .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
                .await?;
            return Ok(None);
        }
        stream.write_all(&[SOCKS5_VERSION, AUTH_PASSWORD]).await?;

        // RFC 1929 username/password subnegotiation
        let mut ver_ulen = [0u8; 2];
        stream.read_exact(&mut ver_ulen).await?;
        if ver_ulen[0] != 0x01 {
            return Ok(None);
        }
        let mut uname = vec![0u8; usize::from(ver_ulen[1])];
        stream.read_exact(&mut uname).await?;

        let mut plen_buf = [0u8; 1];
        stream.read_exact(&mut plen_buf).await?;
        let mut passwd = vec![0u8; usize::from(plen_buf[0])];
        stream.read_exact(&mut passwd).await?;

        // Constant-time credential verification
        let u_ok = ct_eq(&uname, expected_user.as_bytes());
        let p_ok = ct_eq(&passwd, expected_pass.as_bytes());
        if !(u_ok && p_ok) {
            stream.write_all(&[0x01, 0x01]).await?;
            return Ok(None);
        }
        stream.write_all(&[0x01, 0x00]).await?;
    } else {
        if !methods.contains(&AUTH_NONE) {
            stream
                .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
                .await?;
            return Ok(None);
        }
        stream.write_all(&[SOCKS5_VERSION, AUTH_NONE]).await?;
    }

    // Request header: VER CMD RSV ATYP
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION || req[1] != CMD_CONNECT {
        send_reply(stream, REP_CMD_NOT_SUPPORTED).await?;
        return Ok(None);
    }

    let host = match req[3] {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            Ipv4Addr::from(addr).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            if len[0] == 0 {
                send_reply(stream, REP_ADDR_NOT_SUPPORTED).await?;
                return Ok(None);
            }
            let mut domain = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut domain).await?;
            let Ok(d) = String::from_utf8(domain) else {
                send_reply(stream, REP_ADDR_NOT_SUPPORTED).await?;
                return Ok(None);
            };
            d
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        _ => {
            send_reply(stream, REP_ADDR_NOT_SUPPORTED).await?;
            return Ok(None);
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    if port == 0 {
        send_reply(stream, REP_ADDR_NOT_SUPPORTED).await?;
        return Ok(None);
    }

    Ok(Some((host, port)))
}

async fn send_reply(stream: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    stream
        .write_all(&[SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}
