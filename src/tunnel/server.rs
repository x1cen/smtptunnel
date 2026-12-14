//! SMTP Tunnel Server: accepts SMTP STARTTLS connections, enforces IP whitelists,
//! authenticates users with anti-replay, and multiplexes outbound TCP & UDP channels.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ServerConfig as RustlsServerConfig;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::timeout;

use crate::config::Config;
use crate::crypto::{derive_session_ciphers, ReplayCache, AUTH_MAX_AGE_SECS};
use crate::netutil::{configure_tcp_stream, is_ip_allowed};
use crate::proto::{ChannelProto, MAX_APP_PAYLOAD_SIZE};
use crate::smtp::server_handshake;
use crate::tunnel::mux::{relay_tcp_stream, IncomingConnect, MuxConfig, MuxSession, SessionRole};

/// Outbound TCP connect timeout on the server.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Idle timeout for outbound UDP channels on the server.
const UDP_CHANNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// SMTP Tunnel Server.
pub struct Server {
    config: Arc<Config>,
    tls_config: Arc<RustlsServerConfig>,
    replay_cache: Arc<ReplayCache>,
    pre_auth_semaphore: Arc<Semaphore>,
    conn_semaphore: Arc<Semaphore>,
    users_map: Arc<HashMap<String, String>>,
}

impl Server {
    pub fn new(config: Config, tls_config: Arc<RustlsServerConfig>) -> Self {
        let max_conns = config.server.max_connections.max(1);
        let pre_auth_limit = (max_conns / 2).clamp(16, 256).min(max_conns);
        let users_map: HashMap<String, String> = config
            .server
            .users
            .iter()
            .map(|u| (u.username.clone(), u.secret.clone()))
            .collect();
        Self {
            config: Arc::new(config),
            tls_config,
            replay_cache: Arc::new(ReplayCache::new(AUTH_MAX_AGE_SECS)),
            pre_auth_semaphore: Arc::new(Semaphore::new(pre_auth_limit)),
            conn_semaphore: Arc::new(Semaphore::new(max_conns)),
            users_map: Arc::new(users_map),
        }
    }

    /// Binds to `server.listen` and serves incoming tunnel clients until shutdown.
    pub async fn listen_and_serve(self) -> std::io::Result<()> {
        let listener = TcpListener::bind(&self.config.server.listen).await?;
        let local_addr = listener.local_addr()?;
        tracing::info!(
            listen = %local_addr,
            hostname = %self.config.server.hostname,
            users = self.config.server.users.len(),
            "SMTP Tunnel Server listening"
        );
        self.serve_listener(listener).await
    }

    /// Serves incoming tunnel clients on an already-bound [`TcpListener`].
    pub async fn serve_listener(self, listener: TcpListener) -> std::io::Result<()> {
        let server = Arc::new(self);
        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!("accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };

            let Ok(pre_auth_permit) = Arc::clone(&server.pre_auth_semaphore).try_acquire_owned()
            else {
                tracing::warn!(
                    peer = %peer_addr,
                    "pre-auth handshake limit reached; rejecting connection"
                );
                drop(stream);
                continue;
            };

            let srv = Arc::clone(&server);
            tokio::spawn(async move {
                srv.handle_connection(stream, peer_addr, pre_auth_permit)
                    .await;
            });
        }
    }

    async fn handle_connection(
        &self,
        stream: TcpStream,
        peer_addr: SocketAddr,
        pre_auth_permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        configure_tcp_stream(&stream);
        tracing::debug!(peer = %peer_addr, "incoming connection");

        let peer_ip = peer_addr.ip();
        let cfg_ref = Arc::clone(&self.config);
        let hs = match server_handshake(
            stream,
            &self.config.server.hostname,
            Arc::clone(&self.tls_config),
            &self.users_map,
            &self.replay_cache,
            move |username| {
                cfg_ref
                    .find_user(username)
                    .is_some_and(|u| is_ip_allowed(peer_ip, &u.whitelist))
            },
        )
        .await
        {
            Ok(res) => res,
            Err(e) => {
                tracing::info!(peer = %peer_addr, "handshake failed: {e}");
                return;
            }
        };

        // Release pre-auth slot as soon as authentication succeeds, then acquire established session slot.
        drop(pre_auth_permit);
        let Ok(_session_permit) = Arc::clone(&self.conn_semaphore).try_acquire_owned() else {
            tracing::warn!(peer = %peer_addr, user = %hs.username, "max_connections reached");
            return;
        };

        let Some(user) = self.config.find_user(&hs.username) else {
            tracing::warn!(peer = %peer_addr, user = %hs.username, "authenticated user disappeared");
            return;
        };

        let user_logging = user.logging;
        let (send_cipher, recv_cipher) = if self.config.tunnel.app_encryption {
            match derive_session_ciphers(&user.secret, &hs.client_nonce, &hs.server_nonce, true) {
                Ok((s, r)) => (Some(s), Some(r)),
                Err(e) => {
                    tracing::error!(peer = %peer_addr, "session cipher derivation failed: {e}");
                    return;
                }
            }
        } else {
            (None, None)
        };

        tracing::info!(
            peer = %peer_addr,
            user = %hs.username,
            "authenticated; binary tunnel session active"
        );

        let (session, connect_rx, mut closed_rx) = MuxSession::spawn(
            hs.stream,
            MuxConfig {
                role: SessionRole::Server,
                tuning: self.config.tunnel.clone(),
                stealth: self.config.stealth.clone(),
                send_cipher,
                recv_cipher,
                leftover: hs.leftover,
            },
        );

        if let Some(rx) = connect_rx {
            serve_incoming_connects(session, rx, hs.username.clone(), user_logging).await;
        }

        while !*closed_rx.borrow() {
            if closed_rx.changed().await.is_err() {
                break;
            }
        }
        tracing::info!(peer = %peer_addr, user = %hs.username, "session ended");
    }
}

async fn serve_incoming_connects(
    session: MuxSession,
    mut rx: mpsc::Receiver<IncomingConnect>,
    username: String,
    user_logging: bool,
) {
    while let Some(req) = rx.recv().await {
        let sess = session.clone();
        let user = username.clone();
        // CRITICAL FIX: spawn each outbound dial independently so a slow/unreachable target
        // NEVER stalls any other channel or the session read loop!
        tokio::spawn(async move {
            handle_channel_connect(sess, req, &user, user_logging).await;
        });
    }
}

async fn handle_channel_connect(
    session: MuxSession,
    req: IncomingConnect,
    username: &str,
    user_logging: bool,
) {
    let ch_id = req.channel_id;
    match req.proto {
        ChannelProto::Tcp => {
            if user_logging {
                tracing::debug!(
                    user = %username,
                    ch = ch_id,
                    target = %format!("{}:{}", req.host, req.port),
                    "TCP CONNECT"
                );
            }
            let dial_res = timeout(
                OUTBOUND_CONNECT_TIMEOUT,
                TcpStream::connect((req.host.as_str(), req.port)),
            )
            .await;

            let dest = match dial_res {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    if user_logging {
                        tracing::debug!(
                            user = %username,
                            ch = ch_id,
                            target = %format!("{}:{}", req.host, req.port),
                            "TCP connect failed: {e}"
                        );
                    }
                    session.reject_connect(req.stream, &e.to_string()).await;
                    return;
                }
                Err(_) => {
                    session.reject_connect(req.stream, "connect timeout").await;
                    return;
                }
            };

            if session.accept_connect(ch_id).await.is_err() {
                return;
            }
            relay_tcp_stream(dest, req.stream).await;
        }

        ChannelProto::Udp => {
            if user_logging {
                tracing::debug!(
                    user = %username,
                    ch = ch_id,
                    target = %format!("{}:{}", req.host, req.port),
                    "UDP CONNECT"
                );
            }
            let resolved_addrs: Vec<SocketAddr> = match timeout(
                OUTBOUND_CONNECT_TIMEOUT,
                tokio::net::lookup_host((req.host.as_str(), req.port)),
            )
            .await
            {
                Ok(Ok(addrs)) => addrs.collect(),
                Ok(Err(e)) => {
                    session.reject_connect(req.stream, &e.to_string()).await;
                    return;
                }
                Err(_) => {
                    session
                        .reject_connect(req.stream, "DNS resolution timeout")
                        .await;
                    return;
                }
            };

            if resolved_addrs.is_empty() {
                session
                    .reject_connect(req.stream, "DNS resolution returned no addresses")
                    .await;
                return;
            }

            let mut connected_udp = None;
            let mut last_err = String::from("UDP connect failed");
            for resolved in resolved_addrs {
                let bind_addr = if resolved.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                match UdpSocket::bind(bind_addr).await {
                    Ok(sock) => match sock.connect(resolved).await {
                        Ok(()) => {
                            connected_udp = Some(sock);
                            break;
                        }
                        Err(e) => last_err = e.to_string(),
                    },
                    Err(e) => last_err = e.to_string(),
                }
            }

            let Some(udp) = connected_udp else {
                session.reject_connect(req.stream, &last_err).await;
                return;
            };

            if session.accept_connect(ch_id).await.is_err() {
                return;
            }
            relay_udp_socket(udp, req.stream).await;
        }
    }
}

/// Relays UDP datagrams bidirectionally over a multiplexed channel with shared bidirectional idle timeout.
async fn relay_udp_socket(udp: UdpSocket, mux: crate::tunnel::mux::MuxStream) {
    let udp = Arc::new(udp);
    let (mut mux_read, mut mux_write) = mux.into_split();
    let origin = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let idle_ms = UDP_CHANNEL_IDLE_TIMEOUT.as_millis() as u64;
    let poll_step = Duration::from_secs(5);

    let udp_send = Arc::clone(&udp);
    let act_rx = Arc::clone(&last_activity_ms);
    let mut mux_to_udp = tokio::spawn(async move {
        loop {
            match timeout(poll_step, mux_read.recv()).await {
                Ok(Ok(Some(datagram))) => {
                    act_rx.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if udp_send.send(&datagram).await.is_err() {
                        break;
                    }
                }
                Ok(Ok(None) | Err(_)) => break,
                Err(_) => {
                    let now_ms = origin.elapsed().as_millis() as u64;
                    let last = act_rx.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(last) >= idle_ms {
                        break;
                    }
                }
            }
        }
    });

    let act_tx = Arc::clone(&last_activity_ms);
    let mut udp_to_mux = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            match timeout(poll_step, udp.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    act_tx.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if n > MAX_APP_PAYLOAD_SIZE {
                        tracing::debug!(size = n, "dropping oversized UDP datagram");
                        continue;
                    }
                    let payload = Bytes::copy_from_slice(&buf[..n]);
                    if mux_write.send_datagram(payload).await.is_err() {
                        break;
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) => break,
                Err(_) => {
                    let now_ms = origin.elapsed().as_millis() as u64;
                    let last = act_tx.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(last) >= idle_ms {
                        break;
                    }
                }
            }
        }
        let _ = mux_write.finish().await;
    });

    tokio::select! {
        _ = &mut mux_to_udp => udp_to_mux.abort(),
        _ = &mut udp_to_mux => mux_to_udp.abort(),
    }
}
