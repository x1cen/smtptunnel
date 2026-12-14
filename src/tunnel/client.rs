//! Auto-reconnecting SMTP Tunnel Client manager.
//!
//! Keeps local SOCKS5 and port-forwarding listeners permanently bound across transient
//! network outages while transparently re-establishing the upstream SMTP/TLS tunnel with
//! exponential backoff + jitter.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use rustls::ClientConfig as RustlsClientConfig;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::config::Config;
use crate::crypto::derive_session_ciphers;
use crate::netutil::{configure_tcp_stream, resolve_tls_server_name};
use crate::proto::ChannelProto;
use crate::smtp::client_handshake;
use crate::tunnel::mux::{MuxConfig, MuxError, MuxSession, MuxStream, SessionRole};

/// TCP dial timeout when connecting to the SMTP tunnel server.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Brief grace window a local SOCKS5/forward client will wait if a reconnect is currently in flight.
const RECONNECT_WAIT_GRACE: Duration = Duration::from_secs(6);

/// Shared handle to the client tunnel manager, passed to persistent SOCKS5 and forward listeners.
#[derive(Clone)]
pub struct TunnelClient {
    config: Arc<Config>,
    tls_config: Arc<RustlsClientConfig>,
    session_tx: Arc<watch::Sender<Option<MuxSession>>>,
    session_rx: watch::Receiver<Option<MuxSession>>,
    shutdown_tx: Arc<watch::Sender<bool>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl TunnelClient {
    pub fn new(config: Config, tls_config: Arc<RustlsClientConfig>) -> Self {
        let (session_tx, session_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            config: Arc::new(config),
            tls_config,
            session_tx: Arc::new(session_tx),
            session_rx,
            shutdown_tx: Arc::new(shutdown_tx),
            shutdown_rx,
        }
    }

    /// Establishes a single authenticated [`MuxSession`] to the configured server.
    pub async fn connect_once(&self) -> Result<(MuxSession, watch::Receiver<bool>), String> {
        let server_name = resolve_tls_server_name(&self.config.client)
            .map_err(|e| format!("server_name: {e}"))?;

        let raw = timeout(DIAL_TIMEOUT, TcpStream::connect(&self.config.client.server))
            .await
            .map_err(|_| format!("TCP dial to {} timed out", self.config.client.server))?
            .map_err(|e| format!("TCP dial to {}: {e}", self.config.client.server))?;
        configure_tcp_stream(&raw);

        let hs = client_handshake(
            raw,
            server_name,
            &self.config.client.username,
            &self.config.client.secret,
            Arc::clone(&self.tls_config),
        )
        .await
        .map_err(|e| format!("SMTP/TLS handshake: {e}"))?;

        let (send_cipher, recv_cipher) = if self.config.tunnel.app_encryption {
            let (s, r) = derive_session_ciphers(
                &self.config.client.secret,
                &hs.client_nonce,
                &hs.server_nonce,
                false,
            )
            .map_err(|e| format!("key derivation: {e}"))?;
            (Some(s), Some(r))
        } else {
            (None, None)
        };

        let (session, _connect_rx, closed_rx) = MuxSession::spawn(
            hs.stream,
            MuxConfig {
                role: SessionRole::Client,
                tuning: self.config.tunnel.clone(),
                stealth: self.config.stealth.clone(),
                send_cipher,
                recv_cipher,
                leftover: hs.leftover,
            },
        );

        Ok((session, closed_rx))
    }

    /// Runs the persistent connection & exponential-backoff reconnect loop until [`Self::shutdown`].
    pub async fn run_reconnect_loop(&self) {
        let base_delay = self
            .config
            .client
            .reconnect_delay
            .as_duration()
            .max(Duration::from_millis(100));
        let max_delay = self
            .config
            .client
            .max_reconnect_delay
            .as_duration()
            .max(base_delay);
        let mut current_delay = base_delay;
        let mut shutdown_rx = self.shutdown_rx.clone();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            tracing::info!(server = %self.config.client.server, "connecting to SMTP tunnel server");
            let connect_res = tokio::select! {
                res = self.connect_once() => res,
                () = wait_shutdown(&mut shutdown_rx) => return,
            };

            match connect_res {
                Ok((session, mut closed_rx)) => {
                    tracing::info!(server = %self.config.client.server, "connected - binary mode active");
                    let connected_at = Instant::now();
                    let _ = self.session_tx.send(Some(session.clone()));

                    tokio::select! {
                        () = wait_closed(&mut closed_rx) => {
                            tracing::warn!("tunnel connection lost; scheduling reconnect");
                        }
                        () = wait_shutdown(&mut shutdown_rx) => {
                            session.close();
                            let _ = self.session_tx.send(None);
                            return;
                        }
                    }

                    let _ = self.session_tx.send(None);
                    session.close();

                    // Only reset backoff if the session remained healthy; otherwise back off
                    // so rapid post-handshake drops never spin in a tight reconnect loop!
                    if connected_at.elapsed() >= Duration::from_secs(10) {
                        current_delay = base_delay;
                    } else {
                        let jitter_ms = rand::thread_rng().gen_range(0..=250);
                        let sleep_dur =
                            current_delay.saturating_add(Duration::from_millis(jitter_ms));
                        tokio::select! {
                            () = tokio::time::sleep(sleep_dur) => {}
                            () = wait_shutdown(&mut shutdown_rx) => return,
                        }
                        current_delay = current_delay.saturating_mul(2).min(max_delay);
                    }
                }
                Err(e) => {
                    let jitter_ms = rand::thread_rng().gen_range(0..=250);
                    let sleep_dur = current_delay.saturating_add(Duration::from_millis(jitter_ms));
                    tracing::warn!(
                        error = %e,
                        retry_in = ?sleep_dur,
                        "connection failed; retrying"
                    );
                    tokio::select! {
                        () = tokio::time::sleep(sleep_dur) => {}
                        () = wait_shutdown(&mut shutdown_rx) => return,
                    }
                    current_delay = current_delay.saturating_mul(2).min(max_delay);
                }
            }
        }
    }

    /// Signals the reconnect loop to stop and closes any active tunnel session.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(sess) = self.session_rx.borrow().clone() {
            sess.close();
        }
        let _ = self.session_tx.send(None);
    }

    /// Returns the currently active session, or waits briefly up to `RECONNECT_WAIT_GRACE`
    /// if a reconnection is currently in progress.
    pub async fn get_session(&self) -> Result<MuxSession, MuxError> {
        let mut rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_rx.clone();
        let wait_fut = async {
            loop {
                if let Some(sess) = rx.borrow_and_update().clone() {
                    if !sess.is_closed() {
                        return Ok(sess);
                    }
                }
                if *shutdown_rx.borrow() {
                    return Err(MuxError::SessionClosed);
                }
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return Err(MuxError::SessionClosed);
                        }
                    }
                    () = wait_shutdown(&mut shutdown_rx) => {
                        return Err(MuxError::SessionClosed);
                    }
                }
            }
        };

        match timeout(RECONNECT_WAIT_GRACE, wait_fut).await {
            Ok(Ok(sess)) => Ok(sess),
            _ => Err(MuxError::SessionClosed),
        }
    }

    /// Opens a multiplexed TCP or UDP channel through the active tunnel session.
    pub async fn open_channel(
        &self,
        proto: ChannelProto,
        host: &str,
        port: u16,
    ) -> Result<MuxStream, MuxError> {
        let session = self.get_session().await?;
        session.open_channel(proto, host, port).await
    }
}

async fn wait_closed(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}
