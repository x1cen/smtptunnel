//! Local TCP and bidirectional UDP port-forwarding listeners backed by [`TunnelClient`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, Mutex};
use tokio::time::timeout;

use crate::netutil::split_host_port;
use crate::proto::{ChannelProto, MAX_APP_PAYLOAD_SIZE};
use crate::tunnel::client::TunnelClient;
use crate::tunnel::mux::relay_tcp_stream;

/// Idle expiration for client-side UDP NAT sessions.
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);
/// Maximum concurrent client-side UDP peer sessions per forwarder.
const MAX_UDP_SESSIONS: usize = 1024;
/// Per-peer outbound UDP datagram queue depth.
const UDP_PEER_QUEUE_CAP: usize = 256;

/// Persistent local port forwarder (TCP or UDP).
pub struct Forwarder {
    pub listen_addr: String,
    pub forward_addr: String,
    pub protocol: String,
    pub tunnel: TunnelClient,
}

impl Forwarder {
    pub async fn listen_and_serve(self) -> std::io::Result<()> {
        let (target_host, target_port) = split_host_port(&self.forward_addr).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid forward address {}: {e}", self.forward_addr),
            )
        })?;

        if self.protocol.eq_ignore_ascii_case("udp") {
            let udp = UdpSocket::bind(&self.listen_addr).await?;
            let local = udp.local_addr()?;
            tracing::info!(
                listen = %local,
                target = %self.forward_addr,
                protocol = "udp",
                "port forwarder listening"
            );
            serve_udp_forward(udp, target_host, target_port, self.tunnel).await
        } else {
            let listener = TcpListener::bind(&self.listen_addr).await?;
            let local = listener.local_addr()?;
            tracing::info!(
                listen = %local,
                target = %self.forward_addr,
                protocol = "tcp",
                "port forwarder listening"
            );
            serve_tcp_forward(listener, target_host, target_port, self.tunnel).await
        }
    }
}

/// Serves TCP port forwarding on an already-bound [`TcpListener`].
pub async fn serve_tcp_forward(
    listener: TcpListener,
    target_host: String,
    target_port: u16,
    tunnel: TunnelClient,
) -> std::io::Result<()> {
    let host = Arc::new(target_host);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!("TCP forward accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let h = Arc::clone(&host);
        let t = tunnel.clone();
        tokio::spawn(async move {
            match t.open_channel(ChannelProto::Tcp, &h, target_port).await {
                Ok(mux_stream) => {
                    relay_tcp_stream(stream, mux_stream).await;
                }
                Err(e) => {
                    tracing::debug!(
                        peer = %peer,
                        target = %format!("{h}:{target_port}"),
                        "TCP forward tunnel connect failed: {e}"
                    );
                }
            }
        });
    }
}

struct UdpPeerEntry {
    tx: mpsc::Sender<Bytes>,
    last_seen: Instant,
}

/// Serves full bidirectional UDP port forwarding using a NAT session table keyed by local peer
/// `SocketAddr`. Each datagram is copied into its own immutable `Bytes` buffer — ZERO data races!
pub async fn serve_udp_forward(
    udp: UdpSocket,
    target_host: String,
    target_port: u16,
    tunnel: TunnelClient,
) -> std::io::Result<()> {
    let udp = Arc::new(udp);
    let sessions: Arc<Mutex<HashMap<SocketAddr, UdpPeerEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let target_host = Arc::new(target_host);
    let mut buf = vec![0u8; 65_535];

    loop {
        let (n, peer_addr) = match udp.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!("UDP forward recv error: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if n == 0 || n > MAX_APP_PAYLOAD_SIZE {
            continue;
        }

        // Owned copy per datagram: prevents the shared-buffer data race from the Go version!
        let datagram = Bytes::copy_from_slice(&buf[..n]);

        let existing_tx = {
            let mut map = sessions.lock().await;
            if let Some(entry) = map.get_mut(&peer_addr) {
                if entry.tx.is_closed() {
                    map.remove(&peer_addr);
                    None
                } else {
                    entry.last_seen = Instant::now();
                    Some(entry.tx.clone())
                }
            } else {
                None
            }
        };

        if let Some(tx) = existing_tx {
            let _ = tx.try_send(datagram);
            continue;
        }

        // Create a new bidirectional UDP tunnel channel for this local peer.
        let (tx, mut rx) = mpsc::channel::<Bytes>(UDP_PEER_QUEUE_CAP);
        {
            let mut map = sessions.lock().await;
            if map.len() >= MAX_UDP_SESSIONS {
                // Evict stale entries first.
                let now = Instant::now();
                map.retain(|_, v| {
                    !v.tx.is_closed()
                        && now.saturating_duration_since(v.last_seen) < UDP_SESSION_IDLE
                });
                if map.len() >= MAX_UDP_SESSIONS {
                    tracing::warn!(
                        "UDP forward max sessions reached; dropping packet from {peer_addr}"
                    );
                    continue;
                }
            }
            map.insert(
                peer_addr,
                UdpPeerEntry {
                    tx: tx.clone(),
                    last_seen: Instant::now(),
                },
            );
        }

        let _ = tx.try_send(datagram);

        let my_tx = tx.clone();
        let udp_clone = Arc::clone(&udp);
        let sessions_clone = Arc::clone(&sessions);
        let host_clone = Arc::clone(&target_host);
        let tunnel_clone = tunnel.clone();

        tokio::spawn(async move {
            let mux_stream = match tunnel_clone
                .open_channel(ChannelProto::Udp, &host_clone, target_port)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(peer = %peer_addr, "UDP tunnel open failed: {e}");
                    let mut map = sessions_clone.lock().await;
                    if map
                        .get(&peer_addr)
                        .is_some_and(|entry| entry.tx.same_channel(&my_tx))
                    {
                        map.remove(&peer_addr);
                    }
                    return;
                }
            };

            let (mut mux_read, mut mux_write) = mux_stream.into_split();
            let origin = Instant::now();
            let last_activity_ms = Arc::new(AtomicU64::new(0));
            let idle_ms = UDP_SESSION_IDLE.as_millis() as u64;
            let poll_step = Duration::from_secs(5);

            let act_tx = Arc::clone(&last_activity_ms);
            let mut local_to_mux = tokio::spawn(async move {
                loop {
                    match timeout(poll_step, rx.recv()).await {
                        Ok(Some(pkt)) => {
                            act_tx.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                            if mux_write.send_datagram(pkt).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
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

            let act_rx = Arc::clone(&last_activity_ms);
            let mut mux_to_local = tokio::spawn(async move {
                loop {
                    match timeout(poll_step, mux_read.recv()).await {
                        Ok(Ok(Some(pkt))) => {
                            act_rx.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                            if udp_clone.send_to(&pkt, peer_addr).await.is_err() {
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

            tokio::select! {
                _ = &mut local_to_mux => mux_to_local.abort(),
                _ = &mut mux_to_local => local_to_mux.abort(),
            }

            let mut map = sessions_clone.lock().await;
            if map
                .get(&peer_addr)
                .is_some_and(|entry| entry.tx.same_channel(&my_tx))
            {
                map.remove(&peer_addr);
            }
        });
    }
}
