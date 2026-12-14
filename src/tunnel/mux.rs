//! High-performance multiplexed stream engine with:
//! - Independent reader & writer tasks (zero TCP deadlock)
//! - High-priority control queue + write coalescing (zero heartbeat/connect starvation)
//! - Per-channel credit-based flow control (zero `HoL` blocking & bounded memory)
//! - True half-close (`FIN`) and immediate abort (`RST`) semantics
//! - Race-free pre-registered channels (zero dropped initial bytes)
//! - Active heartbeats (`PING`/`PONG`) and idle dead-peer detection

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::timeout;

use crate::config::{StealthConfig, TunnelTuningConfig, MAX_CHANNEL_WINDOW, MIN_CHANNEL_WINDOW};
use crate::crypto::SessionCipherHalf;
use crate::proto::{
    decode_connect_payload, decode_u32_payload, encode_frame, ChannelProto, Frame, FrameReader,
    FrameType, MAX_APP_PAYLOAD_SIZE, MAX_DATA_CHUNK_SIZE,
};
use crate::stealth::Shaper;

/// Capacity of high-priority control frame queue.
const CTRL_QUEUE_CAP: usize = 4096;
/// Capacity of data frame queue.
const DATA_QUEUE_CAP: usize = 2048;
/// Maximum queued frames per channel (prevents tiny-frame amplification `DoS`).
const MAX_INBOUND_FRAMES_PER_CHANNEL: usize = 8192;
/// Maximum coalesced write batch size before flushing to TLS.
const WRITE_BATCH_MAX_BYTES: usize = 64 * 1024;
/// Maximum frames drained per write batch.
const WRITE_BATCH_MAX_FRAMES: usize = 64;
/// Timeout for a single batched TLS write+flush (detects silent dead sockets promptly).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default timeout waiting for server `CONNECT_OK`/`CONNECT_FAIL`.
const OPEN_CHANNEL_TIMEOUT: Duration = Duration::from_secs(30);

/// Multiplexer errors.
#[derive(Debug, Error)]
pub enum MuxError {
    #[error("tunnel session closed")]
    SessionClosed,
    #[error("channel limit reached ({0})")]
    TooManyChannels(usize),
    #[error("remote connect failed: {0}")]
    ConnectFailed(String),
    #[error("connect timed out")]
    ConnectTimeout,
    #[error("channel reset by peer")]
    ChannelReset,
    #[error("protocol error: {0}")]
    Proto(#[from] crate::proto::ProtoError),
    #[error("ping timed out")]
    PingTimeout,
}

/// Incoming `CONNECT` request delivered to the server handler.
pub struct IncomingConnect {
    pub channel_id: u32,
    pub proto: ChannelProto,
    pub host: String,
    pub port: u16,
    pub stream: MuxStream,
}

/// Credit-based outbound send window for a single channel.
struct SendWindow {
    available: AtomicI64,
    closed: AtomicBool,
    notify: Notify,
}

impl SendWindow {
    fn new(initial: u32) -> Self {
        Self {
            available: AtomicI64::new(i64::from(initial)),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn set_initial(&self, initial: u32) {
        self.available.store(i64::from(initial), Ordering::Release);
        self.notify.notify_waiters();
    }

    fn add_credit(&self, credit: u32) {
        if credit > 0 {
            self.available
                .fetch_add(i64::from(credit), Ordering::AcqRel);
            self.notify.notify_waiters();
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Acquires up to `max_bytes` of send credit (at least 1 byte), awaiting credit if window is 0.
    async fn acquire(&self, max_bytes: usize) -> Option<usize> {
        let want = i64::try_from(max_bytes.min(MAX_DATA_CHUNK_SIZE)).unwrap_or(i64::MAX);
        loop {
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register with Notify BEFORE reading `available` / `closed` so `notify_waiters()`
            // can never miss this waiter!
            notified.as_mut().enable();

            let cur = self.available.load(Ordering::Acquire);
            if cur > 0 {
                let take = cur.min(want);
                if self
                    .available
                    .compare_exchange(cur, cur - take, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Some(take as usize);
                }
                continue;
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            notified.await;
        }
    }

    /// Atomically acquires exact `needed` bytes of credit without hoarding partial credits
    /// (prevents UDP datagram flow-control deadlock on small windows).
    async fn acquire_exact(&self, needed: usize) -> bool {
        let want = i64::try_from(needed).unwrap_or(i64::MAX);
        loop {
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let cur = self.available.load(Ordering::Acquire);
            if cur >= want {
                if self
                    .available
                    .compare_exchange(cur, cur - want, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            notified.await;
        }
    }
}

/// Byte-bounded inbound queue for a single channel.
struct InboundState {
    queue: VecDeque<Bytes>,
    queued_bytes: usize,
    peer_fin: bool,
    reset: bool,
}

struct InboundQueue {
    inner: Mutex<InboundState>,
    notify: Notify,
    max_bytes: usize,
}

impl InboundQueue {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(InboundState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                peer_fin: false,
                reset: false,
            }),
            notify: Notify::new(),
            max_bytes,
        }
    }

    /// Non-blocking push from tunnel reader task. Returns `false` on flow-control violation.
    fn push_data(&self, data: Bytes) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.reset || guard.peer_fin {
            return true;
        }
        // Allow small slack (+64 KiB) for in-flight UDP/borderline frames while strictly bounding memory.
        let limit = self.max_bytes.saturating_add(65_536);
        if guard.queued_bytes.saturating_add(data.len()) > limit
            || guard.queue.len() >= MAX_INBOUND_FRAMES_PER_CHANNEL
        {
            guard.reset = true;
            drop(guard);
            self.notify.notify_waiters();
            return false;
        }
        guard.queued_bytes += data.len();
        guard.queue.push_back(data);
        drop(guard);
        self.notify.notify_one();
        true
    }

    fn mark_fin(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.peer_fin = true;
        drop(guard);
        self.notify.notify_waiters();
    }

    fn mark_reset(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.reset = true;
        drop(guard);
        self.notify.notify_waiters();
    }

    /// Pops the next inbound chunk. Returns:
    /// - `Ok(Some(bytes))` for data
    /// - `Ok(None)` for clean peer EOF (`FIN` received and all queued data drained)
    /// - `Err(MuxError::ChannelReset)` if channel was reset or session closed before clean FIN.
    async fn recv(&self) -> Result<Option<Bytes>, MuxError> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register with Notify BEFORE acquiring the state lock so `notify_waiters()` /
            // `notify_one()` from the tunnel reader can never be lost!
            notified.as_mut().enable();
            {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(chunk) = guard.queue.pop_front() {
                    guard.queued_bytes = guard.queued_bytes.saturating_sub(chunk.len());
                    return Ok(Some(chunk));
                }
                if guard.peer_fin {
                    return Ok(None);
                }
                if guard.reset {
                    return Err(MuxError::ChannelReset);
                }
            }
            notified.await;
        }
    }
}

struct ChannelEntry {
    inbound: Arc<InboundQueue>,
    send_window: Arc<SendWindow>,
    connect_tx: Option<oneshot::Sender<Result<u32, String>>>,
    local_fin: bool,
    remote_fin: bool,
}

struct SessionInner {
    channels: Mutex<HashMap<u32, ChannelEntry>>,
    pending_pings: Mutex<HashMap<u64, oneshot::Sender<Instant>>>,
    ctrl_tx: mpsc::Sender<Frame>,
    data_tx: mpsc::Sender<Frame>,
    next_channel_id: AtomicU32,
    next_ping_id: AtomicU64,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    channel_window: u32,
    max_channels: usize,
}

impl SessionInner {
    fn is_closed(&self) -> bool {
        *self.closed_rx.borrow()
    }

    fn send_ctrl_best_effort(&self, frame: Frame) {
        let _ = self.ctrl_tx.try_send(frame);
    }

    fn shutdown(&self) {
        let _ = self.closed_tx.send(true);
        let mut channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, mut entry) in channels.drain() {
            entry.inbound.mark_reset();
            entry.send_window.close();
            if let Some(tx) = entry.connect_tx.take() {
                let _ = tx.send(Err("tunnel session closed".to_string()));
            }
        }
        let mut pings = self
            .pending_pings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pings.clear();
    }

    fn remove_channel_if_done(&self, channel_id: u32, set_local_fin: bool, set_remote_fin: bool) {
        let mut channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = channels.get_mut(&channel_id) {
            if set_local_fin {
                entry.local_fin = true;
            }
            if set_remote_fin {
                entry.remote_fin = true;
            }
            if entry.local_fin && entry.remote_fin {
                channels.remove(&channel_id);
            }
        }
    }

    fn force_remove_channel(&self, channel_id: u32) {
        let mut channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut entry) = channels.remove(&channel_id) {
            entry.inbound.mark_reset();
            entry.send_window.close();
            if let Some(tx) = entry.connect_tx.take() {
                let _ = tx.send(Err("channel reset".to_string()));
            }
        }
    }
}

struct PendingChannelGuard {
    session: Arc<SessionInner>,
    channel_id: u32,
    armed: bool,
}

impl Drop for PendingChannelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.session.force_remove_channel(self.channel_id);
            self.session
                .send_ctrl_best_effort(Frame::rst(self.channel_id));
        }
    }
}

/// Handle to an active multiplexed tunnel session.
#[derive(Clone)]
pub struct MuxSession {
    inner: Arc<SessionInner>,
}

/// Role of a multiplexed session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Client,
    Server,
}

/// Configuration for creating a [`MuxSession`].
pub struct MuxConfig {
    pub role: SessionRole,
    pub tuning: TunnelTuningConfig,
    pub stealth: StealthConfig,
    pub send_cipher: Option<SessionCipherHalf>,
    pub recv_cipher: Option<SessionCipherHalf>,
    pub leftover: BytesMut,
}

impl MuxSession {
    /// Spawns reader, writer, and heartbeat tasks over an authenticated TLS stream.
    ///
    /// Returns `(session, incoming_connects_rx, closed_rx)`:
    /// - On the server, `incoming_connects_rx` yields incoming `CONNECT` requests.
    /// - `closed_rx` transitions to `true` as soon as the session terminates.
    pub fn spawn<S>(
        stream: S,
        cfg: MuxConfig,
    ) -> (
        Self,
        Option<mpsc::Receiver<IncomingConnect>>,
        watch::Receiver<bool>,
    )
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (read_half, write_half) = tokio::io::split(stream);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CAP);
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CAP);
        let (closed_tx, closed_rx) = watch::channel(false);

        let inner = Arc::new(SessionInner {
            channels: Mutex::new(HashMap::new()),
            pending_pings: Mutex::new(HashMap::new()),
            ctrl_tx,
            data_tx,
            next_channel_id: AtomicU32::new(1),
            next_ping_id: AtomicU64::new(1),
            closed_tx,
            closed_rx: closed_rx.clone(),
            channel_window: cfg.tuning.channel_window,
            max_channels: cfg.tuning.max_channels,
        });

        let (connect_tx, connect_rx) = if cfg.role == SessionRole::Server {
            let (tx, rx) = mpsc::channel(512);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        // Writer task: priority control queue + batch coalescing + stealth shaping
        let writer_inner = Arc::clone(&inner);
        let shaper = Shaper::from_config(&cfg.stealth);
        let send_cipher = cfg.send_cipher;
        tokio::spawn(async move {
            run_writer(
                write_half,
                ctrl_rx,
                data_rx,
                send_cipher,
                shaper,
                writer_inner,
            )
            .await;
        });

        // Reader task: non-blocking demultiplexing + idle timeout
        let reader_inner = Arc::clone(&inner);
        let idle_timeout = cfg.tuning.idle_timeout.as_duration();
        let recv_cipher = cfg.recv_cipher;
        let leftover = cfg.leftover;
        let role = cfg.role;
        tokio::spawn(async move {
            let frame_reader = FrameReader::new(read_half, leftover, recv_cipher);
            run_reader(frame_reader, reader_inner, connect_tx, idle_timeout, role).await;
        });

        // Heartbeat / cover traffic task
        let hb_inner = Arc::clone(&inner);
        let hb_interval = cfg.tuning.heartbeat_interval.as_duration();
        let hb_stealth = cfg.stealth.clone();
        tokio::spawn(async move {
            run_heartbeat(hb_inner, hb_interval, hb_stealth, role).await;
        });

        (Self { inner }, connect_rx, closed_rx)
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn closed_watcher(&self) -> watch::Receiver<bool> {
        self.inner.closed_rx.clone()
    }

    /// Gracefully sends `GOAWAY` and shuts down the session.
    pub fn close(&self) {
        self.inner.send_ctrl_best_effort(Frame::goaway());
        self.inner.shutdown();
    }

    /// Opens a new multiplexed channel (client side) with race-free pre-registration.
    pub async fn open_channel(
        &self,
        proto: ChannelProto,
        host: &str,
        port: u16,
    ) -> Result<MuxStream, MuxError> {
        if self.is_closed() {
            return Err(MuxError::SessionClosed);
        }

        let connect_frame_proto = proto;
        let (tx, rx) = oneshot::channel();
        let inbound = Arc::new(InboundQueue::new(self.inner.channel_window as usize));
        let send_window = Arc::new(SendWindow::new(0));

        // Allocate a collision-free channel_id (never 0, never already active).
        let channel_id = {
            let mut channels = self
                .inner
                .channels
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.is_closed() {
                return Err(MuxError::SessionClosed);
            }
            if channels.len() >= self.inner.max_channels {
                return Err(MuxError::TooManyChannels(self.inner.max_channels));
            }
            let mut chosen = 0u32;
            for _ in 0..1024 {
                let candidate = self.inner.next_channel_id.fetch_add(1, Ordering::Relaxed);
                if candidate != 0 && !channels.contains_key(&candidate) {
                    chosen = candidate;
                    break;
                }
            }
            if chosen == 0 {
                return Err(MuxError::TooManyChannels(self.inner.max_channels));
            }

            channels.insert(
                chosen,
                ChannelEntry {
                    inbound: Arc::clone(&inbound),
                    send_window: Arc::clone(&send_window),
                    connect_tx: Some(tx),
                    local_fin: false,
                    remote_fin: false,
                },
            );
            chosen
        };

        // RAII guard ensures cancelling/dropping `open_channel` mid-flight never leaks channel state!
        let mut guard = PendingChannelGuard {
            session: Arc::clone(&self.inner),
            channel_id,
            armed: true,
        };

        let frame = Frame::connect(
            channel_id,
            connect_frame_proto,
            host,
            port,
            self.inner.channel_window,
        )?;

        if self.inner.ctrl_tx.send(frame).await.is_err() {
            return Err(MuxError::SessionClosed);
        }

        let mut closed_rx = self.inner.closed_rx.clone();
        let open_result = tokio::select! {
            res = timeout(OPEN_CHANNEL_TIMEOUT, rx) => {
                match res {
                    Ok(Ok(Ok(peer_window))) => Ok(peer_window),
                    Ok(Ok(Err(reason))) => Err(MuxError::ConnectFailed(reason)),
                    Ok(Err(_)) => Err(MuxError::SessionClosed),
                    Err(_) => Err(MuxError::ConnectTimeout),
                }
            }
            () = wait_until_closed(&mut closed_rx) => {
                Err(MuxError::SessionClosed)
            }
        };

        match open_result {
            Ok(peer_window) => {
                guard.armed = false;
                let effective_window = peer_window.clamp(MIN_CHANNEL_WINDOW, MAX_CHANNEL_WINDOW);
                send_window.set_initial(effective_window);
                Ok(MuxStream::new(
                    channel_id,
                    Arc::clone(&self.inner),
                    inbound,
                    send_window,
                    self.inner.channel_window,
                ))
            }
            Err(err) => Err(err),
        }
    }

    /// Sends an application-level `PING` and returns the measured round-trip time.
    pub async fn ping(&self) -> Result<Duration, MuxError> {
        if self.is_closed() {
            return Err(MuxError::SessionClosed);
        }

        let ping_id = self.inner.next_ping_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pings = self
                .inner
                .pending_pings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pings.insert(ping_id, tx);
        }

        let ts_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let start = Instant::now();

        if self
            .inner
            .ctrl_tx
            .send(Frame::ping(ping_id, ts_ns))
            .await
            .is_err()
        {
            let mut pings = self
                .inner
                .pending_pings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pings.remove(&ping_id);
            return Err(MuxError::SessionClosed);
        }

        let mut closed_rx = self.inner.closed_rx.clone();
        let res = tokio::select! {
            r = timeout(Duration::from_secs(10), rx) => {
                match r {
                    Ok(Ok(received_at)) => Ok(received_at.saturating_duration_since(start)),
                    Ok(Err(_)) => Err(MuxError::SessionClosed),
                    Err(_) => Err(MuxError::PingTimeout),
                }
            }
            () = wait_until_closed(&mut closed_rx) => Err(MuxError::SessionClosed),
        };

        if res.is_err() {
            let mut pings = self
                .inner
                .pending_pings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pings.remove(&ping_id);
        }
        res
    }

    /// Server side: accepts a previously received `CONNECT` request by sending `CONNECT_OK`.
    pub async fn accept_connect(&self, channel_id: u32) -> Result<(), MuxError> {
        if self.is_closed() {
            return Err(MuxError::SessionClosed);
        }
        let window = self.inner.channel_window;
        self.inner
            .ctrl_tx
            .send(Frame::connect_ok(channel_id, window))
            .await
            .map_err(|_| MuxError::SessionClosed)
    }

    /// Server side: rejects a `CONNECT` request with `CONNECT_FAIL` and cleans up channel state
    /// without emitting a redundant `RST` frame on stream drop.
    pub async fn reject_connect(&self, mut stream: MuxStream, reason: &str) {
        let channel_id = stream.channel_id();
        stream.write.aborted = true;
        self.inner.force_remove_channel(channel_id);
        let _ = self
            .inner
            .ctrl_tx
            .send(Frame::connect_fail(channel_id, reason))
            .await;
    }
}

/// Split read half of a multiplexed channel.
pub struct MuxReadHalf {
    channel_id: u32,
    session: Arc<SessionInner>,
    inbound: Arc<InboundQueue>,
    window_threshold: u32,
    unacked_bytes: u32,
    finished: bool,
}

impl MuxReadHalf {
    /// Receives the next ordered data chunk. Returns `Ok(None)` on clean peer `FIN`.
    pub async fn recv(&mut self) -> Result<Option<Bytes>, MuxError> {
        if self.finished {
            return Ok(None);
        }
        match self.inbound.recv().await {
            Ok(Some(chunk)) => {
                self.unacked_bytes = self
                    .unacked_bytes
                    .saturating_add(chunk.len().min(u32::MAX as usize) as u32);
                if self.unacked_bytes >= self.window_threshold {
                    let credit = self.unacked_bytes;
                    self.unacked_bytes = 0;
                    // Never drop WINDOW_UPDATE credits; await reliable enqueue on high-priority ctrl_tx.
                    let _ = self
                        .session
                        .ctrl_tx
                        .send(Frame::window_update(self.channel_id, credit))
                        .await;
                }
                Ok(Some(chunk))
            }
            Ok(None) => {
                self.finished = true;
                self.session
                    .remove_channel_if_done(self.channel_id, false, true);
                Ok(None)
            }
            Err(e) => {
                self.finished = true;
                Err(e)
            }
        }
    }
}

impl Drop for MuxReadHalf {
    fn drop(&mut self) {
        if !self.finished && !self.session.is_closed() {
            self.session.force_remove_channel(self.channel_id);
            self.session
                .send_ctrl_best_effort(Frame::rst(self.channel_id));
        }
    }
}

/// Split write half of a multiplexed channel.
pub struct MuxWriteHalf {
    channel_id: u32,
    session: Arc<SessionInner>,
    send_window: Arc<SendWindow>,
    fin_sent: bool,
    aborted: bool,
}

impl MuxWriteHalf {
    /// Sends bytes respecting per-channel credit-based flow control (splitting large buffers
    /// into [`MAX_DATA_CHUNK_SIZE`] frames).
    pub async fn send_all(&mut self, mut data: Bytes) -> Result<(), MuxError> {
        if self.fin_sent || self.aborted {
            return Err(MuxError::ChannelReset);
        }
        while !data.is_empty() {
            let permit = self
                .send_window
                .acquire(data.len())
                .await
                .ok_or(MuxError::ChannelReset)?;
            let chunk = data.split_to(permit);
            if self
                .session
                .data_tx
                .send(Frame::data(self.channel_id, chunk))
                .await
                .is_err()
            {
                return Err(MuxError::SessionClosed);
            }
        }
        Ok(())
    }

    /// Sends a single intact datagram (for UDP channels) as one `DATA` frame.
    pub async fn send_datagram(&mut self, data: Bytes) -> Result<(), MuxError> {
        if self.fin_sent || self.aborted {
            return Err(MuxError::ChannelReset);
        }
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > MAX_APP_PAYLOAD_SIZE {
            return Err(MuxError::Proto(crate::proto::ProtoError::PayloadTooLarge {
                len: data.len(),
                max: MAX_APP_PAYLOAD_SIZE,
            }));
        }
        // Acquire credit atomically for the whole datagram to preserve datagram boundaries
        // without hoarding partial credits.
        if !self.send_window.acquire_exact(data.len()).await {
            return Err(MuxError::ChannelReset);
        }
        self.session
            .data_tx
            .send(Frame::data(self.channel_id, data))
            .await
            .map_err(|_| MuxError::SessionClosed)
    }

    /// Gracefully half-closes the write direction (`FIN`).
    pub async fn finish(&mut self) -> Result<(), MuxError> {
        if self.fin_sent || self.aborted {
            return Ok(());
        }
        self.fin_sent = true;
        // Send FIN on data_tx so it stays strictly ordered AFTER all queued DATA frames on this channel!
        let _ = self.session.data_tx.send(Frame::fin(self.channel_id)).await;
        self.session
            .remove_channel_if_done(self.channel_id, true, false);
        Ok(())
    }

    /// Immediately resets the channel in both directions (`RST`).
    pub fn reset(&mut self) {
        if !self.aborted {
            self.aborted = true;
            self.session.force_remove_channel(self.channel_id);
            self.session
                .send_ctrl_best_effort(Frame::rst(self.channel_id));
        }
    }
}

impl Drop for MuxWriteHalf {
    fn drop(&mut self) {
        if !self.fin_sent && !self.aborted && !self.session.is_closed() {
            self.session.force_remove_channel(self.channel_id);
            self.session
                .send_ctrl_best_effort(Frame::rst(self.channel_id));
        }
    }
}

/// Full-duplex multiplexed stream over a [`MuxSession`].
pub struct MuxStream {
    read: MuxReadHalf,
    write: MuxWriteHalf,
}

impl MuxStream {
    fn new(
        channel_id: u32,
        session: Arc<SessionInner>,
        inbound: Arc<InboundQueue>,
        send_window: Arc<SendWindow>,
        channel_window: u32,
    ) -> Self {
        let window_threshold = (channel_window / 4).clamp(32 * 1024, 256 * 1024);
        Self {
            read: MuxReadHalf {
                channel_id,
                session: Arc::clone(&session),
                inbound,
                window_threshold,
                unacked_bytes: 0,
                finished: false,
            },
            write: MuxWriteHalf {
                channel_id,
                session,
                send_window,
                fin_sent: false,
                aborted: false,
            },
        }
    }

    pub const fn channel_id(&self) -> u32 {
        self.read.channel_id
    }

    /// Splits into independent read and write halves for concurrent full-duplex I/O.
    pub fn into_split(self) -> (MuxReadHalf, MuxWriteHalf) {
        (self.read, self.write)
    }
}

/// Pipes a local/remote `TcpStream` bidirectionally with a [`MuxStream`] using true half-close!
///
/// Neither side polls on 100ms timers; both directions run concurrently with `tokio::join!`.
/// When TCP EOF is reached, `MuxWriteHalf::finish()` sends `FIN` while the reverse direction
/// continues delivering any remaining data until peer `FIN`, then calls `tcp_write.shutdown()`.
pub async fn relay_tcp_stream(tcp: tokio::net::TcpStream, mux: MuxStream) {
    crate::netutil::configure_tcp_stream(&tcp);
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let (mut mux_read, mut mux_write) = mux.into_split();

    // Shared reset signal so a hard I/O error in either direction tears down cleanly.
    let mut tcp_to_mux = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(MAX_DATA_CHUNK_SIZE);
        loop {
            if buf.capacity() < MAX_DATA_CHUNK_SIZE {
                buf.reserve(MAX_DATA_CHUNK_SIZE - buf.len());
            }
            match tokio::io::AsyncReadExt::read_buf(&mut tcp_read, &mut buf).await {
                Ok(0) => {
                    let _ = mux_write.finish().await;
                    return Ok::<(), ()>(());
                }
                Ok(_) => {
                    let data = buf.split().freeze();
                    if mux_write.send_all(data).await.is_err() {
                        mux_write.reset();
                        return Err(());
                    }
                }
                Err(_) => {
                    mux_write.reset();
                    return Err(());
                }
            }
        }
    });

    let mut mux_to_tcp = tokio::spawn(async move {
        loop {
            match mux_read.recv().await {
                Ok(Some(chunk)) => {
                    if tcp_write.write_all(&chunk).await.is_err() {
                        return Err::<(), ()>(());
                    }
                }
                Ok(None) => {
                    let _ = tcp_write.shutdown().await;
                    return Ok(());
                }
                Err(_) => {
                    return Err(());
                }
            }
        }
    });

    // Wait for both directions to finish; if either errors hard, abort the other.
    tokio::select! {
        res = &mut tcp_to_mux => {
            if matches!(res, Ok(Err(())) | Err(_)) {
                mux_to_tcp.abort();
            } else {
                let _ = mux_to_tcp.await;
            }
        }
        res = &mut mux_to_tcp => {
            if matches!(res, Ok(Err(())) | Err(_)) {
                tcp_to_mux.abort();
            } else {
                let _ = tcp_to_mux.await;
            }
        }
    }
}

async fn wait_until_closed(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut ctrl_rx: mpsc::Receiver<Frame>,
    mut data_rx: mpsc::Receiver<Frame>,
    mut cipher: Option<SessionCipherHalf>,
    mut shaper: Shaper,
    session: Arc<SessionInner>,
) {
    let mut out_buf = BytesMut::with_capacity(WRITE_BATCH_MAX_BYTES + 16 * 1024);
    let mut closed_rx = session.closed_rx.clone();

    loop {
        // Biased select ensures control frames (PING/PONG/WINDOW_UPDATE/CONNECT/RST) ALWAYS
        // jump ahead of bulk DATA frames, and watching `closed_rx` prevents Arc-cycle FD leaks!
        let first = tokio::select! {
            biased;
            f = ctrl_rx.recv() => match f {
                Some(frame) => frame,
                None => break,
            },
            () = wait_until_closed(&mut closed_rx) => {
                // Flush a queued GOAWAY if present before exiting.
                if let Ok(frame) = ctrl_rx.try_recv() {
                    if frame.frame_type == FrameType::GoAway {
                        out_buf.clear();
                        if encode_frame(&frame, cipher.as_mut(), &mut out_buf).is_ok() {
                            let _ = timeout(Duration::from_secs(2), async {
                                writer.write_all(&out_buf).await?;
                                writer.flush().await
                            })
                            .await;
                        }
                    }
                }
                break;
            }
            f = data_rx.recv() => match f {
                Some(frame) => frame,
                None => break,
            },
        };

        out_buf.clear();
        let mut batched_frames = 1usize;
        let mut is_goaway = first.frame_type == FrameType::GoAway;
        let mut has_ctrl = first.frame_type.is_control();
        let first = shaper.maybe_pad_frame(first);
        if encode_frame(&first, cipher.as_mut(), &mut out_buf).is_err() {
            break;
        }

        // Coalesce any immediately ready control frames first, then data frames up to batch budget.
        while batched_frames < WRITE_BATCH_MAX_FRAMES && out_buf.len() < WRITE_BATCH_MAX_BYTES {
            if let Ok(frame) = ctrl_rx.try_recv() {
                let stop = frame.frame_type == FrameType::GoAway;
                has_ctrl = true;
                let frame = shaper.maybe_pad_frame(frame);
                if encode_frame(&frame, cipher.as_mut(), &mut out_buf).is_err() {
                    session.shutdown();
                    return;
                }
                batched_frames += 1;
                if stop {
                    is_goaway = true;
                    break;
                }
            } else if let Ok(frame) = data_rx.try_recv() {
                let frame = shaper.maybe_pad_frame(frame);
                if encode_frame(&frame, cipher.as_mut(), &mut out_buf).is_err() {
                    session.shutdown();
                    return;
                }
                batched_frames += 1;
            } else {
                break;
            }
        }

        // Apply optional stealth pacing delay on pure-data batches only, interruptible by
        // session shutdown so control traffic and teardown are never stalled.
        if !has_ctrl {
            if let Some(delay) = shaper.next_delay() {
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = wait_until_closed(&mut closed_rx) => break,
                }
            }
        }

        let write_res = timeout(WRITE_TIMEOUT, async {
            writer.write_all(&out_buf).await?;
            writer.flush().await
        })
        .await;

        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::debug!("tunnel writer I/O error: {e}");
                break;
            }
            Err(_) => {
                tracing::warn!("tunnel write timed out after {WRITE_TIMEOUT:?}; closing session");
                break;
            }
        }

        if is_goaway {
            break;
        }
    }

    // Signal session shutdown FIRST so listeners/client reconnect immediately, then bound TLS close.
    session.shutdown();
    let _ = timeout(Duration::from_secs(2), writer.shutdown()).await;
}

async fn run_reader<R: AsyncRead + Unpin>(
    mut reader: FrameReader<R>,
    session: Arc<SessionInner>,
    connect_tx: Option<mpsc::Sender<IncomingConnect>>,
    idle_timeout: Duration,
    role: SessionRole,
) {
    let mut closed_rx = session.closed_rx.clone();
    loop {
        let read_res = tokio::select! {
            biased;
            () = wait_until_closed(&mut closed_rx) => break,
            res = timeout(idle_timeout, reader.read_frame()) => res,
        };
        let frame = match read_res {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => {
                tracing::debug!("tunnel peer closed connection cleanly");
                break;
            }
            Ok(Err(e)) => {
                tracing::debug!("tunnel read error: {e}");
                break;
            }
            Err(_) => {
                tracing::warn!("tunnel idle timeout ({idle_timeout:?}) exceeded; closing session");
                break;
            }
        };

        match frame.frame_type {
            FrameType::Data => {
                let target = {
                    let channels = session
                        .channels
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    channels
                        .get(&frame.channel_id)
                        .map(|e| Arc::clone(&e.inbound))
                };
                if let Some(inbound) = target {
                    if !inbound.push_data(frame.payload) {
                        tracing::warn!(
                            channel_id = frame.channel_id,
                            "channel flow-control window exceeded; resetting channel"
                        );
                        session.force_remove_channel(frame.channel_id);
                        session.send_ctrl_best_effort(Frame::rst(frame.channel_id));
                    }
                } else {
                    // Late DATA after local close/RST: ignore safely without disturbing tunnel.
                }
            }

            FrameType::Connect => {
                if role != SessionRole::Server {
                    continue;
                }
                let ch_id = frame.channel_id;
                if ch_id == 0 {
                    session
                        .send_ctrl_best_effort(Frame::connect_fail(ch_id, "invalid channel id 0"));
                    continue;
                }
                let Ok((proto, host, port, client_window)) = decode_connect_payload(&frame.payload)
                else {
                    session.send_ctrl_best_effort(Frame::connect_fail(
                        ch_id,
                        "invalid CONNECT payload",
                    ));
                    continue;
                };

                let inbound = Arc::new(InboundQueue::new(session.channel_window as usize));
                let peer_window = client_window.clamp(MIN_CHANNEL_WINDOW, MAX_CHANNEL_WINDOW);
                let send_window = Arc::new(SendWindow::new(peer_window));

                let inserted = {
                    let mut channels = session
                        .channels
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if channels.contains_key(&ch_id) {
                        Err("duplicate channel id")
                    } else if channels.len() >= session.max_channels {
                        Err("channel limit reached")
                    } else {
                        channels.insert(
                            ch_id,
                            ChannelEntry {
                                inbound: Arc::clone(&inbound),
                                send_window: Arc::clone(&send_window),
                                connect_tx: None,
                                local_fin: false,
                                remote_fin: false,
                            },
                        );
                        Ok(())
                    }
                };

                if let Err(reason) = inserted {
                    session.send_ctrl_best_effort(Frame::connect_fail(ch_id, reason));
                    continue;
                }

                let stream = MuxStream::new(
                    ch_id,
                    Arc::clone(&session),
                    inbound,
                    send_window,
                    session.channel_window,
                );

                if let Some(ref tx) = connect_tx {
                    if tx
                        .try_send(IncomingConnect {
                            channel_id: ch_id,
                            proto,
                            host,
                            port,
                            stream,
                        })
                        .is_err()
                    {
                        session.force_remove_channel(ch_id);
                        session.send_ctrl_best_effort(Frame::connect_fail(ch_id, "server busy"));
                    }
                }
            }

            FrameType::ConnectOk => {
                let peer_window =
                    decode_u32_payload(&frame.payload).unwrap_or(session.channel_window);
                let tx = {
                    let mut channels = session
                        .channels
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    channels
                        .get_mut(&frame.channel_id)
                        .and_then(|e| e.connect_tx.take())
                };
                if let Some(tx) = tx {
                    if tx.send(Ok(peer_window)).is_err() {
                        session.force_remove_channel(frame.channel_id);
                        session.send_ctrl_best_effort(Frame::rst(frame.channel_id));
                    }
                }
            }

            FrameType::ConnectFail => {
                let reason = String::from_utf8_lossy(&frame.payload).to_string();
                let tx = {
                    let mut channels = session
                        .channels
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    channels
                        .remove(&frame.channel_id)
                        .and_then(|mut e| e.connect_tx.take())
                };
                if let Some(tx) = tx {
                    let _ = tx.send(Err(reason));
                }
            }

            FrameType::Fin => {
                let inbound = {
                    let mut channels = session
                        .channels
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let res = channels.get_mut(&frame.channel_id).map(|e| {
                        e.remote_fin = true;
                        (Arc::clone(&e.inbound), e.local_fin)
                    });
                    if let Some((inbound, local_fin)) = res {
                        if local_fin {
                            channels.remove(&frame.channel_id);
                        }
                        Some(inbound)
                    } else {
                        None
                    }
                };
                if let Some(inbound) = inbound {
                    inbound.mark_fin();
                }
            }

            FrameType::Rst => {
                session.force_remove_channel(frame.channel_id);
            }

            FrameType::WindowUpdate => {
                if let Ok(credit) = decode_u32_payload(&frame.payload) {
                    let win = {
                        let channels = session
                            .channels
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        channels
                            .get(&frame.channel_id)
                            .map(|e| Arc::clone(&e.send_window))
                    };
                    if let Some(win) = win {
                        win.add_credit(credit);
                    }
                }
            }

            FrameType::Ping => {
                // Immediately echo PONG on high-priority control queue.
                session.send_ctrl_best_effort(Frame::pong(frame.payload));
            }

            FrameType::Pong => {
                if frame.payload.len() >= 8 {
                    let ping_id = u64::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                        frame.payload[4],
                        frame.payload[5],
                        frame.payload[6],
                        frame.payload[7],
                    ]);
                    let waiter = {
                        let mut pings = session
                            .pending_pings
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        pings.remove(&ping_id)
                    };
                    if let Some(tx) = waiter {
                        let _ = tx.send(Instant::now());
                    }
                }
            }

            FrameType::Padding => {
                // Cover traffic — silently discarded after AEAD verification.
            }

            FrameType::GoAway => {
                tracing::debug!("received GOAWAY from peer");
                break;
            }
        }
    }

    session.shutdown();
}

async fn run_heartbeat(
    session: Arc<SessionInner>,
    interval: Duration,
    stealth_cfg: StealthConfig,
    role: SessionRole,
) {
    let safe_interval = interval.max(Duration::from_millis(100));
    let mut ticker = tokio::time::interval(safe_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; consume it so first heartbeat fires after `interval`.
    ticker.tick().await;

    let mut closed_rx = session.closed_rx.clone();
    let mut shaper = Shaper::from_config(&stealth_cfg);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if session.is_closed() {
                    break;
                }
                // Both client and server send periodic PINGs (peer immediately replies PONG),
                // keeping stateful NAT entries alive and ensuring symmetric dead-peer detection
                // even if client and server configure different heartbeat/idle intervals.
                let _ = role;
                let ping_id = session.next_ping_id.fetch_add(1, Ordering::Relaxed);
                let ts_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                if session.ctrl_tx.send(Frame::ping(ping_id, ts_ns)).await.is_err() {
                    break;
                }
                if shaper.should_send_dummy() {
                    let dummy = shaper.generate_dummy_frame();
                    let _ = session.data_tx.try_send(dummy);
                }
            }
            () = wait_until_closed(&mut closed_rx) => {
                break;
            }
        }
    }
}
