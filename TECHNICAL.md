# SMTP Tunnel — Technical Documentation (Rust v3)

This document describes the wire protocol, concurrency & flow-control architecture, DPI evasion cover handshake, and security boundaries of the Rust implementation of `smtptunnel`.

---

## 1. SMTP STARTTLS Cover Handshake

### Phase 1: Plaintext Postfix Mimicry
```text
Server: 220 mail.example.com ESMTP Postfix (Ubuntu)
Client: EHLO tunnel-client.local
Server: 250-mail.example.com
        250-PIPELINING
        250-SIZE 10240000
        250-STARTTLS
        250-AUTH PLAIN LOGIN
        250 8BITMIME
Client: STARTTLS
Server: 220 2.0.0 Ready to start TLS
```

- Every line read is strictly bounded to 4,096 bytes and subject to a 30-second total handshake deadline.
- Plaintext bytes buffered after `STARTTLS\r\n` are immediately rejected (prevents STARTTLS command-injection smuggling).

### Phase 2: TLS 1.2 / 1.3 Upgrade
- Powered by `tokio-rustls` + `rustls` (`ring` crypto provider).
- Clients fail closed on missing or invalid `ca_cert` (certificate validation is never silently disabled unless `insecure_skip_verify = true` is explicitly configured).
- Server enforces `server.tls.min_version` (`"1.2"` or `"1.3"`).

### Phase 3: Encrypted Authentication & Zero-Byte-Loss Binary Upgrade
```text
Client: EHLO tunnel-client.local
Server: 250-mail.example.com
        250-AUTH PLAIN LOGIN
        250 8BITMIME
Client: AUTH PLAIN <base64(user:timestamp:client_nonce_hex:base64(hmac_sha256))>
Server: 235 2.7.0 Authentication successful
Client: BINARY
Server: 299 Binary mode activated <server_nonce_hex>
```

- Authentication uses constant-time HMAC-SHA256 verification (dummy MAC computed for unknown usernames to eliminate timing oracles), ±300s timestamp window, and a bounded single-use anti-replay cache.
- Per-user IP whitelists (with IPv4-mapped IPv6 normalization) are enforced *before* returning `235` so unauthorized IPs cannot probe credential validity.
- Any bytes already buffered inside the post-TLS `BufReader` past `BINARY\r\n` / `299 ...\r\n` are handed directly into `FrameReader`'s initial `BytesMut` buffer so zero bytes are ever dropped across the protocol switch.

---

## 2. Binary Framing Protocol v3

Fixed 8-byte big-endian header:

| Offset | Size | Field | Description |
|--------|------|-------|-------------|
| 0 | 1 byte | `type` | Frame type identifier |
| 1 | 1 byte | `flags` | Bit 0 (`0x01`): `FLAG_PADDED` |
| 2 | 4 bytes | `channel_id` | Multiplexed channel ID (`0` reserved for session control) |
| 6 | 2 bytes | `payload_len` | Wire payload length (`0..=65535`) |
| 8 | N bytes | `payload` | Application payload (+ 16-byte Poly1305 tag when `app_encryption = true`) |

### Frame Types

| Code | Name | Description |
|------|------|-------------|
| `0x01` | `DATA` | Stream chunk (TCP) or intact datagram (UDP) |
| `0x02` | `CONNECT` | Open channel: `[proto:1][host_len:2][host][port:2][initial_window:4]` (`proto`: `0`=TCP, `1`=UDP) |
| `0x03` | `CONNECT_OK` | Channel accepted: `[server_initial_window:4]` |
| `0x04` | `CONNECT_FAIL` | Channel rejected: UTF-8 error message |
| `0x05` | `FIN` | Graceful unidirectional write-half EOF |
| `0x06` | `RST` | Immediate bidirectional channel abort |
| `0x07` | `WINDOW_UPDATE` | Flow-control credit replenishment: `[credit:4]` |
| `0x08` | `PING` | Heartbeat / RTT probe (`channel_id = 0`, `[ping_id:8][timestamp_ns:8]`) |
| `0x09` | `PONG` | Heartbeat response (echoes `PING` payload) |
| `0x0A` | `PADDING` | Stealth cover traffic frame (discarded after AEAD verification) |
| `0x0B` | `GOAWAY` | Graceful session termination |

### Application-Layer Defense-in-Depth Encryption
When `tunnel.app_encryption = true` (default):
- Session keys are derived via `HKDF-SHA256(ikm = secret, salt = client_nonce || server_nonce, info = "smtp-tunnel-v3-session-keys")`, yielding distinct 32-byte keys and 4-byte nonce prefixes per direction (`c2s` and `s2c`).
- Each direction maintains an independent pre-initialized `ChaCha20Poly1305` cipher with a strictly monotonic `u64` sequence counter (nonce = `prefix(4) || seq(8)`). Counter overflow closes the session; nonces are never reused.
- AAD binds `(type, flags, channel_id, seq)` so any header modification, channel splicing, reordering, or replay fails authentication immediately.

---

## 3. Concurrency, Flow Control & WAN Resilience

### Zero Head-of-Line Blocking & Zero TCP Deadlocks
- **Non-blocking demux reader**: The tunnel reader task never writes to target/local sockets. Incoming `DATA` frames are pushed O(1) into each channel's byte-bounded `InboundQueue`.
- **Credit-based per-channel flow control**: Each channel tracks an independent receive window (`tunnel.channel_window`, default 2 MiB). Senders acquire credit before emitting `DATA`; receivers replenish credit via reliable `WINDOW_UPDATE` frames on the high-priority control queue. A stalled consumer pauses only its own channel while all other streams and heartbeats proceed at full speed.
- **Priority writer with batch coalescing**: Control frames (`PING`, `PONG`, `CONNECT`, `CONNECT_OK`, `WINDOW_UPDATE`, `RST`, `GOAWAY`) preempt bulk `DATA` frames via biased select. Ready frames are coalesced up to 64 KiB into single TLS writes for minimal syscall and record overhead.
- **Race-free channel setup**: Client pre-registers each channel's `InboundQueue` before sending `CONNECT` (protected by an RAII cancellation guard), guaranteeing immediate server banners sent right after `CONNECT_OK` are never lost.
- **Async non-blocking outbound dial**: Server spawns each outbound TCP/UDP connect in its own Tokio task so slow DNS or unreachable targets never stall active channels.
- **True TCP half-close**: EOF on one side emits ordered `FIN` and shuts down only the corresponding write half; channels remain open for in-flight responses until both sides finish or abort with `RST`.
- **Bidirectional UDP forwarding**: Client maintains a per-source-address NAT session table mapped to dedicated UDP tunnel channels with shared bidirectional idle timeouts and owned per-datagram buffers.
- **WAN outage & NAT survival**: OS TCP keepalive (`15s/5s/3`) + symmetric application `PING`/`PONG` heartbeats keep stateful NAT/conntrack tables alive and detect blackholed links within `idle_timeout`. Client local SOCKS5/forward listeners remain permanently bound across exponential-backoff reconnects.

---

## 4. Security Controls

- `#![forbid(unsafe_code)]` across the entire crate and both binaries.
- Separate pre-auth handshake concurrency semaphore prevents unauthenticated slowloris attacks from starving established sessions.
- `FLAG_PADDED` payloads and small unencrypted slices are compacted on receipt so backing buffers cannot bypass `InboundQueue` byte limits.
- Config files and private keys are written with `0600` permissions (including when overwriting pre-existing files).
- Hostnames and systemd service names are strictly validated to prevent path traversal, CRLF injection, and systemd unit injection.
