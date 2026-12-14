# SMTP Tunnel (Rust)

> **A high-performance, memory-safe covert TCP/UDP tunnel written in Rust that disguises multiplexed traffic as SMTP STARTTLS email communication.**

```
┌─────────────┐      ┌─────────────┐      ┌─────────────┐      ┌──────────────┐
│ Application │─────▶│   Client    │─────▶│   Server    │─────▶│   Internet   │
│  (Browser)  │ TCP  │ SOCKS5:1080 │ SMTP │  Port 587   │ TCP  │              │
│             │◀─────│  FWD:8080   │◀─────│             │◀─────│              │
└─────────────┘      └─────────────┘      └─────────────┘      └──────────────┘
                            │                    │
                            │  Postfix STARTTLS  │
                            │  + TLS 1.2 / 1.3   │
                            ▼                    ▼
                     ┌────────────────────────────────┐
                     │          DPI Firewall          │
                     │  Sees: Standard SMTP Session   │
                     └────────────────────────────────┘
```

---

## Features

| Feature | Description |
|---------|-------------|
| **Rust & `#![forbid(unsafe_code)]`** | Zero `unsafe`, async Tokio runtime, high throughput, bounded memory |
| **Multiplexed Protocol v3** | Credit-based per-channel flow control, priority control queue, write coalescing, true TCP half-close (`FIN`), and zero head-of-line blocking |
| **Dual Encryption** | Mandatory TLS 1.2/1.3 (`rustls` + `ring`) plus per-session HKDF-SHA256 / ChaCha20-Poly1305 AEAD framing |
| **Hardened Auth & Anti-Replay** | Constant-time HMAC-SHA256 tokens with per-auth random nonce, bounded replay cache, and pre-ack IP whitelist enforcement |
| **DPI Evasion / Stealth** | Postfix SMTP STARTTLS mimicry (with STARTTLS pipelining rejection), non-truncating packet padding, cover traffic, and burst pacing |
| **SOCKS5 Proxy** | Multiple local SOCKS5 listeners with optional RFC 1929 constant-time auth (IPv4, IPv6, domain) |
| **TCP & Bidirectional UDP Forwarding** | Fixed local-to-remote TCP forwarding and NAT-tracked bidirectional UDP forwarding |
| **WAN Resilience** | Persistent local listeners across reconnects, symmetric PING/PONG heartbeats, OS TCP keepalives, dead-peer detection, and exponential backoff with jitter |
| **Ops Ready** | Built-in ECDSA certificate generator, user management CLI, interactive setup wizard, and systemd service management |

---

## Quick Start

### 1. Build & Install

```bash
cargo build --release --bins
# Binaries are produced at:
#   target/release/smtptunnel-server
#   target/release/smtptunnel-client

# Or build & copy to current directory via Makefile:
make build

# System-wide install (requires root):
sudo make install
# Or:
sudo ./smtptunnel-server install
sudo ./smtptunnel-client install
```

### 2. Server Setup

```bash
# Generate CA + server TLS certificates (ECDSA P-256)
smtptunnel-server gencerts --hostname mail.example.com --output-dir ./certs

# Add a user (prints auto-generated secret and saves config with 0600 permissions)
smtptunnel-server adduser alice -c server.toml

# Validate configuration
smtptunnel-server check-config -c server.toml

# Start server
smtptunnel-server run -c server.toml
```

### 3. Client Setup

Copy `ca.crt` to the client machine, configure `client.toml` with the server address, username, secret, and `ca_cert`, then run:

```bash
# Validate configuration
smtptunnel-client check-config -c client.toml

# Connectivity diagnostics
smtptunnel-client status -c client.toml

# Measure tunnel RTT
smtptunnel-client ping -c client.toml -n 4

# Start persistent SOCKS5 / port-forward client
smtptunnel-client run -c client.toml
```

Or run the interactive configuration generator on either host:
```bash
smtptunnel-server wizard
smtptunnel-client wizard
```

---

## Configuration Reference (`config.toml`)

```toml
[server]
listen = "0.0.0.0:587"
hostname = "mail.example.com"
cert_file = "/etc/smtptunnel/certs/mail.example.com/server.crt"
key_file = "/etc/smtptunnel/certs/mail.example.com/server.key"
log_level = "info"
max_connections = 1024

[server.tls]
min_version = "1.2" # "1.2" or "1.3"

[[server.users]]
username = "alice"
secret = "generated-base64url-secret"
whitelist = ["0.0.0.0/0"]
logging = true

[client]
server = "mail.example.com:587"
username = "alice"
secret = "generated-base64url-secret"
ca_cert = "ca.crt"
# Optional: override TLS SNI when connecting via IP address
# server_name = "mail.example.com"
insecure_skip_verify = false
reconnect_delay = "2s"
max_reconnect_delay = "30s"

[[client.socks]]
listen = "127.0.0.1:1080"
username = ""
password = ""

[[client.forward]]
listen = "127.0.0.1:8080"
forward = "internal-server:80"
protocol = "tcp" # "tcp" or "udp"

[stealth]
enabled = false
min_delay_ms = 50
max_delay_ms = 500
padding_sizes = [4096, 8192, 16384, 32768]
dummy_probability = 0.1

[tunnel]
heartbeat_interval = "10s"
idle_timeout = "45s"
channel_window = 2097152 # per-channel flow-control window in bytes (128 KiB - 16 MiB)
max_channels = 1024
app_encryption = true    # ChaCha20-Poly1305 defense-in-depth inside TLS
```

---

## Command Reference

### Server Commands

| Command | Description |
|---------|-------------|
| `run -c <config> [--debug]` | Start the tunnel server |
| `adduser <name> -c <config> [--secret <s>] [--whitelist <cidr,...>] [--no-logging]` | Add user and print secret |
| `deluser <name> -c <config>` | Remove a user |
| `listusers -c <config> [-v]` | List configured users |
| `gencerts --hostname <host> [--output-dir <dir>] [--days <N>]` | Generate CA + server TLS certificates |
| `check-config -c <config>` | Validate configuration |
| `install` | Install binary to `/usr/local/bin/` and create `/etc/smtptunnel/` |
| `wizard` | Interactive server config generator |
| `service <install\|list\|remove\|logs\|stop\|restart>` | Manage systemd services |
| `version` | Show version |

### Client Commands

| Command | Description |
|---------|-------------|
| `run -c <config> [--debug]` | Connect and run persistent SOCKS5/forward listeners |
| `ping -c <config> [-n N]` | Measure tunnel RTT |
| `status -c <config>` | Run TCP/TLS/Auth/Binary diagnostics |
| `check-config -c <config>` | Validate configuration |
| `install` | Install binary to `/usr/local/bin/` and create `/etc/smtptunnel/` |
| `wizard` | Interactive client config generator |
| `service <install\|list\|remove\|logs\|stop\|restart>` | Manage systemd services |
| `version` | Show version |

---

## Development & Testing

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

See [TECHNICAL.md](TECHNICAL.md) for protocol specifications, flow control, concurrency architecture, and security controls.

---

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
