//! Diagnostics: `ping`, `status`, and `check-config`.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig as RustlsClientConfig;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::config::{Config, ValidationMode};
use crate::netutil::{configure_tcp_stream, resolve_tls_server_name};
use crate::smtp::client_handshake;
use crate::tunnel::client::TunnelClient;

/// Single ping measurement.
#[derive(Debug)]
pub struct PingResult {
    pub seq: usize,
    pub rtt: Option<Duration>,
    pub err: Option<String>,
}

/// Connects to the server and sends `count` application-level `PING` frames.
pub async fn ping(
    cfg: Config,
    tls_cfg: Arc<RustlsClientConfig>,
    count: usize,
) -> Result<Vec<PingResult>, String> {
    let count = count.max(1);
    let client = TunnelClient::new(cfg, tls_cfg);
    let (session, _closed_rx) = client.connect_once().await?;

    let mut results = Vec::with_capacity(count);
    for seq in 1..=count {
        match session.ping().await {
            Ok(rtt) => results.push(PingResult {
                seq,
                rtt: Some(rtt),
                err: None,
            }),
            Err(e) => results.push(PingResult {
                seq,
                rtt: None,
                err: Some(e.to_string()),
            }),
        }
        if seq < count {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    session.close();
    Ok(results)
}

/// Formats ping results as a familiar summary table.
pub fn format_ping_results(server: &str, results: &[PingResult]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "PING {server} ({} pings):", results.len());

    let mut total = Duration::ZERO;
    let mut min_rtt: Option<Duration> = None;
    let mut max_rtt: Option<Duration> = None;
    let mut ok_count = 0usize;

    for r in results {
        if let Some(ref e) = r.err {
            let _ = writeln!(out, "  seq={} error: {e}", r.seq);
            continue;
        }
        if let Some(rtt) = r.rtt {
            let _ = writeln!(
                out,
                "  seq={} rtt={:.3}ms",
                r.seq,
                rtt.as_secs_f64() * 1000.0
            );
            total += rtt;
            ok_count += 1;
            min_rtt = Some(min_rtt.map_or(rtt, |m| m.min(rtt)));
            max_rtt = Some(max_rtt.map_or(rtt, |m| m.max(rtt)));
        }
    }

    let loss_pct = if results.is_empty() {
        0.0
    } else {
        ((results.len() - ok_count) as f64 / results.len() as f64) * 100.0
    };
    let _ = writeln!(out, "\n--- {server} ping statistics ---");
    let _ = writeln!(
        out,
        "{} packets transmitted, {ok_count} received, {loss_pct:.0}% loss",
        results.len()
    );
    if ok_count > 0 {
        let avg = total / ok_count as u32;
        if let (Some(min), Some(max)) = (min_rtt, max_rtt) {
            let _ = writeln!(
                out,
                "rtt min/avg/max = {:.3}ms/{:.3}ms/{:.3}ms",
                min.as_secs_f64() * 1000.0,
                avg.as_secs_f64() * 1000.0,
                max.as_secs_f64() * 1000.0
            );
        }
    }
    out
}

/// Runs connectivity diagnostics (TCP, STARTTLS, AUTH, BINARY upgrade).
pub async fn status(cfg: &Config, tls_cfg: Arc<RustlsClientConfig>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Server: {}", cfg.client.server);
    let _ = writeln!(out, "Username: {}", cfg.client.username);
    let _ = writeln!(out, "SOCKS proxies: {}", cfg.client.socks.len());
    for s in &cfg.client.socks {
        let auth = if s.username.is_empty() {
            "none".to_string()
        } else {
            format!("user/pass ({})", s.username)
        };
        let _ = writeln!(out, "  {} (auth: {auth})", s.listen);
    }
    if !cfg.client.forward.is_empty() {
        let _ = writeln!(out, "Port forwards: {}", cfg.client.forward.len());
        for f in &cfg.client.forward {
            let proto = if f.protocol.is_empty() {
                "tcp"
            } else {
                &f.protocol
            };
            let _ = writeln!(out, "  {} -> {} ({proto})", f.listen, f.forward);
        }
    }

    let _ = writeln!(out, "\nConnectivity:");
    let start = Instant::now();
    let tcp = match timeout(
        Duration::from_secs(10),
        TcpStream::connect(&cfg.client.server),
    )
    .await
    {
        Ok(Ok(s)) => {
            configure_tcp_stream(&s);
            let _ = writeln!(
                out,
                "  TCP: OK ({:.3}ms)",
                start.elapsed().as_secs_f64() * 1000.0
            );
            s
        }
        Ok(Err(e)) => {
            let _ = writeln!(out, "  TCP: FAIL ({e})");
            return out;
        }
        Err(_) => {
            let _ = writeln!(out, "  TCP: FAIL (timeout)");
            return out;
        }
    };

    let server_name = match resolve_tls_server_name(&cfg.client) {
        Ok(n) => n,
        Err(e) => {
            let _ = writeln!(out, "  Handshake: FAIL ({e})");
            return out;
        }
    };

    let hs_start = Instant::now();
    match client_handshake(
        tcp,
        server_name,
        &cfg.client.username,
        &cfg.client.secret,
        tls_cfg,
    )
    .await
    {
        Ok(_res) => {
            let _ = writeln!(
                out,
                "  Handshake: OK ({:.3}ms)",
                hs_start.elapsed().as_secs_f64() * 1000.0
            );
            let _ = writeln!(out, "  Auth: OK");
            let _ = writeln!(out, "  Binary mode: OK");
        }
        Err(e) => {
            let _ = writeln!(out, "  Handshake: FAIL ({e})");
        }
    }
    out
}

/// Validates a configuration file and formats a human-readable summary.
/// Returns `(ok, output)`.
pub fn check_config(path: impl AsRef<Path>, mode: ValidationMode) -> (bool, String) {
    let cfg = match Config::load(path) {
        Ok(c) => c,
        Err(e) => return (false, format!("ERROR: {e}\n")),
    };
    if let Err(e) = cfg.validate(mode) {
        return (false, format!("INVALID: {e}\n"));
    }

    let mut out = String::from("Config OK\n");
    match mode {
        ValidationMode::Server => {
            let _ = writeln!(out, "  Server listen: {}", cfg.server.listen);
            let _ = writeln!(out, "  Server hostname: {}", cfg.server.hostname);
            let _ = writeln!(out, "  TLS min_version: {}", cfg.server.tls.min_version);
            let _ = writeln!(out, "  Users: {}", cfg.server.users.len());
        }
        ValidationMode::Client => {
            let _ = writeln!(out, "  Client server: {}", cfg.client.server);
            let _ = writeln!(out, "  SOCKS proxies: {}", cfg.client.socks.len());
            let _ = writeln!(out, "  Port forwards: {}", cfg.client.forward.len());
        }
    }
    let _ = writeln!(out, "  Stealth: {}", cfg.stealth.enabled);
    let _ = writeln!(out, "  App encryption: {}", cfg.tunnel.app_encryption);
    let _ = writeln!(
        out,
        "  Heartbeat / Idle: {} / {}",
        cfg.tunnel.heartbeat_interval, cfg.tunnel.idle_timeout
    );
    (true, out)
}
