//! Comprehensive end-to-end integration, concurrency, flow-control, recovery, and security tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use smtptunnel::certs::{self, CertOptions};
use smtptunnel::config::{
    ClientConfig, Config, ConfigDuration, ServerConfig, StealthConfig, TunnelTuningConfig,
    UserEntry,
};
use smtptunnel::crypto::generate_secret;
use smtptunnel::forward::{serve_tcp_forward, serve_udp_forward};
use smtptunnel::netutil::{build_client_tls_config, build_server_tls_config};
use smtptunnel::socks5::Socks5Server;
use smtptunnel::tunnel::client::TunnelClient;
use smtptunnel::tunnel::server::Server;

struct TestEnv {
    _tmp: tempfile::TempDir,
    server_addr: SocketAddr,
    ca_cert: String,
    server_cert: String,
    server_key: String,
    secret: String,
}

async fn setup_test_env(
    whitelist: Vec<String>,
    stealth: StealthConfig,
    tuning: TunnelTuningConfig,
) -> (TestEnv, tokio::task::JoinHandle<()>) {
    let tmp = tempfile::tempdir().unwrap();
    certs::generate(&CertOptions {
        hostname: "localhost".to_string(),
        output_dir: tmp.path().display().to_string(),
        days: 30,
        key_size: 256,
    })
    .unwrap();

    let ca_cert = tmp.path().join("ca.crt").display().to_string();
    let server_cert = tmp.path().join("server.crt").display().to_string();
    let server_key = tmp.path().join("server.key").display().to_string();
    let secret = generate_secret();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let cfg = Config {
        server: ServerConfig {
            listen: server_addr.to_string(),
            hostname: "localhost".to_string(),
            cert_file: server_cert.clone(),
            key_file: server_key.clone(),
            users: vec![UserEntry {
                username: "alice".to_string(),
                secret: secret.clone(),
                whitelist,
                logging: true,
            }],
            ..Default::default()
        },
        stealth,
        tunnel: tuning,
        ..Default::default()
    };

    let tls_cfg = build_server_tls_config(&cfg.server).unwrap();
    let server = Server::new(cfg, tls_cfg);
    let handle = tokio::spawn(async move {
        let _ = server.serve_listener(listener).await;
    });

    (
        TestEnv {
            _tmp: tmp,
            server_addr,
            ca_cert,
            server_cert,
            server_key,
            secret,
        },
        handle,
    )
}

fn make_client_config(env: &TestEnv, stealth: StealthConfig, tuning: TunnelTuningConfig) -> Config {
    Config {
        client: ClientConfig {
            server: env.server_addr.to_string(),
            username: "alice".to_string(),
            secret: env.secret.clone(),
            ca_cert: env.ca_cert.clone(),
            server_name: "localhost".to_string(),
            reconnect_delay: ConfigDuration(Duration::from_millis(100)),
            max_reconnect_delay: ConfigDuration(Duration::from_millis(500)),
            ..Default::default()
        },
        stealth,
        tunnel: tuning,
        ..Default::default()
    }
}

async fn socks5_connect(
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy_addr).await?;
    if let Some((u, p)) = auth {
        s.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        assert_eq!(resp, [0x05, 0x02]);

        let mut auth_req = vec![0x01, u.len() as u8];
        auth_req.extend_from_slice(u.as_bytes());
        auth_req.push(p.len() as u8);
        auth_req.extend_from_slice(p.as_bytes());
        s.write_all(&auth_req).await?;
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).await?;
        if auth_resp[1] != 0x00 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socks5 auth failed",
            ));
        }
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        assert_eq!(resp, [0x05, 0x00]);
    }

    let mut req = vec![0x05, 0x01, 0x00, 0x03, target_host.len() as u8];
    req.extend_from_slice(target_host.as_bytes());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await?;

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("socks5 connect failed: rep={}", rep[1]),
        ));
    }
    Ok(s)
}

#[tokio::test]
async fn socks5_auth_and_immediate_server_banner_no_byte_loss() {
    let (env, srv_handle) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    )
    .await;

    // Target server that immediately blasts a 4 KiB deterministic banner upon accept()!
    let banner: Vec<u8> = (0..4096u32).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let banner_clone = banner.clone();
    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_ln.local_addr().unwrap();
    let target_handle = tokio::spawn(async move {
        let (mut sock, _) = target_ln.accept().await.unwrap();
        sock.write_all(&banner_clone).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let cli_cfg = make_client_config(
        &env,
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    );
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_ln.local_addr().unwrap();
    let socks = Socks5Server {
        listen_addr: socks_addr.to_string(),
        username: "proxyuser".into(),
        password: "proxypass".into(),
        tunnel: tunnel.clone(),
    };
    let socks_handle = tokio::spawn(async move {
        let _ = socks.serve_listener(socks_ln).await;
    });

    // Wrong SOCKS5 password must fail
    assert!(socks5_connect(
        socks_addr,
        "127.0.0.1",
        target_addr.port(),
        Some(("proxyuser", "wrong"))
    )
    .await
    .is_err());

    // Correct credentials receive EVERY byte of the immediate server banner!
    let mut s = socks5_connect(
        socks_addr,
        "127.0.0.1",
        target_addr.port(),
        Some(("proxyuser", "proxypass")),
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, banner);

    tunnel.shutdown();
    socks_handle.abort();
    rc_handle.abort();
    target_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn tcp_half_close_preserves_full_response_without_truncation() {
    let (env, srv_handle) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    )
    .await;

    // Target reads until client EOF (FIN), then responds with 512 KiB of deterministic bytes.
    let response: Vec<u8> = (0..512 * 1024usize)
        .map(|i| ((i * 17 + 3) & 0xFF) as u8)
        .collect();
    let resp_clone = response.clone();
    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_ln.local_addr().unwrap();
    let target_handle = tokio::spawn(async move {
        let (mut sock, _) = target_ln.accept().await.unwrap();
        let mut req = Vec::new();
        sock.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"HALF_CLOSE_REQUEST");
        sock.write_all(&resp_clone).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let cli_cfg = make_client_config(
        &env,
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    );
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });

    let fwd_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_addr = fwd_ln.local_addr().unwrap();
    let fwd_tunnel = tunnel.clone();
    let fwd_handle = tokio::spawn(async move {
        let _ = serve_tcp_forward(fwd_ln, "127.0.0.1".into(), target_addr.port(), fwd_tunnel).await;
    });

    let mut conn = TcpStream::connect(fwd_addr).await.unwrap();
    conn.write_all(b"HALF_CLOSE_REQUEST").await.unwrap();
    // Immediately half-close client write side!
    conn.shutdown().await.unwrap();

    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), response.len());
    assert_eq!(got, response);

    tunnel.shutdown();
    fwd_handle.abort();
    rc_handle.abort();
    target_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn concurrent_32_stream_bulk_bidirectional_integrity_zero_corruption() {
    let (env, srv_handle) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    )
    .await;

    // Echo target server
    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_ln.local_addr().unwrap();
    let target_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_ln.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });

    let cli_cfg = make_client_config(
        &env,
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    );
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_ln.local_addr().unwrap();
    let socks = Socks5Server {
        listen_addr: socks_addr.to_string(),
        username: String::new(),
        password: String::new(),
        tunnel: tunnel.clone(),
    };
    let socks_handle = tokio::spawn(async move {
        let _ = socks.serve_listener(socks_ln).await;
    });

    // Wait for tunnel to connect
    tunnel.get_session().await.unwrap();

    // 32 concurrent streams, each sending 512 KiB of unique per-stream data (16 MiB total each way = 32 MiB)
    let mut tasks = Vec::new();
    for stream_idx in 0..32u32 {
        tasks.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..512 * 1024usize)
                .map(|i| {
                    ((i.wrapping_mul(131) ^ (stream_idx as usize).wrapping_mul(977)) & 0xFF) as u8
                })
                .collect();
            let expected_hash = Sha256::digest(&payload);

            let sock = socks5_connect(socks_addr, "127.0.0.1", target_addr.port(), None)
                .await
                .unwrap();
            let (mut r, mut w) = sock.into_split();

            let send_task = tokio::spawn(async move {
                w.write_all(&payload).await.unwrap();
                w.shutdown().await.unwrap();
            });

            let mut received = Vec::with_capacity(512 * 1024);
            r.read_to_end(&mut received).await.unwrap();
            send_task.await.unwrap();

            assert_eq!(
                received.len(),
                512 * 1024,
                "stream {stream_idx} length mismatch"
            );
            let actual_hash = Sha256::digest(&received);
            assert_eq!(
                actual_hash, expected_hash,
                "stream {stream_idx} SHA-256 mismatch (data corruption/interference!)"
            );
        }));
    }

    for t in tasks {
        timeout(Duration::from_secs(30), t).await.unwrap().unwrap();
    }

    tunnel.shutdown();
    socks_handle.abort();
    rc_handle.abort();
    target_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn slow_reader_does_not_hol_block_other_streams_or_pings() {
    let tuning = TunnelTuningConfig {
        channel_window: 128 * 1024,
        ..Default::default()
    };
    let (env, srv_handle) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        StealthConfig::default(),
        tuning.clone(),
    )
    .await;

    // Target 1: floods 4 MiB continuously
    let flood_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood_port = flood_ln.local_addr().unwrap().port();
    let flood_handle = tokio::spawn(async move {
        let (mut sock, _) = flood_ln.accept().await.unwrap();
        let chunk = vec![0x5Au8; 64 * 1024];
        for _ in 0..64 {
            if sock.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = sock.shutdown().await;
    });

    // Target 2: small interactive echo
    let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_ln.local_addr().unwrap().port();
    let echo_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_ln.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let cli_cfg = make_client_config(&env, StealthConfig::default(), tuning);
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_ln.local_addr().unwrap();
    let socks = Socks5Server {
        listen_addr: socks_addr.to_string(),
        username: String::new(),
        password: String::new(),
        tunnel: tunnel.clone(),
    };
    let socks_handle = tokio::spawn(async move {
        let _ = socks.serve_listener(socks_ln).await;
    });

    let session = tunnel.get_session().await.unwrap();

    // Open slow stream and DO NOT READ from it! Its 128 KiB flow-control window will fill completely.
    let stalled_stream = socks5_connect(socks_addr, "127.0.0.1", flood_port, None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // While `_stalled_stream` is 100% stalled, pings AND 10 interactive connections MUST stay fast!
    let start = Instant::now();
    for i in 0..10 {
        let rtt = timeout(Duration::from_secs(2), session.ping())
            .await
            .unwrap()
            .unwrap();
        assert!(
            rtt < Duration::from_secs(1),
            "ping starved by slow stream: {rtt:?}"
        );

        let mut s = timeout(
            Duration::from_secs(2),
            socks5_connect(socks_addr, "127.0.0.1", echo_port, None),
        )
        .await
        .unwrap()
        .unwrap();
        let msg = format!("interactive-{i}");
        s.write_all(msg.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; msg.len()];
        timeout(Duration::from_secs(2), s.read_exact(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp, msg.as_bytes());
    }
    let max_total = if cfg!(debug_assertions) {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(5)
    };
    assert!(
        start.elapsed() < max_total,
        "interactive traffic took too long under HoL test: {:?} (limit {:?})",
        start.elapsed(),
        max_total
    );

    drop(stalled_stream);
    tunnel.shutdown();
    socks_handle.abort();
    rc_handle.abort();
    flood_handle.abort();
    echo_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn bidirectional_udp_forwarding_concurrent_peers_zero_corruption() {
    let (env, srv_handle) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    )
    .await;

    // UDP echo server that transforms each datagram by prefixing "ECHO:"
    let udp_target = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let target_port = udp_target.local_addr().unwrap().port();
    let target_clone = Arc::clone(&udp_target);
    let target_handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = target_clone.recv_from(&mut buf).await {
            let mut reply = Vec::with_capacity(5 + n);
            reply.extend_from_slice(b"ECHO:");
            reply.extend_from_slice(&buf[..n]);
            let _ = target_clone.send_to(&reply, peer).await;
        }
    });

    let cli_cfg = make_client_config(
        &env,
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    );
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });
    tunnel.get_session().await.unwrap();

    let fwd_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fwd_addr = fwd_udp.local_addr().unwrap();
    let fwd_tunnel = tunnel.clone();
    let fwd_handle = tokio::spawn(async move {
        let _ = serve_udp_forward(fwd_udp, "127.0.0.1".into(), target_port, fwd_tunnel).await;
    });

    // 16 concurrent UDP peers each sending 40 unique packets
    let mut tasks = Vec::new();
    for peer_id in 0..16u32 {
        tasks.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sock.connect(fwd_addr).await.unwrap();
            let mut buf = [0u8; 2048];
            for seq in 0..40u32 {
                let msg = format!("peer={peer_id}:seq={seq}:payload={}", "X".repeat(200));
                sock.send(msg.as_bytes()).await.unwrap();
                let n = timeout(Duration::from_secs(5), sock.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                let expected = format!("ECHO:{msg}");
                assert_eq!(&buf[..n], expected.as_bytes());
            }
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }

    tunnel.shutdown();
    fwd_handle.abort();
    rc_handle.abort();
    target_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn stealth_padding_and_dummy_traffic_preserve_integrity() {
    let stealth = StealthConfig {
        enabled: true,
        min_delay_ms: 0,
        max_delay_ms: 0,
        padding_sizes: vec![256, 1024, 4096],
        dummy_probability: 0.5,
    };
    let (env, srv_handle) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        stealth.clone(),
        TunnelTuningConfig::default(),
    )
    .await;

    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_ln.local_addr().unwrap().port();
    let target_handle = tokio::spawn(async move {
        let (mut sock, _) = target_ln.accept().await.unwrap();
        let (mut r, mut w) = sock.split();
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    });

    let cli_cfg = make_client_config(&env, stealth, TunnelTuningConfig::default());
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });
    tunnel.get_session().await.unwrap();

    let fwd_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_addr = fwd_ln.local_addr().unwrap();
    let fwd_tunnel = tunnel.clone();
    let fwd_handle = tokio::spawn(async move {
        let _ = serve_tcp_forward(fwd_ln, "127.0.0.1".into(), target_port, fwd_tunnel).await;
    });

    // Mix of tiny (<256), medium (700), and large (>4096) payloads!
    let mut payload = Vec::new();
    for i in 0..300_000usize {
        payload.push(((i * 73 + 19) & 0xFF) as u8);
    }

    let mut conn = TcpStream::connect(fwd_addr).await.unwrap();
    let send_data = payload.clone();
    let (mut r, mut w) = conn.split();
    let send_fut = async {
        w.write_all(&send_data[..100]).await.unwrap();
        w.write_all(&send_data[100..800]).await.unwrap();
        w.write_all(&send_data[800..]).await.unwrap();
        w.shutdown().await.unwrap();
    };
    let mut got = Vec::new();
    let recv_fut = r.read_to_end(&mut got);
    let ((), res) = tokio::join!(send_fut, recv_fut);
    res.unwrap();
    assert_eq!(got, payload);

    tunnel.shutdown();
    fwd_handle.abort();
    rc_handle.abort();
    target_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn persistent_client_recovers_automatically_after_server_restart() {
    let tuning = TunnelTuningConfig {
        heartbeat_interval: ConfigDuration(Duration::from_millis(500)),
        idle_timeout: ConfigDuration(Duration::from_secs(3)),
        ..Default::default()
    };
    let (env, srv_handle1) = setup_test_env(
        vec!["0.0.0.0/0".into()],
        StealthConfig::default(),
        tuning.clone(),
    )
    .await;

    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_ln.local_addr().unwrap().port();
    let target_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_ln.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let cli_cfg = make_client_config(&env, StealthConfig::default(), tuning.clone());
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let tunnel = TunnelClient::new(cli_cfg, cli_tls);
    let rc = tunnel.clone();
    let rc_handle = tokio::spawn(async move { rc.run_reconnect_loop().await });

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_ln.local_addr().unwrap();
    let socks = Socks5Server {
        listen_addr: socks_addr.to_string(),
        username: String::new(),
        password: String::new(),
        tunnel: tunnel.clone(),
    };
    let socks_handle = tokio::spawn(async move {
        let _ = socks.serve_listener(socks_ln).await;
    });

    // Phase 1: Works before outage
    let mut s1 = socks5_connect(socks_addr, "127.0.0.1", target_port, None)
        .await
        .unwrap();
    s1.write_all(b"before").await.unwrap();
    let mut buf = [0u8; 6];
    s1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"before");
    drop(s1);

    // Phase 2: Kill server (simulate abrupt outage)
    srv_handle1.abort();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Phase 3: Restart server on the exact same port!
    let new_ln = TcpListener::bind(env.server_addr).await.unwrap();
    let srv_cfg = Config {
        server: ServerConfig {
            listen: env.server_addr.to_string(),
            hostname: "localhost".to_string(),
            cert_file: env.server_cert.clone(),
            key_file: env.server_key.clone(),
            users: vec![UserEntry {
                username: "alice".to_string(),
                secret: env.secret.clone(),
                whitelist: vec!["0.0.0.0/0".into()],
                logging: true,
            }],
            ..Default::default()
        },
        tunnel: tuning,
        ..Default::default()
    };
    let srv_tls = build_server_tls_config(&srv_cfg.server).unwrap();
    let server2 = Server::new(srv_cfg, srv_tls);
    let srv_handle2 = tokio::spawn(async move {
        let _ = server2.serve_listener(new_ln).await;
    });

    // Phase 4: Persistent SOCKS5 listener seamlessly serves traffic again after reconnect!
    let mut s2 = timeout(
        Duration::from_secs(10),
        socks5_connect(socks_addr, "127.0.0.1", target_port, None),
    )
    .await
    .unwrap()
    .unwrap();
    s2.write_all(b"after!").await.unwrap();
    s2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after!");

    tunnel.shutdown();
    socks_handle.abort();
    rc_handle.abort();
    target_handle.abort();
    srv_handle2.abort();
}

#[tokio::test]
async fn security_rejects_starttls_pipelining_oversized_lines_and_ip_whitelist() {
    // Server only whitelists 198.51.100.1 (so 127.0.0.1 is rejected after auth)
    let (env, srv_handle) = setup_test_env(
        vec!["198.51.100.1/32".into()],
        StealthConfig::default(),
        TunnelTuningConfig::default(),
    )
    .await;

    // 1. Pre-auth oversized line DoS rejected cleanly
    {
        let mut raw = TcpStream::connect(env.server_addr).await.unwrap();
        let mut greeting = [0u8; 64];
        let _ = raw.read(&mut greeting).await.unwrap();
        let huge = vec![b'A'; 8192];
        let _ = raw.write_all(&huge).await;
        let mut drain = [0u8; 64];
        let n = timeout(Duration::from_secs(3), raw.read(&mut drain))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "server must close connection on oversized SMTP line");
    }

    // 2. STARTTLS plaintext command injection (CVE-2011-0411) rejected cleanly
    {
        let mut raw = TcpStream::connect(env.server_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let _ = raw.read(&mut buf).await.unwrap();
        raw.write_all(b"EHLO attacker.local\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = raw.read(&mut buf).await.unwrap();
        // Smuggle extra command in same TCP write as STARTTLS!
        raw.write_all(b"STARTTLS\r\nAUTH PLAIN injected\r\n")
            .await
            .unwrap();
        let n = timeout(Duration::from_secs(3), raw.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(
            n, 0,
            "server must drop connection on pipelined plaintext after STARTTLS"
        );
    }

    // 3. IP whitelist rejection: client connects from 127.0.0.1, server rejects DURING auth handshake (no 235/299 oracle)!
    {
        let cli_cfg = make_client_config(
            &env,
            StealthConfig::default(),
            TunnelTuningConfig::default(),
        );
        let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
        let client = TunnelClient::new(cli_cfg, cli_tls);
        assert!(
            client.connect_once().await.is_err(),
            "non-whitelisted IP must be rejected during SMTP AUTH handshake"
        );
    }

    srv_handle.abort();
}

#[tokio::test]
async fn repeated_session_churn_releases_server_slots_and_tasks_cleanly() {
    // Only allow max_connections = 2; run 12 sequential connect/ping/close cycles.
    // If CONC-01 (Arc cycle / leaked writer task / held semaphore permit) existed, this would stall at cycle 3!
    let tmp = tempfile::tempdir().unwrap();
    certs::generate(&CertOptions {
        hostname: "localhost".to_string(),
        output_dir: tmp.path().display().to_string(),
        days: 30,
        key_size: 256,
    })
    .unwrap();
    let secret = generate_secret();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let srv_cfg = Config {
        server: ServerConfig {
            listen: server_addr.to_string(),
            hostname: "localhost".to_string(),
            cert_file: tmp.path().join("server.crt").display().to_string(),
            key_file: tmp.path().join("server.key").display().to_string(),
            max_connections: 2,
            users: vec![UserEntry {
                username: "alice".to_string(),
                secret: secret.clone(),
                whitelist: vec!["0.0.0.0/0".into()],
                logging: false,
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let srv_tls = build_server_tls_config(&srv_cfg.server).unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = Server::new(srv_cfg, srv_tls).serve_listener(listener).await;
    });

    let cli_cfg = Config {
        client: ClientConfig {
            server: server_addr.to_string(),
            username: "alice".to_string(),
            secret,
            ca_cert: tmp.path().join("ca.crt").display().to_string(),
            server_name: "localhost".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let cli_tls = build_client_tls_config(&cli_cfg.client).unwrap();
    let client = TunnelClient::new(cli_cfg, cli_tls);

    for _ in 0..12 {
        let (sess, _closed) = timeout(Duration::from_secs(3), client.connect_once())
            .await
            .unwrap()
            .unwrap();
        let _rtt = timeout(Duration::from_secs(3), sess.ping())
            .await
            .unwrap()
            .unwrap();
        sess.close();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    srv_handle.abort();
}

#[cfg(unix)]
#[test]
fn write_secret_file_tightens_existing_world_readable_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    smtptunnel::config::write_secret_file(&path, b"secret=123").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn duplicate_usernames_are_rejected_by_config_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("dup.toml");
    std::fs::write(
        &path,
        r#"
[server]
listen = "127.0.0.1:587"
hostname = "localhost"
cert_file = "server.crt"
key_file = "server.key"

[[server.users]]
username = "alice"
secret = "s1"

[[server.users]]
username = "alice"
secret = "s2"
"#,
    )
    .unwrap();
    assert!(Config::load(&path).is_err());
}
