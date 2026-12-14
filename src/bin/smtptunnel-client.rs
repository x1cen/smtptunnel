#![forbid(unsafe_code)]

//! `smtptunnel-client`: High-performance SMTP Tunnel Client binary with persistent SOCKS5
//! and TCP/UDP port-forwarding listeners and automatic outage recovery.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use smtptunnel::config::{Config, ValidationMode};
use smtptunnel::debug;
use smtptunnel::forward::{serve_tcp_forward, serve_udp_forward};
use smtptunnel::netutil::{build_client_tls_config, split_host_port};
use smtptunnel::service;
use smtptunnel::socks5::Socks5Server;
use smtptunnel::tunnel::client::TunnelClient;
use smtptunnel::{wizard, VERSION};
use tokio::net::{TcpListener, UdpSocket};

#[derive(Parser)]
#[command(
    name = "smtptunnel-client",
    version = VERSION,
    about = "SMTP Tunnel Client — SOCKS5 proxy and TCP/UDP port forwarder over SMTP STARTTLS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Connect to the tunnel server and run local SOCKS5/forward listeners.
    Run {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
        #[arg(long = "debug")]
        debug: bool,
    },
    /// Measure tunnel round-trip latency.
    Ping {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
        #[arg(short = 'n', long = "count", default_value_t = 4)]
        count: usize,
    },
    /// Run connection diagnostics against the server.
    Status {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
    },
    /// Validate a configuration file.
    CheckConfig {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
    },
    /// Install binary to /usr/local/bin and create /etc/smtptunnel directories.
    Install,
    /// Interactive configuration generator.
    Wizard,
    /// Manage systemd services.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Show version.
    Version,
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Register a config file as a systemd service.
    Install { config: String },
    /// List registered smtptunnel services.
    List,
    /// Stop, disable, and remove a service.
    Remove { name: String },
    /// View journal logs for a service.
    Logs {
        name: String,
        #[arg(short = 'n', long = "lines", default_value_t = 50)]
        lines: usize,
    },
    /// Stop a running service.
    Stop { name: String },
    /// Restart a service.
    Restart { name: String },
}

fn normalize_legacy_args() -> Vec<String> {
    const LEGACY_LONG: &[&str] = &["-debug", "-config", "-count"];
    std::env::args()
        .map(|arg| {
            for flag in LEGACY_LONG {
                if arg == *flag || arg.starts_with(&format!("{flag}=")) {
                    return format!("-{arg}");
                }
            }
            arg
        })
        .collect()
}

fn init_logging(debug: bool) {
    let default = if debug { "debug" } else { "info" };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(debug)
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse_from(normalize_legacy_args());

    match cli.command {
        Commands::Run { config, debug } => {
            init_logging(debug);
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Load config: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = cfg.validate(ValidationMode::Client) {
                eprintln!("Config error: {e}");
                return ExitCode::FAILURE;
            }

            let tls_cfg = match build_client_tls_config(&cfg.client) {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!("TLS config error: {e}");
                    return ExitCode::FAILURE;
                }
            };

            tracing::info!(version = VERSION, "SMTP Tunnel Client starting");
            let socks_entries = cfg.client.socks.clone();
            let forward_entries = cfg.client.forward.clone();
            let tunnel = TunnelClient::new(cfg, tls_cfg);

            // Bind all local SOCKS5 and forward listeners synchronously BEFORE spawning so
            // port conflicts or invalid addresses fail fast with a non-zero exit code!
            let mut listener_handles = Vec::new();
            for entry in socks_entries {
                let listener = match TcpListener::bind(&entry.listen).await {
                    Ok(ln) => ln,
                    Err(e) => {
                        tracing::error!("Failed to bind SOCKS5 listener {}: {e}", entry.listen);
                        return ExitCode::FAILURE;
                    }
                };
                let local = listener
                    .local_addr()
                    .map_or_else(|_| entry.listen.clone(), |a| a.to_string());
                let auth = if entry.username.is_empty() {
                    "none"
                } else {
                    "user/pass"
                };
                tracing::info!(listen = %local, auth, "SOCKS5 proxy listening");

                let srv = Socks5Server {
                    listen_addr: entry.listen.clone(),
                    username: entry.username,
                    password: entry.password,
                    tunnel: tunnel.clone(),
                };
                listener_handles.push(tokio::spawn(async move {
                    if let Err(e) = srv.serve_listener(listener).await {
                        tracing::error!("SOCKS5 listener {} failed: {e}", entry.listen);
                    }
                }));
            }

            for entry in forward_entries {
                let (target_host, target_port) = match split_host_port(&entry.forward) {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::error!("Invalid forward target {}: {e}", entry.forward);
                        return ExitCode::FAILURE;
                    }
                };
                let proto = if entry.protocol.is_empty() {
                    "tcp".to_string()
                } else {
                    entry.protocol
                };
                let t = tunnel.clone();
                if proto.eq_ignore_ascii_case("udp") {
                    let udp = match UdpSocket::bind(&entry.listen).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::error!("Failed to bind UDP forwarder {}: {e}", entry.listen);
                            return ExitCode::FAILURE;
                        }
                    };
                    let local = udp
                        .local_addr()
                        .map_or_else(|_| entry.listen.clone(), |a| a.to_string());
                    tracing::info!(listen = %local, target = %entry.forward, protocol = "udp", "port forwarder listening");
                    listener_handles.push(tokio::spawn(async move {
                        if let Err(e) = serve_udp_forward(udp, target_host, target_port, t).await {
                            tracing::error!("UDP forwarder {} failed: {e}", entry.listen);
                        }
                    }));
                } else {
                    let listener = match TcpListener::bind(&entry.listen).await {
                        Ok(ln) => ln,
                        Err(e) => {
                            tracing::error!("Failed to bind TCP forwarder {}: {e}", entry.listen);
                            return ExitCode::FAILURE;
                        }
                    };
                    let local = listener
                        .local_addr()
                        .map_or_else(|_| entry.listen.clone(), |a| a.to_string());
                    tracing::info!(listen = %local, target = %entry.forward, protocol = "tcp", "port forwarder listening");
                    listener_handles.push(tokio::spawn(async move {
                        if let Err(e) =
                            serve_tcp_forward(listener, target_host, target_port, t).await
                        {
                            tracing::error!("TCP forwarder {} failed: {e}", entry.listen);
                        }
                    }));
                }
            }

            let reconnect_tunnel = tunnel.clone();
            let reconnect_handle = tokio::spawn(async move {
                reconnect_tunnel.run_reconnect_loop().await;
            });

            shutdown_signal().await;
            tracing::info!("Shutdown signal received; stopping client");
            tunnel.shutdown();
            for h in listener_handles {
                h.abort();
            }
            let _ = reconnect_handle.await;
            ExitCode::SUCCESS
        }

        Commands::Ping { config, count } => {
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = cfg.validate(ValidationMode::Client) {
                eprintln!("Config error: {e}");
                return ExitCode::FAILURE;
            }
            let tls_cfg = match build_client_tls_config(&cfg.client) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("TLS config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let server = cfg.client.server.clone();
            match debug::ping(cfg, tls_cfg, count).await {
                Ok(results) => {
                    print!("{}", debug::format_ping_results(&server, &results));
                    if results.iter().any(|r| r.rtt.is_some()) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("Ping failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::Status { config } => {
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = cfg.validate(ValidationMode::Client) {
                eprintln!("Config error: {e}");
                return ExitCode::FAILURE;
            }
            let tls_cfg = match build_client_tls_config(&cfg.client) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("TLS config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            print!("{}", debug::status(&cfg, tls_cfg).await);
            ExitCode::SUCCESS
        }

        Commands::CheckConfig { config } => {
            let (ok, out) = debug::check_config(&config, ValidationMode::Client);
            print!("{out}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }

        Commands::Install => {
            println!("Installing smtptunnel-client...");
            if let Err(e) = service::ensure_directories() {
                eprintln!("Error creating directories: {e}");
                return ExitCode::FAILURE;
            }
            println!("Created /etc/smtptunnel, /etc/smtptunnel/configs, /etc/smtptunnel/certs");
            match service::install_binary("smtptunnel-client") {
                Ok(msg) => {
                    println!("{msg}");
                    println!("Installation complete!");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error installing binary: {e}");
                    eprintln!("You may need to run as root.");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::Wizard => match wizard::run_client_wizard() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Wizard error: {e}");
                ExitCode::FAILURE
            }
        },

        Commands::Service { action } => handle_service(action, "client"),

        Commands::Version => {
            println!("smtptunnel-client {VERSION}");
            ExitCode::SUCCESS
        }
    }
}

fn handle_service(action: ServiceAction, role: &str) -> ExitCode {
    let res = match action {
        ServiceAction::Install { config } => {
            service::install_service(&config, role).map(|m| println!("{m}"))
        }
        ServiceAction::List => service::list_services().map(|m| print!("{m}")),
        ServiceAction::Remove { name } => service::remove_service(&name).map(|m| println!("{m}")),
        ServiceAction::Logs { name, lines } => service::logs_service(&name, lines),
        ServiceAction::Stop { name } => service::stop_service(&name).map(|m| println!("{m}")),
        ServiceAction::Restart { name } => service::restart_service(&name).map(|m| println!("{m}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
