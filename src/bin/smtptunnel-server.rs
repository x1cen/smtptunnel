#![forbid(unsafe_code)]

//! `smtptunnel-server`: High-performance SMTP Tunnel Server binary.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use smtptunnel::certs::{self, CertOptions};
use smtptunnel::config::{Config, ValidationMode};
use smtptunnel::debug;
use smtptunnel::netutil::build_server_tls_config;
use smtptunnel::service::{self, CERTS_DIR};
use smtptunnel::tunnel::server::Server;
use smtptunnel::{users, wizard, VERSION};

#[derive(Parser)]
#[command(
    name = "smtptunnel-server",
    version = VERSION,
    about = "SMTP Tunnel Server — high-performance covert TCP/UDP tunnel"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the tunnel server.
    Run {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
        #[arg(long = "debug")]
        debug: bool,
    },
    /// Add a new user to the configuration file.
    Adduser {
        username: String,
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
        #[arg(long = "secret")]
        secret: Option<String>,
        #[arg(long = "whitelist", value_delimiter = ',')]
        whitelist: Option<Vec<String>>,
        #[arg(long = "no-logging")]
        no_logging: bool,
    },
    /// Remove a user from the configuration file.
    Deluser {
        username: String,
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
    },
    /// List configured users.
    Listusers {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: String,
        #[arg(short = 'v', long = "verbose")]
        verbose: bool,
    },
    /// Generate CA and server TLS certificates.
    Gencerts {
        #[arg(long = "hostname", default_value = "mail.example.com")]
        hostname: String,
        #[arg(long = "output-dir")]
        output_dir: Option<String>,
        #[arg(long = "days", default_value_t = 1095)]
        days: u32,
        #[arg(long = "key-size", default_value_t = 256)]
        key_size: u32,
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

/// Normalizes legacy single-dash Go flags (e.g., `-hostname`, `-output-dir`) to `--flag`.
fn normalize_legacy_args() -> Vec<String> {
    const LEGACY_LONG: &[&str] = &[
        "-debug",
        "-secret",
        "-no-logging",
        "-hostname",
        "-output-dir",
        "-days",
        "-key-size",
        "-whitelist",
        "-config",
    ];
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

fn init_logging(level: &str, debug: bool) {
    let effective = if debug { "debug" } else { level };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(effective));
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
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Load config: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = cfg.validate(ValidationMode::Server) {
                eprintln!("Config error: {e}");
                return ExitCode::FAILURE;
            }
            init_logging(&cfg.server.log_level, debug);

            let tls_cfg = match build_server_tls_config(&cfg.server) {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!("Load TLS failed: {e}");
                    return ExitCode::FAILURE;
                }
            };

            tracing::info!(version = VERSION, "SMTP Tunnel Server starting");
            let server = Server::new(cfg, tls_cfg);

            tokio::select! {
                res = server.listen_and_serve() => {
                    if let Err(e) = res {
                        tracing::error!("Server error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                () = shutdown_signal() => {
                    tracing::info!("Shutdown signal received; stopping server");
                }
            }
            ExitCode::SUCCESS
        }

        Commands::Adduser {
            username,
            config,
            secret,
            whitelist,
            no_logging,
        } => match users::add_user(
            &config,
            &username,
            secret.as_deref(),
            whitelist,
            !no_logging,
        ) {
            Ok(final_secret) => {
                println!("User '{username}' added to {config}");
                println!("Secret: {final_secret}");
                println!("Restart the server to apply changes.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::FAILURE
            }
        },

        Commands::Deluser { username, config } => match users::del_user(&config, &username) {
            Ok(()) => {
                println!("User '{username}' removed from {config}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::FAILURE
            }
        },

        Commands::Listusers { config, verbose } => match users::list_users(&config, verbose) {
            Ok(out) => {
                print!("{out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::FAILURE
            }
        },

        Commands::Gencerts {
            hostname,
            output_dir,
            days,
            key_size,
        } => {
            if let Err(e) = certs::validate_hostname(&hostname) {
                eprintln!("Error: {e}");
                return ExitCode::FAILURE;
            }
            let dir = output_dir.unwrap_or_else(|| format!("{CERTS_DIR}/{hostname}"));
            println!("Generating certificates for {hostname}...");
            match certs::generate(&CertOptions {
                hostname,
                output_dir: dir.clone(),
                days,
                key_size,
            }) {
                Ok(files) => {
                    for f in files {
                        println!("  Written: {f}");
                    }
                    println!("\nCertificate generation complete!");
                    println!("Files written to: {dir}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::CheckConfig { config } => {
            let (ok, out) = debug::check_config(&config, ValidationMode::Server);
            print!("{out}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }

        Commands::Install => {
            println!("Installing smtptunnel-server...");
            if let Err(e) = service::ensure_directories() {
                eprintln!("Error creating directories: {e}");
                return ExitCode::FAILURE;
            }
            println!("Created /etc/smtptunnel, /etc/smtptunnel/configs, /etc/smtptunnel/certs");
            match service::install_binary("smtptunnel-server") {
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

        Commands::Wizard => match wizard::run_server_wizard() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Wizard error: {e}");
                ExitCode::FAILURE
            }
        },

        Commands::Service { action } => handle_service(action, "server"),

        Commands::Version => {
            println!("smtptunnel-server {VERSION}");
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
