//! Interactive configuration wizards for server and client setup.

use std::io::{self, BufRead, Write};
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;

use crate::certs::{self, CertOptions};
use crate::config::{Config, ForwardEntry, SocksEntry, UserEntry};
use crate::crypto::generate_secret;
use crate::service::{ensure_directories, CERTS_DIR};

/// Runs the interactive server setup wizard and writes `config_<id>.toml`.
pub fn run_server_wizard() -> anyhow::Result<()> {
    let _ = ensure_directories();
    let stdin = io::stdin();
    let mut reader = stdin.lock();

    println!("=== SMTP Tunnel Server Configuration Wizard ===\n");

    let hostname = prompt(
        &mut reader,
        "Server hostname (e.g., mail.example.com)",
        "mail.example.com",
    )?;
    certs::validate_hostname(&hostname)?;

    let listen = prompt(&mut reader, "Listen address", "0.0.0.0:587")?;
    let log_level = prompt(&mut reader, "Log level (info/debug/warn)", "info")?;

    println!("\n--- TLS Certificates ---");
    let cert_dir = format!("{CERTS_DIR}/{hostname}");
    let mut cert_file = format!("{cert_dir}/server.crt");
    let mut key_file = format!("{cert_dir}/server.key");
    let mut ca_cert_file = format!("{cert_dir}/ca.crt");

    let mut certs_exist = Path::new(&cert_file).exists() && Path::new(&key_file).exists();
    if certs_exist {
        println!("Certificates already exist in {cert_dir}");
        let use_existing = prompt(&mut reader, "Use existing certificates? (yes/no)", "yes")?;
        if use_existing.eq_ignore_ascii_case("no") {
            certs_exist = false;
        }
    }

    if !certs_exist {
        let gen = prompt(&mut reader, "Generate new certificates? (yes/no)", "yes")?;
        if gen.eq_ignore_ascii_case("yes") {
            println!("Generating certificates in {cert_dir} ...");
            let files = certs::generate(&CertOptions {
                hostname: hostname.clone(),
                output_dir: cert_dir.clone(),
                days: 1095,
                key_size: 256,
            })?;
            for f in files {
                println!("  Written: {f}");
            }
            println!("Certificates generated successfully!");
        } else {
            cert_file = prompt(&mut reader, "Path to server certificate", &cert_file)?;
            key_file = prompt(&mut reader, "Path to server private key", &key_file)?;
            ca_cert_file = prompt(&mut reader, "Path to CA certificate", &ca_cert_file)?;
        }
    }

    println!("\n--- User Configuration ---");
    let mut users = Vec::new();
    loop {
        let add = prompt(&mut reader, "Add a user? (yes/no)", "yes")?;
        if !add.eq_ignore_ascii_case("yes") {
            break;
        }
        let username = prompt(&mut reader, "Username", "")?;
        if username.is_empty() || username.contains(':') {
            println!("Invalid username, skipping.");
            continue;
        }
        let secret = generate_secret();
        println!("  Generated secret for {username}: {secret}");
        users.push(UserEntry {
            username,
            secret,
            whitelist: vec!["0.0.0.0/0".to_string()],
            logging: true,
        });
    }

    if users.is_empty() {
        println!("Warning: No users configured. You can add users later with 'adduser' command.");
    }

    println!();
    let stealth = prompt(&mut reader, "Enable stealth/DPI evasion? (yes/no)", "no")?;

    let mut cfg = Config::default();
    cfg.server.listen = listen;
    cfg.server.hostname.clone_from(&hostname);
    cfg.server.cert_file = cert_file;
    cfg.server.key_file = key_file;
    cfg.server.log_level = log_level;
    cfg.server.users = users;
    cfg.client.server = format!("{hostname}:587");
    cfg.client.ca_cert.clone_from(&ca_cert_file);
    cfg.client.socks.push(SocksEntry::default());
    cfg.stealth.enabled = stealth.eq_ignore_ascii_case("yes");

    let filename = format!("config_{}.toml", random_id());
    cfg.save(&filename)?;

    println!("\nConfiguration written to: {filename}");
    println!("CA certificate: {ca_cert_file}\n");
    println!("Next steps:");
    println!("  1. Start server:  smtptunnel-server run -c {filename}");
    println!("  2. Or register:   smtptunnel-server service install {filename}");
    println!("  3. Copy ca.crt to client machines for TLS verification");
    Ok(())
}

/// Runs the interactive client setup wizard and writes `config_<id>.toml`.
pub fn run_client_wizard() -> anyhow::Result<()> {
    let _ = ensure_directories();
    let stdin = io::stdin();
    let mut reader = stdin.lock();

    println!("=== SMTP Tunnel Client Configuration Wizard ===\n");

    let server = prompt(&mut reader, "Server address (host:port)", "")?;
    if server.is_empty() {
        anyhow::bail!("server address is required");
    }
    let username = prompt(&mut reader, "Username", "")?;
    if username.is_empty() {
        anyhow::bail!("username is required");
    }
    let secret = prompt(&mut reader, "Secret", "")?;
    if secret.is_empty() {
        anyhow::bail!("secret is required");
    }

    println!("\n--- TLS Settings ---");
    let ca_input = prompt(
        &mut reader,
        "Path to CA certificate (or 'skip' for insecure)",
        "ca.crt",
    )?;
    let (ca_cert, insecure) = if ca_input.eq_ignore_ascii_case("skip") {
        (String::new(), true)
    } else {
        (ca_input, false)
    };

    println!("\n--- Local Proxies ---");
    let mut socks = Vec::new();
    loop {
        let add = prompt(&mut reader, "Add a SOCKS5 proxy? (yes/no)", "yes")?;
        if !add.eq_ignore_ascii_case("yes") {
            break;
        }
        let listen = prompt(&mut reader, "SOCKS5 listen address", "127.0.0.1:1080")?;
        let user = prompt(&mut reader, "SOCKS5 username (empty for none)", "")?;
        let pass = if user.is_empty() {
            String::new()
        } else {
            prompt(&mut reader, "SOCKS5 password", "")?
        };
        socks.push(SocksEntry {
            listen,
            username: user,
            password: pass,
        });
    }

    let mut forwards = Vec::new();
    loop {
        let add = prompt(&mut reader, "Add a port forward rule? (yes/no)", "no")?;
        if !add.eq_ignore_ascii_case("yes") {
            break;
        }
        let listen = prompt(
            &mut reader,
            "Local listen address (e.g., 127.0.0.1:8080)",
            "",
        )?;
        let target = prompt(&mut reader, "Remote forward target (e.g., internal:80)", "")?;
        let proto = prompt(&mut reader, "Protocol (tcp/udp)", "tcp")?;
        forwards.push(ForwardEntry {
            listen,
            forward: target,
            protocol: proto,
        });
    }

    if socks.is_empty() && forwards.is_empty() {
        socks.push(SocksEntry::default());
    }

    println!();
    let stealth = prompt(&mut reader, "Enable stealth/DPI evasion? (yes/no)", "no")?;

    let mut cfg = Config::default();
    cfg.client.server = server;
    cfg.client.username = username;
    cfg.client.secret = secret;
    cfg.client.ca_cert = ca_cert;
    cfg.client.insecure_skip_verify = insecure;
    cfg.client.socks = socks;
    cfg.client.forward = forwards;
    cfg.stealth.enabled = stealth.eq_ignore_ascii_case("yes");

    let filename = format!("config_{}.toml", random_id());
    cfg.save(&filename)?;

    println!("\nConfiguration written to: {filename}\n");
    println!("Next steps:");
    println!("  1. Start client:  smtptunnel-client run -c {filename}");
    println!("  2. Or register:   smtptunnel-client service install {filename}");
    Ok(())
}

fn prompt<R: BufRead>(reader: &mut R, question: &str, default_val: &str) -> io::Result<String> {
    if default_val.is_empty() {
        print!("{question}: ");
    } else {
        print!("{question} [{default_val}]: ");
    }
    io::stdout().flush()?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default_val.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn random_id() -> String {
    let mut bytes = [0u8; 4];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
