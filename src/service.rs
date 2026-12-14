//! Binary installation and systemd service management (`install`, `service ...`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

use crate::config::write_secret_file;

pub const BIN_DIR: &str = "/usr/local/bin";
pub const BASE_DIR: &str = "/etc/smtptunnel";
pub const CONFIGS_DIR: &str = "/etc/smtptunnel/configs";
pub const CERTS_DIR: &str = "/etc/smtptunnel/certs";
pub const SERVICE_PREFIX: &str = "smtptunnel";

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("invalid service name {0:?} (allowed: ASCII alphanumeric, '-', '_', '.')")]
    InvalidName(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command {cmd} failed with status {status}")]
    CommandFailed { cmd: String, status: String },
}

/// Validates a systemd unit or config basename to prevent path traversal or unit injection.
pub fn validate_unit_component(name: &str) -> Result<(), ServiceError> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || name.starts_with('-')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(ServiceError::InvalidName(name.to_string()));
    }
    Ok(())
}

/// Ensures `/etc/smtptunnel`, `/etc/smtptunnel/configs`, and `/etc/smtptunnel/certs` exist.
pub fn ensure_directories() -> Result<(), ServiceError> {
    for d in [BASE_DIR, CONFIGS_DIR, CERTS_DIR] {
        fs::create_dir_all(d)?;
    }
    Ok(())
}

/// Copies the currently running executable to `/usr/local/bin/<name>`.
pub fn install_binary(name: &str) -> Result<String, ServiceError> {
    validate_unit_component(name)?;
    let src = fs::canonicalize(std::env::current_exe()?)?;
    let dst = PathBuf::from(BIN_DIR).join(name);

    if src == dst {
        return Ok(format!("Binary already at {}", dst.display()));
    }

    fs::copy(&src, &dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
    }
    Ok(format!(
        "Installed {} -> {}",
        src.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        dst.display()
    ))
}

/// Registers a config file as a managed systemd service and enables/starts it.
pub fn install_service(config_file: &str, role: &str) -> Result<String, ServiceError> {
    ensure_directories()?;
    validate_unit_component(role)?;

    let src_path = Path::new(config_file);
    let base = src_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ServiceError::InvalidName(config_file.to_string()))?;
    validate_unit_component(base)?;

    let stem = src_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ServiceError::InvalidName(config_file.to_string()))?;
    validate_unit_component(stem)?;

    let service_name = format!("{SERVICE_PREFIX}-{role}-{stem}");
    validate_unit_component(&service_name)?;

    let dst_config = Path::new(CONFIGS_DIR).join(base);
    let cfg_bytes = fs::read(src_path)?;
    // Restrictive 0600 permissions since configs hold shared secrets!
    write_secret_file(&dst_config, &cfg_bytes)?;

    let bin_path = Path::new(BIN_DIR).join(format!("{SERVICE_PREFIX}-{role}"));
    let unit = generate_unit(
        &service_name,
        &bin_path.display().to_string(),
        &dst_config.display().to_string(),
        role,
    );

    let unit_path = PathBuf::from(format!("/etc/systemd/system/{service_name}.service"));
    fs::write(&unit_path, unit)?;

    run_systemctl(&["daemon-reload"])?;
    run_systemctl(&["enable", "--now", &service_name])?;

    Ok(format!(
        "Config copied to {}\nService file written to {}\nService {service_name} enabled and started",
        dst_config.display(),
        unit_path.display()
    ))
}

/// Lists all registered `smtptunnel-*.service` systemd units and their active status.
pub fn list_services() -> Result<String, ServiceError> {
    let dir = Path::new("/etc/systemd/system");
    let mut services = Vec::new();
    if dir.exists() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("smtptunnel-") && fname.ends_with(".service") {
                let name = fname.trim_end_matches(".service").to_string();
                services.push(name);
            }
        }
    }
    services.sort();

    if services.is_empty() {
        return Ok("No smtptunnel services registered.\n".to_string());
    }

    let mut out = format!("{:<40}  {:<10}\n{}\n", "SERVICE", "STATUS", "-".repeat(55));
    for name in services {
        let status = get_service_status(&name);
        let _ = writeln!(out, "{name:<40}  {status:<10}");
    }
    Ok(out)
}

/// Stops, disables, and removes a registered `smtptunnel` service.
pub fn remove_service(name: &str) -> Result<String, ServiceError> {
    let service_name = resolve_service_name(name)?;
    let _ = run_systemctl(&["stop", &service_name]);
    let _ = run_systemctl(&["disable", &service_name]);

    let unit_path = PathBuf::from(format!("/etc/systemd/system/{service_name}.service"));
    if unit_path.exists() {
        fs::remove_file(&unit_path)?;
    }
    let _ = run_systemctl(&["daemon-reload"]);
    Ok(format!("Service {service_name} removed"))
}

/// Displays recent journald logs for a service.
pub fn logs_service(name: &str, lines: usize) -> Result<(), ServiceError> {
    let service_name = resolve_service_name(name)?;
    let n = if lines == 0 { 50 } else { lines };
    let status = Command::new("journalctl")
        .args(["-u", &service_name, "-n", &n.to_string(), "--no-pager"])
        .status()?;
    if !status.success() {
        return Err(ServiceError::CommandFailed {
            cmd: "journalctl".to_string(),
            status: status.to_string(),
        });
    }
    Ok(())
}

/// Stops a running service.
pub fn stop_service(name: &str) -> Result<String, ServiceError> {
    let service_name = resolve_service_name(name)?;
    run_systemctl(&["stop", &service_name])?;
    Ok(format!("Service {service_name} stopped"))
}

/// Restarts a service.
pub fn restart_service(name: &str) -> Result<String, ServiceError> {
    let service_name = resolve_service_name(name)?;
    run_systemctl(&["restart", &service_name])?;
    Ok(format!("Service {service_name} restarted"))
}

fn resolve_service_name(name: &str) -> Result<String, ServiceError> {
    let trimmed = name.trim_end_matches(".service");
    validate_unit_component(trimmed)?;
    if trimmed.starts_with(&format!("{SERVICE_PREFIX}-")) {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{SERVICE_PREFIX}-{trimmed}"))
    }
}

fn generate_unit(service_name: &str, bin_path: &str, config_path: &str, role: &str) -> String {
    let desc = if role == "client" {
        "SMTP Tunnel Client"
    } else {
        "SMTP Tunnel Server"
    };
    let limit = if role == "server" {
        "LimitNOFILE=65535\n"
    } else {
        ""
    };
    format!(
        "[Unit]\n\
         Description={desc} ({service_name})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin_path} run -c {config_path}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         {limit}StandardOutput=journal\n\
         StandardError=journal\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

fn get_service_status(name: &str) -> String {
    match Command::new("systemctl").args(["is-active", name]).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => "inactive".to_string(),
    }
}

fn run_systemctl(args: &[&str]) -> Result<(), ServiceError> {
    let status = Command::new("systemctl").args(args).status()?;
    if !status.success() {
        return Err(ServiceError::CommandFailed {
            cmd: format!("systemctl {}", args.join(" ")),
            status: status.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_service_names() {
        assert!(resolve_service_name("../sshd").is_err());
        assert!(resolve_service_name("foo/bar").is_err());
        assert!(resolve_service_name("foo\nExecStart=/bin/sh").is_err());
        assert!(resolve_service_name("-bad").is_err());
        assert_eq!(
            resolve_service_name("server-prod").unwrap(),
            "smtptunnel-server-prod"
        );
        assert_eq!(
            resolve_service_name("smtptunnel-server-prod.service").unwrap(),
            "smtptunnel-server-prod"
        );
    }
}
