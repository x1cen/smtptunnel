//! User management CLI helpers (`adduser`, `deluser`, `listusers`) for unified TOML configs.

use std::fmt::Write as _;
use std::path::Path;

use crate::config::{Config, ConfigError, UserEntry};
use crate::crypto::generate_secret;

/// Adds a user to `config_path`, auto-generating a secret if `secret` is empty.
/// Returns the final secret so callers can display it once to the operator.
pub fn add_user(
    config_path: impl AsRef<Path>,
    username: &str,
    secret: Option<&str>,
    whitelist: Option<Vec<String>>,
    logging: bool,
) -> Result<String, ConfigError> {
    if username.is_empty()
        || username.contains(':')
        || username.contains('\r')
        || username.contains('\n')
    {
        return Err(ConfigError::Validation(format!(
            "invalid username {username:?}"
        )));
    }

    let path = config_path.as_ref();
    let mut cfg = if path.exists() {
        Config::load(path)?
    } else {
        Config::default()
    };

    if cfg.server.users.iter().any(|u| u.username == username) {
        return Err(ConfigError::Validation(format!(
            "user {username:?} already exists"
        )));
    }

    let final_secret = match secret {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => generate_secret(),
    };

    let wl = whitelist.unwrap_or_else(|| vec!["0.0.0.0/0".to_string()]);
    for entry in &wl {
        if entry.parse::<ipnet::IpNet>().is_err() && entry.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Validation(format!(
                "invalid whitelist entry {entry:?}"
            )));
        }
    }

    cfg.server.users.push(UserEntry {
        username: username.to_string(),
        secret: final_secret.clone(),
        whitelist: wl,
        logging,
    });

    cfg.save(path)?;
    Ok(final_secret)
}

/// Removes a user from `config_path`.
pub fn del_user(config_path: impl AsRef<Path>, username: &str) -> Result<(), ConfigError> {
    let path = config_path.as_ref();
    let mut cfg = Config::load(path)?;
    let before = cfg.server.users.len();
    cfg.server.users.retain(|u| u.username != username);
    if cfg.server.users.len() == before {
        return Err(ConfigError::Validation(format!(
            "user {username:?} not found"
        )));
    }
    cfg.save(path)
}

/// Lists configured users in human-readable form.
pub fn list_users(config_path: impl AsRef<Path>, verbose: bool) -> Result<String, ConfigError> {
    let cfg = Config::load(config_path)?;
    if cfg.server.users.is_empty() {
        return Ok(
            "No users configured.\nUse 'smtptunnel-server adduser <name>' to add users.\n"
                .to_string(),
        );
    }

    let mut out = String::new();
    let _ = writeln!(out, "Users ({}):", cfg.server.users.len());
    let _ = writeln!(out, "{}", "-".repeat(60));

    for u in &cfg.server.users {
        if verbose {
            let _ = writeln!(out, "\n  {}:", u.username);
            let char_count = u.secret.chars().count();
            let preview = if char_count > 12 {
                let prefix: String = u.secret.chars().take(4).collect();
                let suffix: String = u.secret.chars().skip(char_count - 4).collect();
                format!("{prefix}...{suffix}")
            } else {
                "***".to_string()
            };
            let _ = writeln!(out, "    Secret: {preview}");
            if u.whitelist.is_empty() {
                let _ = writeln!(out, "    Whitelist: (any IP)");
            } else {
                let _ = writeln!(out, "    Whitelist: {}", u.whitelist.join(", "));
            }
            let log_str = if u.logging { "enabled" } else { "disabled" };
            let _ = writeln!(out, "    Logging: {log_str}");
        } else {
            let mut extras = String::new();
            let is_wildcard_only = u.whitelist.len() == 1 && u.whitelist[0] == "0.0.0.0/0";
            if !u.whitelist.is_empty() && !is_wildcard_only {
                let _ = write!(extras, " [{} IPs]", u.whitelist.len());
            }
            if !u.logging {
                extras.push_str(" [no-log]");
            }
            let _ = writeln!(out, "  {}{}", u.username, extras);
        }
    }
    Ok(out)
}
