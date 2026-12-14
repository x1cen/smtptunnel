//! Unified TOML configuration for `smtptunnel-server` and `smtptunnel-client`.

use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Default per-channel receive flow-control window (2 MiB).
pub const DEFAULT_CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;
/// Minimum allowed per-channel window (128 KiB — strictly exceeds max UDP datagram + window threshold).
pub const MIN_CHANNEL_WINDOW: u32 = 128 * 1024;
/// Maximum allowed per-channel window (16 MiB).
pub const MAX_CHANNEL_WINDOW: u32 = 16 * 1024 * 1024;
/// Default maximum concurrent multiplexed channels per tunnel session.
pub const DEFAULT_MAX_CHANNELS: usize = 1024;
/// Default maximum concurrent client tunnel sessions on the server.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
/// Default heartbeat interval (10 seconds).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// Default session idle/dead-peer timeout (45 seconds).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Default reconnect initial delay (2 seconds).
pub const DEFAULT_RECONNECT_DELAY: Duration = Duration::from_secs(2);
/// Default reconnect maximum delay (30 seconds).
pub const DEFAULT_MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);

/// Configuration errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("read config {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("write config {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("parse config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("{0}")]
    Validation(String),
}

/// Top-level unified configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub client: ClientConfig,
    pub stealth: StealthConfig,
    pub tunnel: TunnelTuningConfig,
}

/// Server-side settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen: String,
    pub hostname: String,
    pub cert_file: String,
    pub key_file: String,
    pub log_level: String,
    pub tls: TlsConfig,
    pub users: Vec<UserEntry>,
    pub max_connections: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:587".to_string(),
            hostname: "mail.example.com".to_string(),
            cert_file: String::new(),
            key_file: String::new(),
            log_level: "info".to_string(),
            tls: TlsConfig::default(),
            users: Vec::new(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

/// TLS configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    pub min_version: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            min_version: "1.2".to_string(),
        }
    }
}

/// User credential entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub secret: String,
    #[serde(default = "default_whitelist")]
    pub whitelist: Vec<String>,
    #[serde(default = "default_true")]
    pub logging: bool,
}

fn default_whitelist() -> Vec<String> {
    vec!["0.0.0.0/0".to_string()]
}

const fn default_true() -> bool {
    true
}

/// Client-side settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub server: String,
    pub username: String,
    pub secret: String,
    pub ca_cert: String,
    pub insecure_skip_verify: bool,
    pub server_name: String,
    pub reconnect_delay: ConfigDuration,
    pub max_reconnect_delay: ConfigDuration,
    pub socks: Vec<SocksEntry>,
    pub forward: Vec<ForwardEntry>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server: String::new(),
            username: String::new(),
            secret: String::new(),
            ca_cert: String::new(),
            insecure_skip_verify: false,
            server_name: String::new(),
            reconnect_delay: ConfigDuration(DEFAULT_RECONNECT_DELAY),
            max_reconnect_delay: ConfigDuration(DEFAULT_MAX_RECONNECT_DELAY),
            socks: Vec::new(),
            forward: Vec::new(),
        }
    }
}

/// SOCKS5 listener configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SocksEntry {
    pub listen: String,
    pub username: String,
    pub password: String,
}

impl Default for SocksEntry {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1080".to_string(),
            username: String::new(),
            password: String::new(),
        }
    }
}

/// Port forwarding rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardEntry {
    pub listen: String,
    pub forward: String,
    pub protocol: String,
}

impl Default for ForwardEntry {
    fn default() -> Self {
        Self {
            listen: String::new(),
            forward: String::new(),
            protocol: "tcp".to_string(),
        }
    }
}

/// DPI evasion / traffic shaping settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StealthConfig {
    pub enabled: bool,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
    pub padding_sizes: Vec<usize>,
    pub dummy_probability: f64,
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_delay_ms: 50,
            max_delay_ms: 500,
            padding_sizes: vec![4096, 8192, 16384, 32768],
            dummy_probability: 0.1,
        }
    }
}

/// Transport, flow-control, and liveness tuning parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelTuningConfig {
    /// Application-layer heartbeat interval (keeps NAT alive and detects blackholes).
    pub heartbeat_interval: ConfigDuration,
    /// Idle timeout without receiving any frame (including PONG) before dropping session.
    pub idle_timeout: ConfigDuration,
    /// Per-channel flow-control receive window in bytes.
    pub channel_window: u32,
    /// Maximum concurrent multiplexed channels per tunnel session.
    pub max_channels: usize,
    /// Enable application-layer ChaCha20-Poly1305 encryption in addition to TLS.
    pub app_encryption: bool,
}

impl Default for TunnelTuningConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: ConfigDuration(DEFAULT_HEARTBEAT_INTERVAL),
            idle_timeout: ConfigDuration(DEFAULT_IDLE_TIMEOUT),
            channel_window: DEFAULT_CHANNEL_WINDOW,
            max_channels: DEFAULT_MAX_CHANNELS,
            app_encryption: true,
        }
    }
}

/// Wrapper around [`Duration`] supporting Go-style TOML duration strings like `"2s"`, `"500ms"`, `"1m30s"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigDuration(pub Duration);

impl ConfigDuration {
    pub const fn as_duration(self) -> Duration {
        self.0
    }
}

impl Default for ConfigDuration {
    fn default() -> Self {
        Self(Duration::ZERO)
    }
}

impl fmt::Display for ConfigDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.as_secs();
        let sub_ms = self.0.subsec_millis();
        if secs == 0 && sub_ms > 0 {
            write!(f, "{sub_ms}ms")
        } else if secs > 0 && sub_ms == 0 {
            if secs % 3600 == 0 {
                write!(f, "{}h", secs / 3600)
            } else if secs % 60 == 0 {
                write!(f, "{}m", secs / 60)
            } else {
                write!(f, "{secs}s")
            }
        } else {
            write!(f, "{}ms", self.0.as_millis())
        }
    }
}

impl Serialize for ConfigDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ConfigDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_duration_str(&s)
            .map(ConfigDuration)
            .map_err(serde::de::Error::custom)
    }
}

/// Parses a Go-compatible duration string (e.g. `"500ms"`, `"2s"`, `"1m30s"`, `"1h5m"`).
pub fn parse_duration_str(input: &str) -> Result<Duration, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration string".to_string());
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }

    let mut total_nanos: u128 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let num_start = i;
        let mut has_dot = false;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            if bytes[i] == b'.' {
                if has_dot {
                    return Err(format!("invalid duration number in {input:?}"));
                }
                has_dot = true;
            }
            i += 1;
        }
        if i == num_start {
            return Err(format!("missing numeric value in duration {input:?}"));
        }
        let num_str = &s[num_start..i];
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("invalid number {num_str:?} in duration {input:?}"))?;
        if !val.is_finite() || val < 0.0 {
            return Err(format!("negative or non-finite duration {input:?}"));
        }

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_nanos: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown duration unit {unit:?} in {input:?}")),
        };

        let part_nanos = val * mult_nanos;
        if !part_nanos.is_finite() || part_nanos > u128::MAX as f64 {
            return Err(format!("duration overflow in {input:?}"));
        }
        total_nanos = total_nanos
            .checked_add(part_nanos as u128)
            .ok_or_else(|| format!("duration overflow in {input:?}"))?;
    }

    let secs = total_nanos / 1_000_000_000;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    let secs_u64 = u64::try_from(secs).map_err(|_| format!("duration too large: {input:?}"))?;
    Ok(Duration::new(secs_u64, nanos))
}

/// Mode for config validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    Server,
    Client,
}

impl Config {
    /// Loads and parses a TOML configuration file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        let data = fs::read_to_string(path_ref).map_err(|source| ConfigError::Read {
            path: path_ref.display().to_string(),
            source,
        })?;
        let cfg: Self = toml::from_str(&data)?;
        let mut seen_users = std::collections::HashSet::new();
        for user in &cfg.server.users {
            if user.username.is_empty() {
                return Err(ConfigError::Validation(
                    "user entry has empty username".to_string(),
                ));
            }
            if user.username.contains(':')
                || user.username.contains('\r')
                || user.username.contains('\n')
            {
                return Err(ConfigError::Validation(format!(
                    "username {:?} contains invalid characters (':', CR, or LF)",
                    user.username
                )));
            }
            if user.secret.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "user {:?} has no secret",
                    user.username
                )));
            }
            if !seen_users.insert(user.username.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate user {:?}",
                    user.username
                )));
            }
        }
        Ok(cfg)
    }

    /// Serializes and writes the config to disk with restrictive `0600` permissions on Unix.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        let path_ref = path.as_ref();
        let content = toml::to_string_pretty(self)?;
        write_secret_file(path_ref, content.as_bytes()).map_err(|source| ConfigError::Write {
            path: path_ref.display().to_string(),
            source,
        })
    }

    /// Validates configuration invariants for the specified operating mode.
    pub fn validate(&self, mode: ValidationMode) -> Result<(), ConfigError> {
        self.validate_common()?;
        match mode {
            ValidationMode::Server => self.validate_server(),
            ValidationMode::Client => self.validate_client(),
        }
    }

    fn validate_common(&self) -> Result<(), ConfigError> {
        if self.stealth.min_delay_ms > self.stealth.max_delay_ms {
            return Err(ConfigError::Validation(
                "stealth.min_delay_ms must be <= stealth.max_delay_ms".to_string(),
            ));
        }
        if !(0.0..=1.0).contains(&self.stealth.dummy_probability) {
            return Err(ConfigError::Validation(
                "stealth.dummy_probability must be between 0.0 and 1.0".to_string(),
            ));
        }
        if self.tunnel.channel_window < MIN_CHANNEL_WINDOW
            || self.tunnel.channel_window > MAX_CHANNEL_WINDOW
        {
            return Err(ConfigError::Validation(format!(
                "tunnel.channel_window must be between {MIN_CHANNEL_WINDOW} and {MAX_CHANNEL_WINDOW}"
            )));
        }
        if self.tunnel.max_channels == 0 || self.tunnel.max_channels > 65_535 {
            return Err(ConfigError::Validation(
                "tunnel.max_channels must be between 1 and 65535".to_string(),
            ));
        }
        if self.tunnel.heartbeat_interval.0.is_zero() {
            return Err(ConfigError::Validation(
                "tunnel.heartbeat_interval must be > 0".to_string(),
            ));
        }
        if self.tunnel.idle_timeout.0 <= self.tunnel.heartbeat_interval.0 {
            return Err(ConfigError::Validation(
                "tunnel.idle_timeout must be greater than tunnel.heartbeat_interval".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_server(&self) -> Result<(), ConfigError> {
        if self.server.listen.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.listen is required".to_string(),
            ));
        }
        crate::netutil::split_host_port(&self.server.listen)
            .map_err(|e| ConfigError::Validation(format!("server.listen: {e}")))?;
        if self.server.hostname.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.hostname is required".to_string(),
            ));
        }
        if self.server.hostname.contains('\r') || self.server.hostname.contains('\n') {
            return Err(ConfigError::Validation(
                "server.hostname cannot contain CR or LF".to_string(),
            ));
        }
        if self.server.cert_file.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.cert_file is required".to_string(),
            ));
        }
        if self.server.key_file.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.key_file is required".to_string(),
            ));
        }
        if !matches!(self.server.tls.min_version.as_str(), "1.2" | "1.3") {
            return Err(ConfigError::Validation(format!(
                "server.tls.min_version must be \"1.2\" or \"1.3\", got {:?}",
                self.server.tls.min_version
            )));
        }
        if self.server.users.is_empty() {
            return Err(ConfigError::Validation(
                "at least one [[server.users]] entry is required".to_string(),
            ));
        }
        if self.server.max_connections == 0 {
            return Err(ConfigError::Validation(
                "server.max_connections must be > 0".to_string(),
            ));
        }
        let mut seen_users = std::collections::HashSet::new();
        for user in &self.server.users {
            if user.username.is_empty()
                || user.username.contains(':')
                || user.username.contains('\r')
                || user.username.contains('\n')
            {
                return Err(ConfigError::Validation(format!(
                    "invalid username {:?}",
                    user.username
                )));
            }
            if user.secret.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "user {:?} has no secret",
                    user.username
                )));
            }
            if !seen_users.insert(user.username.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate user {:?}",
                    user.username
                )));
            }
            for entry in &user.whitelist {
                if entry.parse::<IpNet>().is_err() && entry.parse::<IpAddr>().is_err() {
                    return Err(ConfigError::Validation(format!(
                        "user {:?} has invalid whitelist entry {:?}",
                        user.username, entry
                    )));
                }
            }
        }
        Ok(())
    }

    fn validate_client(&self) -> Result<(), ConfigError> {
        if self.client.server.trim().is_empty() {
            return Err(ConfigError::Validation(
                "client.server is required".to_string(),
            ));
        }
        crate::netutil::split_host_port(&self.client.server)
            .map_err(|e| ConfigError::Validation(format!("client.server: {e}")))?;
        if self.client.username.trim().is_empty() {
            return Err(ConfigError::Validation(
                "client.username is required".to_string(),
            ));
        }
        if self.client.username.contains(':')
            || self.client.username.contains('\r')
            || self.client.username.contains('\n')
        {
            return Err(ConfigError::Validation(
                "client.username contains invalid characters".to_string(),
            ));
        }
        if self.client.secret.is_empty() {
            return Err(ConfigError::Validation(
                "client.secret is required".to_string(),
            ));
        }
        if self.client.socks.is_empty() && self.client.forward.is_empty() {
            return Err(ConfigError::Validation(
                "at least one [[client.socks]] or [[client.forward]] entry is required".to_string(),
            ));
        }
        for (i, s) in self.client.socks.iter().enumerate() {
            if s.listen.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "client.socks[{i}].listen is required"
                )));
            }
            crate::netutil::split_host_port(&s.listen)
                .map_err(|e| ConfigError::Validation(format!("client.socks[{i}].listen: {e}")))?;
            if s.username.is_empty() != s.password.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "client.socks[{i}] must specify both username and password, or neither"
                )));
            }
        }
        for (i, f) in self.client.forward.iter().enumerate() {
            if f.listen.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "client.forward[{i}].listen is required"
                )));
            }
            crate::netutil::split_host_port(&f.listen)
                .map_err(|e| ConfigError::Validation(format!("client.forward[{i}].listen: {e}")))?;
            if f.forward.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "client.forward[{i}].forward is required"
                )));
            }
            crate::netutil::split_host_port(&f.forward).map_err(|e| {
                ConfigError::Validation(format!("client.forward[{i}].forward: {e}"))
            })?;
            let proto = if f.protocol.is_empty() {
                "tcp"
            } else {
                f.protocol.as_str()
            };
            if proto != "tcp" && proto != "udp" {
                return Err(ConfigError::Validation(format!(
                    "client.forward[{i}].protocol must be 'tcp' or 'udp'"
                )));
            }
        }
        if self.client.reconnect_delay.0.is_zero() {
            return Err(ConfigError::Validation(
                "client.reconnect_delay must be > 0".to_string(),
            ));
        }
        if self.client.max_reconnect_delay.0 < self.client.reconnect_delay.0 {
            return Err(ConfigError::Validation(
                "client.max_reconnect_delay must be >= client.reconnect_delay".to_string(),
            ));
        }
        Ok(())
    }

    /// Looks up a configured server user by username.
    pub fn find_user(&self, username: &str) -> Option<&UserEntry> {
        self.server.users.iter().find(|u| u.username == username)
    }

    /// Writes a default annotated config template to `path`.
    pub fn write_default(path: impl AsRef<Path>) -> Result<(), ConfigError> {
        let content = r#"# SMTP Tunnel Configuration (unified)
# All settings for server, client, stealth, and tunnel tuning in one file.

[server]
listen = "0.0.0.0:587"
hostname = "mail.example.com"
cert_file = "server.crt"
key_file = "server.key"
log_level = "info"
max_connections = 1024

[server.tls]
min_version = "1.2"

# Add users with: smtptunnel-server adduser <name> -c config.toml
# [[server.users]]
# username = "alice"
# secret = "auto-generated-secret"
# whitelist = ["0.0.0.0/0"]
# logging = true

[client]
server = "mail.example.com:587"
username = ""
secret = ""
ca_cert = "ca.crt"
insecure_skip_verify = false
reconnect_delay = "2s"
max_reconnect_delay = "30s"

[[client.socks]]
listen = "127.0.0.1:1080"
username = ""
password = ""

# Port forwarding (alternative to SOCKS)
# [[client.forward]]
# listen = "127.0.0.1:8080"
# forward = "internal-server:80"
# protocol = "tcp"  # or "udp"

[stealth]
enabled = false
min_delay_ms = 50
max_delay_ms = 500
padding_sizes = [4096, 8192, 16384, 32768]
dummy_probability = 0.1

[tunnel]
heartbeat_interval = "10s"
idle_timeout = "45s"
channel_window = 2097152
max_channels = 1024
app_encryption = true
"#;
        let path_ref = path.as_ref();
        write_secret_file(path_ref, content.as_bytes()).map_err(|source| ConfigError::Write {
            path: path_ref.display().to_string(),
            source,
        })
    }
}

/// Writes a file containing sensitive material with `0600` permissions on Unix.
pub fn write_secret_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        // Enforce 0600 even when overwriting a pre-existing file with looser permissions!
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_style_durations() {
        assert_eq!(parse_duration_str("2s").unwrap(), Duration::from_secs(2));
        assert_eq!(
            parse_duration_str("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            parse_duration_str("1m30s").unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_duration_str("1h2m3s").unwrap(),
            Duration::from_secs(3723)
        );
        assert!(parse_duration_str("").is_err());
        assert!(parse_duration_str("10x").is_err());
        assert!(parse_duration_str("-5s").is_err());
    }

    #[test]
    fn rejects_partial_socks_auth() {
        let mut cfg = Config::default();
        cfg.client.server = "127.0.0.1:587".into();
        cfg.client.username = "alice".into();
        cfg.client.secret = "secret".into();
        cfg.client.socks.push(SocksEntry {
            listen: "127.0.0.1:1080".into(),
            username: "u".into(),
            password: String::new(),
        });
        assert!(cfg.validate(ValidationMode::Client).is_err());
    }
}
