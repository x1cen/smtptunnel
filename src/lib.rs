#![forbid(unsafe_code)]

//! High-performance covert TCP/UDP tunnel disguised as SMTP STARTTLS traffic.

pub mod certs;
pub mod config;
pub mod crypto;
pub mod debug;
pub mod forward;
pub mod netutil;
pub mod proto;
pub mod service;
pub mod smtp;
pub mod socks5;
pub mod stealth;
pub mod tunnel;
pub mod users;
pub mod wizard;

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
