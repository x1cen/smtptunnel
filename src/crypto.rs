//! Authentication tokens (HMAC-SHA256 + anti-replay cache), HKDF-SHA256 key derivation,
//! and pre-initialized ChaCha20-Poly1305 defense-in-depth AEAD cipher.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE as B64_URL};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default authentication timestamp drift window (seconds).
pub const AUTH_MAX_AGE_SECS: i64 = 300;
/// Size of client and server session nonces in bytes.
pub const SESSION_NONCE_LEN: usize = 16;
/// AEAD authentication tag size (Poly1305 = 16 bytes).
pub const AEAD_TAG_LEN: usize = 16;
/// Maximum entries kept in the anti-replay token cache before forced prune.
const MAX_REPLAY_ENTRIES: usize = 65_536;

/// Cryptographic operation errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed")]
    KeyDerivation,
    #[error("nonce sequence counter exhausted; session must reconnect")]
    NonceExhausted,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid authentication token")]
    InvalidToken,
    #[error("replayed authentication token")]
    ReplayedToken,
}

/// Generates a 32-byte cryptographically random URL-safe base64 secret.
pub fn generate_secret() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut bytes[..]);
    B64_URL.encode(&bytes[..])
}

/// Generates a 16-byte random session nonce.
pub fn generate_session_nonce() -> [u8; SESSION_NONCE_LEN] {
    let mut nonce = [0u8; SESSION_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Constant-time byte slice equality check.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Parsed verified authentication result.
#[derive(Debug, Clone)]
pub struct VerifiedAuth {
    pub username: String,
    pub client_nonce: [u8; SESSION_NONCE_LEN],
}

/// Creates an HMAC-SHA256 authentication token containing:
/// `base64(username ":" timestamp ":" hex(client_nonce) ":" base64(mac))`
/// where `mac = HMAC-SHA256(secret, "smtp-tunnel-auth-v3:" + username + ":" + timestamp + ":" + hex(client_nonce))`.
pub fn generate_auth_token(
    secret: &str,
    username: &str,
    timestamp: i64,
    client_nonce: &[u8; SESSION_NONCE_LEN],
) -> String {
    let nonce_hex = hex::encode(client_nonce);
    let mac_bytes = compute_auth_mac(secret.as_bytes(), username, timestamp, &nonce_hex);
    let raw = format!(
        "{username}:{timestamp}:{nonce_hex}:{}",
        B64_STD.encode(mac_bytes)
    );
    B64_STD.encode(raw.as_bytes())
}

fn compute_auth_mac(secret: &[u8], username: &str, timestamp: i64, nonce_hex: &str) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts keys of any size");
    mac.update(b"smtp-tunnel-auth-v3:");
    mac.update(username.as_bytes());
    mac.update(b":");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b":");
    mac.update(nonce_hex.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Bounded in-memory anti-replay cache for single-use auth tokens within the clock skew window.
#[derive(Debug)]
pub struct ReplayCache {
    seen: Mutex<HashMap<[u8; 32], Instant>>,
    ttl_secs: u64,
}

impl ReplayCache {
    pub fn new(max_age_secs: i64) -> Self {
        let ttl_secs = u64::try_from(max_age_secs.saturating_mul(2)).unwrap_or(600);
        Self {
            seen: Mutex::new(HashMap::new()),
            ttl_secs: ttl_secs.max(60),
        }
    }

    /// Records a token digest if unseen; returns `false` if it was already seen within TTL.
    pub fn check_and_insert(&self, mac: [u8; 32]) -> bool {
        let now = Instant::now();
        let ttl = std::time::Duration::from_secs(self.ttl_secs);
        let mut guard = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if guard.len() >= MAX_REPLAY_ENTRIES || guard.len() % 1024 == 0 {
            guard.retain(|_, seen_at| now.saturating_duration_since(*seen_at) < ttl);
        }
        // If still full under flood, evict oldest entries to remain bounded.
        if guard.len() >= MAX_REPLAY_ENTRIES {
            let half = MAX_REPLAY_ENTRIES / 2;
            let mut entries: Vec<([u8; 32], Instant)> =
                guard.iter().map(|(&k, &v)| (k, v)).collect();
            entries.sort_by_key(|(_, ts)| *ts);
            for (k, _) in entries.into_iter().take(half) {
                guard.remove(&k);
            }
        }

        if let Some(prev) = guard.get(&mac) {
            if now.saturating_duration_since(*prev) < ttl {
                return false;
            }
        }
        guard.insert(mac, now);
        true
    }
}

/// Verifies an authentication token in constant time with timestamp window and anti-replay checks.
pub fn verify_auth_token<S: std::hash::BuildHasher>(
    token: &str,
    users: &HashMap<String, String, S>,
    max_age_secs: i64,
    replay_cache: &ReplayCache,
) -> Result<VerifiedAuth, CryptoError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CryptoError::InvalidToken)?
        .as_secs();
    let now = i64::try_from(secs).map_err(|_| CryptoError::InvalidToken)?;
    verify_auth_token_at(token, users, max_age_secs, now, replay_cache)
}

/// Deterministic variant of [`verify_auth_token`] taking explicit `now_unix` for testing.
pub fn verify_auth_token_at<S: std::hash::BuildHasher>(
    token: &str,
    users: &HashMap<String, String, S>,
    max_age_secs: i64,
    now_unix: i64,
    replay_cache: &ReplayCache,
) -> Result<VerifiedAuth, CryptoError> {
    // Cap token length to avoid unnecessary allocations on malicious input.
    if token.is_empty() || token.len() > 1024 {
        return Err(CryptoError::InvalidToken);
    }

    let decoded = B64_STD
        .decode(token.as_bytes())
        .map_err(|_| CryptoError::InvalidToken)?;
    let decoded_str = std::str::from_utf8(&decoded).map_err(|_| CryptoError::InvalidToken)?;

    let mut parts = decoded_str.splitn(4, ':');
    let username = parts.next().ok_or(CryptoError::InvalidToken)?;
    let ts_str = parts.next().ok_or(CryptoError::InvalidToken)?;
    let nonce_hex = parts.next().ok_or(CryptoError::InvalidToken)?;
    let mac_b64 = parts.next().ok_or(CryptoError::InvalidToken)?;

    if username.is_empty() || nonce_hex.len() != SESSION_NONCE_LEN * 2 {
        return Err(CryptoError::InvalidToken);
    }

    let timestamp: i64 = ts_str.parse().map_err(|_| CryptoError::InvalidToken)?;
    if max_age_secs < 0 || now_unix.abs_diff(timestamp) > max_age_secs.unsigned_abs() {
        return Err(CryptoError::InvalidToken);
    }

    let nonce_vec = hex::decode(nonce_hex).map_err(|_| CryptoError::InvalidToken)?;
    let client_nonce: [u8; SESSION_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidToken)?;

    let provided_mac = B64_STD
        .decode(mac_b64.as_bytes())
        .map_err(|_| CryptoError::InvalidToken)?;
    if provided_mac.len() != 32 {
        return Err(CryptoError::InvalidToken);
    }

    // Constant-time mitigation against username enumeration:
    // Always compute HMAC even when username is missing.
    let dummy_secret = "dummy-constant-time-secret-placeholder-000000";
    let (user_exists, secret_bytes) = match users.get(username) {
        Some(secret) => (true, secret.as_bytes()),
        None => (false, dummy_secret.as_bytes()),
    };

    let expected_mac = compute_auth_mac(secret_bytes, username, timestamp, nonce_hex);
    let mac_ok = bool::from(expected_mac.ct_eq(&provided_mac));

    if !user_exists || !mac_ok {
        return Err(CryptoError::InvalidToken);
    }

    if !replay_cache.check_and_insert(expected_mac) {
        return Err(CryptoError::ReplayedToken);
    }

    Ok(VerifiedAuth {
        username: username.to_string(),
        client_nonce,
    })
}

/// Direction-specific pre-initialized ChaCha20-Poly1305 cipher with strict monotonic nonce counters.
///
/// Each direction owns an independent cipher half (`SessionCipherHalf`) so the tunnel reader and
/// tunnel writer operate completely lock-free without contending on each other!
pub struct SessionCipherHalf {
    cipher: ChaCha20Poly1305,
    nonce_prefix: [u8; 4],
    seq: u64,
}

impl SessionCipherHalf {
    fn new(key_bytes: [u8; 32], nonce_prefix: [u8; 4]) -> Self {
        let key = Key::from_slice(&key_bytes);
        let cipher = ChaCha20Poly1305::new(key);
        Self {
            cipher,
            nonce_prefix,
            seq: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<(u64, [u8; 12]), CryptoError> {
        let seq = self.seq;
        self.seq = self.seq.checked_add(1).ok_or(CryptoError::NonceExhausted)?;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..12].copy_from_slice(&seq.to_be_bytes());
        Ok((seq, nonce))
    }

    /// Encrypts `plaintext` with `aad` bound to the frame header and monotonic sequence number.
    pub fn encrypt(&mut self, aad_header: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (seq, nonce_bytes) = self.next_nonce()?;
        let mut aad = Vec::with_capacity(aad_header.len() + 8);
        aad.extend_from_slice(aad_header);
        aad.extend_from_slice(&seq.to_be_bytes());

        self.cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)
    }

    /// Decrypts `ciphertext` with `aad` bound to the frame header and expected monotonic sequence number.
    ///
    /// Because frames travel over an ordered TLS stream, sequence numbers are strictly sequential
    /// (0, 1, 2, ...). Any tampering, reordering, or replay fails Poly1305 authentication immediately.
    pub fn decrypt(
        &mut self,
        aad_header: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let (seq, nonce_bytes) = self.next_nonce()?;
        let mut aad = Vec::with_capacity(aad_header.len() + 8);
        aad.extend_from_slice(aad_header);
        aad.extend_from_slice(&seq.to_be_bytes());

        self.cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)
    }
}

/// Derives per-session `(send_cipher, recv_cipher)` halves via HKDF-SHA256 from the shared secret
/// and both client and server random session nonces.
pub fn derive_session_ciphers(
    secret: &str,
    client_nonce: &[u8; SESSION_NONCE_LEN],
    server_nonce: &[u8; SESSION_NONCE_LEN],
    is_server: bool,
) -> Result<(SessionCipherHalf, SessionCipherHalf), CryptoError> {
    let mut salt = [0u8; SESSION_NONCE_LEN * 2];
    salt[..SESSION_NONCE_LEN].copy_from_slice(client_nonce);
    salt[SESSION_NONCE_LEN..].copy_from_slice(server_nonce);

    let hk = Hkdf::<Sha256>::new(Some(&salt), secret.as_bytes());
    let mut okm = Zeroizing::new([0u8; 72]);
    hk.expand(b"smtp-tunnel-v3-session-keys", &mut okm[..])
        .map_err(|_| CryptoError::KeyDerivation)?;

    let mut c2s_key = Zeroizing::new([0u8; 32]);
    let mut s2c_key = Zeroizing::new([0u8; 32]);
    let mut c2s_prefix = [0u8; 4];
    let mut s2c_prefix = [0u8; 4];

    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_prefix.copy_from_slice(&okm[64..68]);
    s2c_prefix.copy_from_slice(&okm[68..72]);

    let c2s = SessionCipherHalf::new(*c2s_key, c2s_prefix);
    let s2c = SessionCipherHalf::new(*s2c_key, s2c_prefix);

    if is_server {
        Ok((s2c, c2s))
    } else {
        Ok((c2s, s2c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_token_roundtrip_and_anti_replay() {
        let mut users = HashMap::new();
        users.insert("alice".to_string(), "super-secret-key".to_string());
        let cache = ReplayCache::new(300);

        let nonce = generate_session_nonce();
        let token = generate_auth_token("super-secret-key", "alice", 1_700_000_000, &nonce);

        let verified = verify_auth_token_at(&token, &users, 300, 1_700_000_010, &cache).unwrap();
        assert_eq!(verified.username, "alice");
        assert_eq!(verified.client_nonce, nonce);

        // Replay must be rejected
        assert!(matches!(
            verify_auth_token_at(&token, &users, 300, 1_700_000_015, &cache),
            Err(CryptoError::ReplayedToken)
        ));

        // Expired token must be rejected
        let nonce2 = generate_session_nonce();
        let old_token = generate_auth_token("super-secret-key", "alice", 1_700_000_000, &nonce2);
        assert!(matches!(
            verify_auth_token_at(&old_token, &users, 300, 1_700_001_000, &cache),
            Err(CryptoError::InvalidToken)
        ));

        // Wrong secret must be rejected
        let bad_token = generate_auth_token("wrong-secret", "alice", 1_700_000_000, &nonce2);
        assert!(matches!(
            verify_auth_token_at(&bad_token, &users, 300, 1_700_000_010, &cache),
            Err(CryptoError::InvalidToken)
        ));
    }

    #[test]
    fn session_cipher_roundtrip_and_tamper_detection() {
        let c_nonce = generate_session_nonce();
        let s_nonce = generate_session_nonce();
        let (mut c_send, mut c_recv) =
            derive_session_ciphers("shared-secret", &c_nonce, &s_nonce, false).unwrap();
        let (mut s_send, mut s_recv) =
            derive_session_ciphers("shared-secret", &c_nonce, &s_nonce, true).unwrap();

        let aad = [0x01u8, 0x00, 0x00, 0x00, 0x00, 0x07];
        let msg = b"hello multiplexed tunnel";

        let ct = c_send.encrypt(&aad, msg).unwrap();
        let pt = s_recv.decrypt(&aad, &ct).unwrap();
        assert_eq!(pt, msg);

        // Server -> Client direction uses distinct keys
        let ct2 = s_send.encrypt(&aad, b"reply").unwrap();
        let pt2 = c_recv.decrypt(&aad, &ct2).unwrap();
        assert_eq!(pt2, b"reply");

        // Wrong AAD must fail
        let ct3 = c_send.encrypt(&aad, b"aad-check").unwrap();
        let bad_aad = [0x01u8, 0x00, 0x00, 0x00, 0x00, 0x08];
        assert!(s_recv.decrypt(&bad_aad, &ct3).is_err());
    }
}
