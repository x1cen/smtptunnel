//! Binary framing protocol v3 for multiplexed TCP/UDP tunneling.
//!
//! Wire format (8-byte fixed header, big-endian):
//! - Byte 0:     `frame_type` (`u8`)
//! - Byte 1:     `flags` (`u8`) — bit 0 (`FLAG_PADDED`) indicates stealth length-prefixed padding
//! - Bytes 2..6: `channel_id` (`u32`, big-endian; `0` is reserved for session control frames)
//! - Bytes 6..8: `payload_len` (`u16`, big-endian, max [`MAX_WIRE_PAYLOAD_SIZE`])
//! - Bytes 8..:  `payload` (`payload_len` bytes; when app-layer encryption is enabled, includes 16-byte Poly1305 tag)

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::crypto::{CryptoError, SessionCipherHalf, AEAD_TAG_LEN};

/// Fixed wire header size in bytes.
pub const HEADER_SIZE: usize = 8;
/// Maximum wire payload size (`u16::MAX`).
pub const MAX_WIRE_PAYLOAD_SIZE: usize = u16::MAX as usize;
/// Maximum application payload size per frame (leaving room for the 16-byte AEAD tag).
pub const MAX_APP_PAYLOAD_SIZE: usize = MAX_WIRE_PAYLOAD_SIZE - AEAD_TAG_LEN;
/// Maximum plaintext chunk payload size per DATA frame (leaving room for padding header + AEAD tag).
pub const MAX_DATA_CHUNK_SIZE: usize = 32 * 1024;
/// Maximum CONNECT hostname length.
pub const MAX_HOST_LEN: usize = 255;

/// Flag indicating the plaintext payload is wrapped as `[real_len: u16][data][random_padding]`.
pub const FLAG_PADDED: u8 = 0x01;

/// Frame types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0x01,
    Connect = 0x02,
    ConnectOk = 0x03,
    ConnectFail = 0x04,
    Fin = 0x05,
    Rst = 0x06,
    WindowUpdate = 0x07,
    Ping = 0x08,
    Pong = 0x09,
    Padding = 0x0A,
    GoAway = 0x0B,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0x01 => Ok(Self::Data),
            0x02 => Ok(Self::Connect),
            0x03 => Ok(Self::ConnectOk),
            0x04 => Ok(Self::ConnectFail),
            0x05 => Ok(Self::Fin),
            0x06 => Ok(Self::Rst),
            0x07 => Ok(Self::WindowUpdate),
            0x08 => Ok(Self::Ping),
            0x09 => Ok(Self::Pong),
            0x0A => Ok(Self::Padding),
            0x0B => Ok(Self::GoAway),
            other => Err(ProtoError::UnknownFrameType(other)),
        }
    }

    /// Returns true if this frame belongs on the high-priority control queue.
    pub const fn is_control(self) -> bool {
        !matches!(self, Self::Data | Self::Padding)
    }
}

/// Transport protocol carried inside a `CONNECT` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelProto {
    Tcp = 0,
    Udp = 1,
}

impl ChannelProto {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0 => Ok(Self::Tcp),
            1 => Ok(Self::Udp),
            other => Err(ProtoError::InvalidProtocol(other)),
        }
    }
}

/// Protocol framing and parsing errors.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown frame type: 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("invalid channel protocol: {0}")]
    InvalidProtocol(u8),
    #[error("payload too large: {len} > {max}")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("invalid CONNECT payload: {0}")]
    InvalidConnect(&'static str),
    #[error("invalid WINDOW_UPDATE payload")]
    InvalidWindowUpdate,
    #[error("invalid padded payload")]
    InvalidPadding,
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("unexpected EOF")]
    UnexpectedEof,
}

/// Single protocol frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub flags: u8,
    pub channel_id: u32,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(frame_type: FrameType, channel_id: u32, payload: impl Into<Bytes>) -> Self {
        Self {
            frame_type,
            flags: 0,
            channel_id,
            payload: payload.into(),
        }
    }

    pub fn data(channel_id: u32, payload: Bytes) -> Self {
        Self::new(FrameType::Data, channel_id, payload)
    }

    pub fn connect(
        channel_id: u32,
        proto: ChannelProto,
        host: &str,
        port: u16,
        initial_window: u32,
    ) -> Result<Self, ProtoError> {
        let payload = encode_connect_payload(proto, host, port, initial_window)?;
        Ok(Self::new(FrameType::Connect, channel_id, payload))
    }

    pub fn connect_ok(channel_id: u32, initial_window: u32) -> Self {
        let mut buf = BytesMut::with_capacity(4);
        buf.put_u32(initial_window);
        Self::new(FrameType::ConnectOk, channel_id, buf.freeze())
    }

    pub fn connect_fail(channel_id: u32, reason: &str) -> Self {
        let truncated = if reason.len() > 200 {
            let mut end = 200;
            while !reason.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            &reason[..end]
        } else {
            reason
        };
        Self::new(
            FrameType::ConnectFail,
            channel_id,
            Bytes::copy_from_slice(truncated.as_bytes()),
        )
    }

    pub fn fin(channel_id: u32) -> Self {
        Self::new(FrameType::Fin, channel_id, Bytes::new())
    }

    pub fn rst(channel_id: u32) -> Self {
        Self::new(FrameType::Rst, channel_id, Bytes::new())
    }

    pub fn window_update(channel_id: u32, credit: u32) -> Self {
        let mut buf = BytesMut::with_capacity(4);
        buf.put_u32(credit);
        Self::new(FrameType::WindowUpdate, channel_id, buf.freeze())
    }

    pub fn ping(ping_id: u64, timestamp_ns: u64) -> Self {
        let mut buf = BytesMut::with_capacity(16);
        buf.put_u64(ping_id);
        buf.put_u64(timestamp_ns);
        Self::new(FrameType::Ping, 0, buf.freeze())
    }

    pub fn pong(payload: Bytes) -> Self {
        Self::new(FrameType::Pong, 0, payload)
    }

    pub fn padding(payload: Bytes) -> Self {
        Self::new(FrameType::Padding, 0, payload)
    }

    pub fn goaway() -> Self {
        Self::new(FrameType::GoAway, 0, Bytes::new())
    }
}

/// Encodes a `CONNECT` payload: `[proto: u8][host_len: u16][host_bytes][port: u16][initial_window: u32]`.
pub fn encode_connect_payload(
    proto: ChannelProto,
    host: &str,
    port: u16,
    initial_window: u32,
) -> Result<Bytes, ProtoError> {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(ProtoError::InvalidConnect(
            "host must be 1..=255 bytes long",
        ));
    }
    let mut buf = BytesMut::with_capacity(1 + 2 + host.len() + 2 + 4);
    buf.put_u8(proto as u8);
    buf.put_u16(host.len() as u16);
    buf.put_slice(host.as_bytes());
    buf.put_u16(port);
    buf.put_u32(initial_window);
    Ok(buf.freeze())
}

/// Decodes a `CONNECT` payload into `(proto, host, port, initial_window)`.
pub fn decode_connect_payload(
    payload: &[u8],
) -> Result<(ChannelProto, String, u16, u32), ProtoError> {
    if payload.len() < 1 + 2 + 1 + 2 + 4 {
        return Err(ProtoError::InvalidConnect("payload too short"));
    }
    let proto = ChannelProto::from_u8(payload[0])?;
    let host_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    if host_len == 0 || host_len > MAX_HOST_LEN {
        return Err(ProtoError::InvalidConnect("invalid host length"));
    }
    if payload.len() != 1 + 2 + host_len + 2 + 4 {
        return Err(ProtoError::InvalidConnect("payload length mismatch"));
    }
    let host = std::str::from_utf8(&payload[3..3 + host_len])
        .map_err(|_| ProtoError::InvalidConnect("host is not valid UTF-8"))?
        .to_string();
    let port_off = 3 + host_len;
    let port = u16::from_be_bytes([payload[port_off], payload[port_off + 1]]);
    if port == 0 {
        return Err(ProtoError::InvalidConnect("port cannot be 0"));
    }
    let win_off = port_off + 2;
    let initial_window = u32::from_be_bytes([
        payload[win_off],
        payload[win_off + 1],
        payload[win_off + 2],
        payload[win_off + 3],
    ]);
    Ok((proto, host, port, initial_window))
}

/// Decodes a `WINDOW_UPDATE` or `CONNECT_OK` 4-byte window value.
pub fn decode_u32_payload(payload: &[u8]) -> Result<u32, ProtoError> {
    if payload.len() != 4 {
        return Err(ProtoError::InvalidWindowUpdate);
    }
    Ok(u32::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3],
    ]))
}

/// Encodes a single [`Frame`] into `out`, optionally encrypting the payload with `cipher`
/// (with the 6-byte invariant header `(frame_type, flags, channel_id)` bound as AAD).
pub fn encode_frame(
    frame: &Frame,
    cipher: Option<&mut SessionCipherHalf>,
    out: &mut BytesMut,
) -> Result<(), ProtoError> {
    let mut aad_hdr = [0u8; 6];
    aad_hdr[0] = frame.frame_type as u8;
    aad_hdr[1] = frame.flags;
    aad_hdr[2..6].copy_from_slice(&frame.channel_id.to_be_bytes());

    if let Some(c) = cipher {
        let max_plain = MAX_WIRE_PAYLOAD_SIZE - AEAD_TAG_LEN;
        if frame.payload.len() > max_plain {
            return Err(ProtoError::PayloadTooLarge {
                len: frame.payload.len(),
                max: max_plain,
            });
        }
        let encrypted = c.encrypt(&aad_hdr, &frame.payload)?;
        debug_assert!(encrypted.len() <= MAX_WIRE_PAYLOAD_SIZE);
        out.reserve(HEADER_SIZE + encrypted.len());
        out.put_slice(&aad_hdr);
        out.put_u16(encrypted.len() as u16);
        out.put_slice(&encrypted);
    } else {
        if frame.payload.len() > MAX_WIRE_PAYLOAD_SIZE {
            return Err(ProtoError::PayloadTooLarge {
                len: frame.payload.len(),
                max: MAX_WIRE_PAYLOAD_SIZE,
            });
        }
        out.reserve(HEADER_SIZE + frame.payload.len());
        out.put_slice(&aad_hdr);
        out.put_u16(frame.payload.len() as u16);
        out.put_slice(&frame.payload);
    }
    Ok(())
}

/// Buffered, zero-byte-loss frame reader.
///
/// Accepts any leftover bytes buffered by the SMTP handshake (`initial_buf`) so that
/// bytes pipelined or coalesced immediately after `BINARY` / `299` are NEVER lost!
pub struct FrameReader<R> {
    reader: R,
    buf: BytesMut,
    cipher: Option<SessionCipherHalf>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, initial_buf: BytesMut, cipher: Option<SessionCipherHalf>) -> Self {
        let mut buf = initial_buf;
        if buf.capacity() < 64 * 1024 {
            buf.reserve(64 * 1024);
        }
        Self {
            reader,
            buf,
            cipher,
        }
    }

    /// Reads the next complete frame, returning `Ok(None)` on clean EOF at a frame boundary.
    pub async fn read_frame(&mut self) -> Result<Option<Frame>, ProtoError> {
        // Fill until we have at least HEADER_SIZE bytes.
        while self.buf.len() < HEADER_SIZE {
            let n = self.reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(ProtoError::UnexpectedEof);
            }
        }

        let frame_type = FrameType::from_u8(self.buf[0])?;
        let flags = self.buf[1];
        let channel_id = u32::from_be_bytes([self.buf[2], self.buf[3], self.buf[4], self.buf[5]]);
        let payload_len = u16::from_be_bytes([self.buf[6], self.buf[7]]) as usize;
        let total_len = HEADER_SIZE + payload_len;

        if self.buf.capacity() < total_len {
            self.buf.reserve(total_len - self.buf.len());
        }

        while self.buf.len() < total_len {
            let n = self.reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                return Err(ProtoError::UnexpectedEof);
            }
        }

        let mut aad_hdr = [0u8; 6];
        aad_hdr.copy_from_slice(&self.buf[0..6]);
        self.buf.advance(HEADER_SIZE);
        let raw_payload = self.buf.split_to(payload_len).freeze();

        let payload = if let Some(cipher) = self.cipher.as_mut() {
            let plain = cipher.decrypt(&aad_hdr, &raw_payload)?;
            Bytes::from(plain)
        } else if raw_payload.len() < 4096 {
            // Avoid pinning a 64 KiB read slab for tiny frames in plaintext mode.
            Bytes::copy_from_slice(&raw_payload)
        } else {
            raw_payload
        };

        // Unpad if FLAG_PADDED is set — copy out the logical slice so padded backing buffers
        // are NEVER retained in per-channel InboundQueues (prevents OOM bypass!).
        let payload = if (flags & FLAG_PADDED) != 0 {
            if payload.len() < 2 {
                return Err(ProtoError::InvalidPadding);
            }
            let real_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            if 2 + real_len > payload.len() {
                return Err(ProtoError::InvalidPadding);
            }
            Bytes::copy_from_slice(&payload[2..2 + real_len])
        } else {
            payload
        };

        Ok(Some(Frame {
            frame_type,
            flags: flags & !FLAG_PADDED,
            channel_id,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_session_ciphers, generate_session_nonce};

    #[tokio::test]
    async fn frame_codec_roundtrip_with_encryption_and_prefilled_buffer() {
        let c_nonce = generate_session_nonce();
        let s_nonce = generate_session_nonce();
        let (mut c_send, _c_recv) =
            derive_session_ciphers("test-secret", &c_nonce, &s_nonce, false).unwrap();
        let (_s_send, s_recv) =
            derive_session_ciphers("test-secret", &c_nonce, &s_nonce, true).unwrap();

        let mut wire = BytesMut::new();
        let f1 = Frame::connect(1, ChannelProto::Tcp, "example.com", 443, 1_048_576).unwrap();
        let f2 = Frame::data(1, Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n"));
        let f3 = Frame::window_update(1, 131_072);
        let f4 = Frame::fin(1);

        encode_frame(&f1, Some(&mut c_send), &mut wire).unwrap();
        encode_frame(&f2, Some(&mut c_send), &mut wire).unwrap();
        encode_frame(&f3, Some(&mut c_send), &mut wire).unwrap();
        encode_frame(&f4, Some(&mut c_send), &mut wire).unwrap();

        // Simulate first 15 bytes arriving in the SMTP BufReader leftover buffer!
        let initial = wire.split_to(15);
        let cursor = std::io::Cursor::new(wire.freeze());
        let mut reader = FrameReader::new(cursor, initial, Some(s_recv));

        assert_eq!(reader.read_frame().await.unwrap().unwrap(), f1);
        assert_eq!(reader.read_frame().await.unwrap().unwrap(), f2);
        assert_eq!(reader.read_frame().await.unwrap().unwrap(), f3);
        assert_eq!(reader.read_frame().await.unwrap().unwrap(), f4);
        assert!(reader.read_frame().await.unwrap().is_none());
    }

    #[test]
    fn connect_payload_ipv6_and_validation() {
        let encoded =
            encode_connect_payload(ChannelProto::Udp, "2001:db8::1", 53, 524_288).unwrap();
        let (proto, host, port, win) = decode_connect_payload(&encoded).unwrap();
        assert_eq!(proto, ChannelProto::Udp);
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 53);
        assert_eq!(win, 524_288);

        assert!(encode_connect_payload(ChannelProto::Tcp, "", 80, 65_536).is_err());
        assert!(decode_connect_payload(&[0, 0, 1, b'a', 0, 0, 0, 1, 0, 0]).is_err());
        // port 0
    }
}
