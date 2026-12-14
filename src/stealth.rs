//! Thread-safe DPI evasion traffic shaping, non-truncating padding, and cover traffic generation.

use std::time::Duration;

use bytes::{BufMut, BytesMut};
use rand::rngs::{OsRng, SmallRng};
use rand::{Rng, RngCore, SeedableRng};

use crate::config::StealthConfig;
use crate::crypto::AEAD_TAG_LEN;
use crate::proto::{Frame, FrameType, FLAG_PADDED, MAX_WIRE_PAYLOAD_SIZE};

/// Maximum padded payload size that still fits inside a single encrypted wire frame.
const MAX_SAFE_PADDED_SIZE: usize = MAX_WIRE_PAYLOAD_SIZE - AEAD_TAG_LEN;

/// Traffic shaper owned by the tunnel writer task (no lock contention).
#[derive(Debug)]
pub struct Shaper {
    enabled: bool,
    min_delay_ms: u64,
    max_delay_ms: u64,
    padding_sizes: Vec<usize>,
    dummy_probability: f64,
    rng: SmallRng,
}

impl Shaper {
    pub fn from_config(cfg: &StealthConfig) -> Self {
        let mut sizes: Vec<usize> = cfg
            .padding_sizes
            .iter()
            .copied()
            .filter(|&s| (2..=MAX_SAFE_PADDED_SIZE).contains(&s))
            .collect();
        sizes.sort_unstable();
        sizes.dedup();

        let rng =
            SmallRng::from_rng(&mut OsRng).unwrap_or_else(|_| SmallRng::seed_from_u64(0x5EED));
        Self {
            enabled: cfg.enabled,
            min_delay_ms: cfg.min_delay_ms,
            max_delay_ms: cfg.max_delay_ms.max(cfg.min_delay_ms),
            padding_sizes: sizes,
            dummy_probability: cfg.dummy_probability.clamp(0.0, 1.0),
            rng,
        }
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns an optional pacing delay for idle/cover traffic or burst shaping.
    pub fn next_delay(&mut self) -> Option<Duration> {
        if !self.enabled || self.max_delay_ms == 0 {
            return None;
        }
        let ms = if self.min_delay_ms >= self.max_delay_ms {
            self.min_delay_ms
        } else {
            self.rng.gen_range(self.min_delay_ms..=self.max_delay_ms)
        };
        if ms == 0 {
            None
        } else {
            Some(Duration::from_millis(ms))
        }
    }

    /// Pads a `DATA` frame to the next configured bucket size WITHOUT ever truncating data.
    ///
    /// If the payload + 2-byte length header exceeds the largest bucket size (or `MAX_SAFE_PADDED_SIZE`),
    /// the frame is returned unpadded so no data is ever lost or corrupted.
    pub fn maybe_pad_frame(&mut self, mut frame: Frame) -> Frame {
        if !self.enabled
            || frame.frame_type != FrameType::Data
            || self.padding_sizes.is_empty()
            || (frame.flags & FLAG_PADDED) != 0
        {
            return frame;
        }

        let data_len = frame.payload.len();
        let needed = data_len.saturating_add(2);
        if data_len > u16::MAX as usize || needed > MAX_SAFE_PADDED_SIZE {
            return frame;
        }

        // Find smallest bucket >= needed. Never pick a bucket smaller than needed!
        let Some(&target_size) = self.padding_sizes.iter().find(|&&sz| sz >= needed) else {
            return frame;
        };

        let mut buf = BytesMut::with_capacity(target_size);
        buf.put_u16(data_len as u16);
        buf.put_slice(&frame.payload);
        let pad_len = target_size - needed;
        if pad_len > 0 {
            let start = buf.len();
            buf.resize(target_size, 0);
            self.rng.fill_bytes(&mut buf[start..]);
        }

        frame.flags |= FLAG_PADDED;
        frame.payload = buf.freeze();
        frame
    }

    /// Decides whether to emit a dummy cover frame during an idle tick.
    pub fn should_send_dummy(&mut self) -> bool {
        if !self.enabled || self.dummy_probability <= 0.0 {
            return false;
        }
        self.rng.gen::<f64>() < self.dummy_probability
    }

    /// Generates a random `PADDING` cover frame.
    pub fn generate_dummy_frame(&mut self) -> Frame {
        let len = self.rng.gen_range(64..=1024);
        let mut buf = BytesMut::zeroed(len);
        self.rng.fill_bytes(&mut buf);
        Frame::padding(buf.freeze())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn padding_never_truncates_large_payload() {
        let cfg = StealthConfig {
            enabled: true,
            min_delay_ms: 0,
            max_delay_ms: 0,
            padding_sizes: vec![128, 256],
            dummy_probability: 0.0,
        };
        let mut shaper = Shaper::from_config(&cfg);

        // Fits in 128-byte bucket
        let small = Frame::data(1, Bytes::from(vec![0xAB; 100]));
        let padded = shaper.maybe_pad_frame(small);
        assert_eq!(padded.flags & FLAG_PADDED, FLAG_PADDED);
        assert_eq!(padded.payload.len(), 128);
        let real_len = u16::from_be_bytes([padded.payload[0], padded.payload[1]]) as usize;
        assert_eq!(real_len, 100);
        assert_eq!(&padded.payload[2..102], &vec![0xAB; 100][..]);

        // Larger than largest bucket (256): MUST remain unpadded and intact!
        let large_bytes = Bytes::from(vec![0xCD; 500]);
        let large = Frame::data(1, large_bytes.clone());
        let out = shaper.maybe_pad_frame(large);
        assert_eq!(out.flags & FLAG_PADDED, 0);
        assert_eq!(out.payload, large_bytes);
    }
}
