//! Size-bounded, checksummed binary framing for FFI, pipes, sockets,
//! and IPC.
//!
//! Wire layout (16-byte fixed header + payload):
//!
//! - `[0..4]`: magic bytes `b"RSTR"` (`RuSTy` fRame; kept from the
//!   original draft so the format has one stable identity from its
//!   first release)
//! - `[4..6]`: protocol version (`u16` little-endian, currently `1`)
//! - `[6..8]`: codec tag (`u16` little-endian)
//! - `[8..12]`: payload length in bytes (`u32` little-endian)
//! - `[12..16]`: CRC32-IEEE checksum of the payload (`u32`
//!   little-endian)
//! - `[16..]`: raw payload bytes
//!
//! Honesty note: CRC32 detects accidental corruption. It is **not**
//! authentication — anyone can forge a frame with a correct CRC.
//! Frames from untrusted peers are returned as
//! [`Untrusted<DecodedFrame>`] for exactly that reason; use a MAC or
//! signature layer above this framing if authenticity matters.
//!
//! This module decodes exactly one complete frame from a byte
//! slice. Streaming reassembly (partial reads, concatenated frames)
//! is the caller's job; trailing bytes are rejected so a caller
//! cannot silently lose a second frame.

use getrusty_core::{ErrorKind, Result, RustyError, TaintSource, Untrusted};

const MAGIC: &[u8; 4] = b"RSTR";
const PROTOCOL_VERSION: u16 = 1;
const HEADER_LEN: usize = 16;
/// Maximum accepted length of the `source_runtime` provenance label.
const MAX_SOURCE_RUNTIME_CHARS: usize = 128;

/// Payload codec identifier carried in the frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[non_exhaustive]
pub enum CodecId {
    /// UTF-8 JSON payload.
    Json = 1,
    /// `bytecheck`-validated `rkyv` archive payload.
    RkyvValidated = 2,
    /// Apache Arrow IPC stream payload.
    ArrowIpc = 3,
}

impl CodecId {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            1 => Ok(Self::Json),
            2 => Ok(Self::RkyvValidated),
            3 => Ok(Self::ArrowIpc),
            other => Err(RustyError::new(
                ErrorKind::ValidationFailed,
                format!("unknown interop frame codec id {other}"),
            )),
        }
    }
}

/// Defensive bounds enforced on frame encoding and decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    /// Maximum allowed payload size in bytes. Checked against the
    /// declared length *before* the payload is copied, so a hostile
    /// header cannot force a large allocation. A limit of `0`
    /// admits only empty payloads.
    pub max_payload_bytes: usize,
}

impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: 16 * 1024 * 1024, // 16 MiB
        }
    }
}

impl FrameLimits {
    /// Limits with an explicit payload cap.
    #[must_use]
    pub const fn new(max_payload_bytes: usize) -> Self {
        Self { max_payload_bytes }
    }
}

/// Decoded payload extracted from a verified wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Declared wire codec. This is the sender's claim, not proof
    /// the payload actually is that codec — validate accordingly.
    pub codec: CodecId,
    /// Payload bytes whose CRC32 matched the header. Integrity
    /// against accidental corruption only; see module docs.
    pub payload: Vec<u8>,
}

/// Encodes `payload` into a checksummed, length-prefixed frame.
///
/// # Errors
/// [`ErrorKind::ResourceExhausted`] if `payload` exceeds
/// `limits.max_payload_bytes` (or the `u32` wire length).
pub fn encode_frame(codec: CodecId, payload: &[u8], limits: FrameLimits) -> Result<Vec<u8>> {
    if payload.len() > limits.max_payload_bytes {
        return Err(RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "frame payload size {} exceeds max_payload_bytes {}",
                payload.len(),
                limits.max_payload_bytes
            ),
        ));
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| {
        RustyError::new(
            ErrorKind::ResourceExhausted,
            "frame payload exceeds u32 wire length",
        )
    })?;
    let total = HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| RustyError::new(ErrorKind::ResourceExhausted, "frame size overflow"))?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&(codec as u16).to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Validates framing magic, version, size quota, exact length, and
/// CRC32 checksum, returning an [`Untrusted<DecodedFrame>`] tagged
/// with [`TaintSource::ForeignBoundary`].
///
/// # Errors
/// - [`ErrorKind::ValidationFailed`] on bad magic, unsupported
///   version, unknown codec, truncation, trailing bytes, CRC32
///   mismatch, or an over-long/control-character `source_runtime`
///   label.
/// - [`ErrorKind::ResourceExhausted`] if the declared payload
///   exceeds `limits` (checked before any payload copy).
pub fn decode_frame(
    wire_bytes: &[u8],
    source_runtime: impl Into<String>,
    limits: FrameLimits,
) -> Result<Untrusted<DecodedFrame>> {
    let source_runtime = source_runtime.into();
    if source_runtime.chars().count() > MAX_SOURCE_RUNTIME_CHARS
        || source_runtime.chars().any(char::is_control)
    {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            "source_runtime label must be at most 128 characters with no control characters",
        ));
    }
    if wire_bytes.len() < HEADER_LEN {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            format!(
                "truncated interop frame: {} bytes (minimum {HEADER_LEN})",
                wire_bytes.len()
            ),
        ));
    }
    if &wire_bytes[0..4] != MAGIC {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            "invalid interop frame magic bytes",
        ));
    }
    let version = u16::from_le_bytes([wire_bytes[4], wire_bytes[5]]);
    if version != PROTOCOL_VERSION {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            format!("unsupported interop frame version {version} (expected {PROTOCOL_VERSION})"),
        ));
    }
    let codec = CodecId::from_u16(u16::from_le_bytes([wire_bytes[6], wire_bytes[7]]))?;
    let declared_len =
        u32::from_le_bytes([wire_bytes[8], wire_bytes[9], wire_bytes[10], wire_bytes[11]]) as usize;
    if declared_len > limits.max_payload_bytes {
        return Err(RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "declared frame payload {declared_len} exceeds limit {}",
                limits.max_payload_bytes
            ),
        ));
    }
    let expected_total = HEADER_LEN.checked_add(declared_len).ok_or_else(|| {
        RustyError::new(ErrorKind::ValidationFailed, "interop frame length overflow")
    })?;
    if wire_bytes.len() != expected_total {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            format!(
                "interop frame byte length mismatch: expected {expected_total}, got {} \
                 (truncated or trailing bytes)",
                wire_bytes.len()
            ),
        ));
    }
    let expected_crc = u32::from_le_bytes([
        wire_bytes[12],
        wire_bytes[13],
        wire_bytes[14],
        wire_bytes[15],
    ]);
    let payload = &wire_bytes[HEADER_LEN..];
    let actual_crc = crc32_ieee(payload);
    if actual_crc != expected_crc {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            format!(
                "interop frame CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ),
        ));
    }

    Ok(Untrusted::new(
        DecodedFrame {
            codec,
            payload: payload.to_vec(),
        },
        TaintSource::ForeignBoundary {
            runtime: source_runtime,
        },
    ))
}

/// CRC32-IEEE table, generated at compile time (reflected
/// polynomial `0xEDB8_8320`).
const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        // i < 256 by the loop condition, so this cast cannot
        // truncate.
        #[allow(clippy::cast_possible_truncation)]
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Pure-Rust IEEE 802.3 CRC32.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in bytes {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC_TABLE[index];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_known_vectors() {
        // Standard CRC32-IEEE check values.
        assert_eq!(crc32_ieee(b""), 0);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b"hello world"), 0x0D4A_1185);
    }

    #[test]
    fn roundtrips_valid_frame_and_detects_bitflip() -> Result<()> {
        let payload = br#"{"op":"embed","dims":768}"#;
        let mut wire = encode_frame(CodecId::Json, payload, FrameLimits::default())?;
        let decoded = decode_frame(&wire, "python-worker", FrameLimits::default())?;
        let validated = decoded.validate_with(|frame| -> core::result::Result<Vec<u8>, &str> {
            if frame.codec != CodecId::Json {
                return Err("unexpected codec");
            }
            Ok(frame.payload)
        })?;
        assert_eq!(validated.get().as_slice(), payload);

        if let Some(last) = wire.last_mut() {
            *last ^= 0x01;
        }
        let corrupted = decode_frame(&wire, "python-worker", FrameLimits::default());
        assert!(corrupted.is_err());
        if let Err(err) = corrupted {
            assert_eq!(err.kind(), ErrorKind::ValidationFailed);
            assert!(err.message().contains("CRC32"));
        }
        Ok(())
    }

    #[test]
    fn empty_payload_roundtrips_with_zero_limit() -> Result<()> {
        let wire = encode_frame(CodecId::Json, &[], FrameLimits::new(0))?;
        let decoded = decode_frame(&wire, "test", FrameLimits::new(0))?;
        assert_eq!(
            decoded.source(),
            &TaintSource::ForeignBoundary {
                runtime: "test".to_string()
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_frames() -> Result<()> {
        let good = encode_frame(CodecId::Json, b"abc", FrameLimits::default())?;

        // Truncated header and payload.
        assert!(decode_frame(&good[..8], "t", FrameLimits::default()).is_err());
        assert!(decode_frame(&good[..good.len() - 1], "t", FrameLimits::default()).is_err());
        // Trailing garbage (a second frame must not be silently lost).
        let mut trailing = good.clone();
        trailing.extend_from_slice(&good);
        assert!(decode_frame(&trailing, "t", FrameLimits::default()).is_err());
        // Bad magic.
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(decode_frame(&bad_magic, "t", FrameLimits::default()).is_err());
        // Unsupported version.
        let mut bad_version = good.clone();
        bad_version[4] = 99;
        assert!(decode_frame(&bad_version, "t", FrameLimits::default()).is_err());
        // Unknown codec.
        let mut bad_codec = good;
        bad_codec[6] = 42;
        assert!(decode_frame(&bad_codec, "t", FrameLimits::default()).is_err());
        Ok(())
    }

    #[test]
    fn blocks_oversized_declared_payload_before_copy() {
        // Header declares 1 GiB; body is absent. The limit error
        // must win over the length-mismatch error, proving the
        // declared length is checked before trusting/copying.
        let mut wire = Vec::new();
        wire.extend_from_slice(MAGIC);
        wire.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        wire.extend_from_slice(&(CodecId::Json as u16).to_le_bytes());
        wire.extend_from_slice(&(1024u32 * 1024 * 1024).to_le_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes());
        let result = decode_frame(&wire, "t", FrameLimits::default());
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        }
        // Encode side enforces the same cap.
        assert!(encode_frame(CodecId::Json, &[0u8; 32], FrameLimits::new(16)).is_err());
    }

    #[test]
    fn rejects_abusive_source_runtime_labels() -> Result<()> {
        let wire = encode_frame(CodecId::Json, b"x", FrameLimits::default())?;
        assert!(decode_frame(&wire, "a".repeat(129), FrameLimits::default()).is_err());
        assert!(decode_frame(&wire, "bad\nlabel", FrameLimits::default()).is_err());
        Ok(())
    }
}
