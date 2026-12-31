//! Alignment-safe, `bytecheck`-validated `rkyv` IPC helpers.
//!
//! `rkyv` is pinned to `>= 0.8.17` workspace-wide (`deny.toml` bans
//! older releases). Every decode runs full `bytecheck` structural
//! validation before deserializing; unvalidated zero-copy access to
//! untrusted bytes is never exposed by this module.

use getrusty_core::{ErrorKind, Result, RustyError, TaintSource, Untrusted};
use rkyv::api::high::{HighDeserializer, HighSerializer, HighValidator};
use rkyv::bytecheck::CheckBytes;
use rkyv::rancor::Error as RancorError;
use rkyv::ser::allocator::ArenaHandle;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize, Serialize};

/// Serializes `value` into an aligned `rkyv` byte buffer bounded by
/// `max_bytes`.
///
/// Note: the size check happens after serialization, because the
/// serialized size is not known beforehand; `max_bytes` bounds what
/// is *returned*, not the transient allocation. Callers encoding
/// attacker-influenced values should bound the value first.
///
/// # Errors
/// [`ErrorKind::ResourceExhausted`] if the serialized form exceeds
/// `max_bytes`; [`ErrorKind::Internal`] on serialization failure.
pub fn encode_rkyv<T>(value: &T, max_bytes: usize) -> Result<AlignedVec>
where
    T: for<'a> Serialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
{
    let bytes = rkyv::to_bytes::<RancorError>(value).map_err(|err| {
        RustyError::new(
            ErrorKind::Internal,
            format!("rkyv serialization failed: {err}"),
        )
    })?;
    if bytes.len() > max_bytes {
        return Err(RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "rkyv serialized size {} exceeds max_bytes {max_bytes}",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

/// Validates and deserializes an `rkyv` archive from untrusted
/// bytes, returning it as [`Untrusted<T>`].
///
/// The input length is checked against `max_bytes` before any copy.
/// Bytes are then copied into a 16-byte-aligned buffer (the input
/// slice's alignment is never trusted) and fully `bytecheck`
/// validated by `rkyv::from_bytes` before deserialization. The
/// deserialized value can still be semantically hostile (huge
/// strings/vectors are bounded by `max_bytes`, but their *meaning*
/// is not validated) — hence the [`Untrusted`] wrapper.
///
/// # Errors
/// [`ErrorKind::ResourceExhausted`] if `raw_bytes` exceeds
/// `max_bytes`; [`ErrorKind::ValidationFailed`] if validation or
/// deserialization fails (including truncated or corrupted input).
pub fn decode_validated_rkyv<T>(raw_bytes: &[u8], max_bytes: usize) -> Result<Untrusted<T>>
where
    T: Archive,
    T::Archived: for<'a> CheckBytes<HighValidator<'a, RancorError>>
        + Deserialize<T, HighDeserializer<RancorError>>,
{
    if raw_bytes.len() > max_bytes {
        return Err(RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "rkyv input size {} exceeds max_bytes {max_bytes}",
                raw_bytes.len()
            ),
        ));
    }
    if raw_bytes.is_empty() {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            "rkyv input is empty",
        ));
    }

    let mut aligned = AlignedVec::<16>::with_capacity(raw_bytes.len());
    aligned.extend_from_slice(raw_bytes);

    let value = rkyv::from_bytes::<T, RancorError>(&aligned).map_err(|err| {
        RustyError::new(
            ErrorKind::ValidationFailed,
            format!("rkyv bytecheck validation failed: {err}"),
        )
    })?;

    Ok(Untrusted::new(
        value,
        TaintSource::ForeignBoundary {
            runtime: "rkyv-ipc".to_string(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rkyv::{Archive, Deserialize, Serialize};

    #[derive(Debug, PartialEq, Archive, Serialize, Deserialize)]
    #[rkyv(compare(PartialEq))]
    struct EmbeddingBatch {
        model: String,
        dims: u32,
        vectors: Vec<f32>,
    }

    fn sample() -> EmbeddingBatch {
        EmbeddingBatch {
            model: "test-embed".to_string(),
            dims: 3,
            vectors: vec![0.5, -1.25, 3.0],
        }
    }

    #[test]
    fn roundtrips_archived_struct_through_validation() -> Result<()> {
        let bytes = encode_rkyv(&sample(), 4096)?;
        // Deliberately misalign the input by slicing an offset
        // buffer: decode must not trust input alignment.
        let mut padded = vec![0u8; 1];
        padded.extend_from_slice(&bytes);
        let decoded = decode_validated_rkyv::<EmbeddingBatch>(&padded[1..], 4096)?;
        let validated = decoded.validate_with(|value| -> core::result::Result<_, &str> {
            if value.dims == 3 && value.vectors.len() == 3 {
                Ok(value)
            } else {
                Err("shape mismatch")
            }
        })?;
        assert_eq!(validated.get(), &sample());
        Ok(())
    }

    #[test]
    fn rejects_truncated_corrupted_and_oversized_input() -> Result<()> {
        let bytes = encode_rkyv(&sample(), 4096)?;

        // Truncated archive.
        assert!(decode_validated_rkyv::<EmbeddingBatch>(&bytes[..bytes.len() / 2], 4096).is_err());
        // Empty input.
        assert!(decode_validated_rkyv::<EmbeddingBatch>(&[], 4096).is_err());
        // Oversized relative to the caller's cap.
        let oversized = decode_validated_rkyv::<EmbeddingBatch>(&bytes, 4);
        assert!(oversized.is_err());
        if let Err(err) = oversized {
            assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        }
        // Random garbage of plausible length.
        let garbage = [0xA5u8; 64];
        assert!(decode_validated_rkyv::<EmbeddingBatch>(&garbage, 4096).is_err());
        // Encode-side cap.
        assert!(encode_rkyv(&sample(), 4).is_err());
        Ok(())
    }
}
