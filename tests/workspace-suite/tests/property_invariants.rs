//! Property-based invariant verification across core parsing,
//! taint/secret redaction, binary framing integrity, and latency
//! histograms.

#![forbid(unsafe_code)]

use getrusty_core::taint::{untrusted_ai_output, validate_safe_relative_path};
use getrusty_core::{CapabilityId, SecretString};
use getrusty_interop::{CodecId, FrameLimits, decode_frame, encode_frame};
use getrusty_perf::LatencyHistogram;
use proptest::prelude::*;

proptest! {
    // 128 cases per property keeps the workspace test run fast
    // while still exploring the input space; CI's hardening
    // workflow can raise PROPTEST_CASES for deeper runs.
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn capability_id_parser_never_panics_and_enforces_format_invariants(raw in ".*") {
        if let Ok(parsed) = CapabilityId::parse(&raw) {
            prop_assert!(parsed.as_str().len() <= 128);
            prop_assert!(parsed.as_str().contains('.'));
            prop_assert_eq!(parsed.as_str(), raw.as_str());
            let charset_ok = parsed.as_str().bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
            });
            prop_assert!(charset_ok);
            // No segment may start or end with '_' or '-'.
            for segment in parsed.as_str().split('.') {
                prop_assert!(!segment.is_empty());
                prop_assert!(segment.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
                prop_assert!(segment.bytes().last().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
            }
        }
    }

    #[test]
    fn safe_relative_path_validator_never_permits_traversal_or_roots(raw in ".*") {
        if let Ok(clean) = validate_safe_relative_path(raw) {
            prop_assert!(!clean.is_empty());
            prop_assert!(!clean.contains('\0'));
            prop_assert!(!clean.starts_with('/'));
            prop_assert!(!clean.contains('\\'));
            prop_assert!(!clean.contains(':'));
            for segment in clean.split('/') {
                prop_assert!(!segment.is_empty());
                prop_assert_ne!(segment, "..");
                prop_assert_ne!(segment, ".");
                prop_assert!(!segment.starts_with(' '));
                prop_assert!(!segment.ends_with([' ', '.']));
            }
        }
    }

    #[test]
    fn secret_and_untrusted_debug_never_leak_payload(
        payload in "[a-zA-Z0-9]{16,64}",
    ) {
        let secret = SecretString::new(payload.clone());
        let secret_debug = format!("{secret:?}");
        let secret_display = format!("{secret}");
        prop_assert!(!secret_debug.contains(&payload));
        prop_assert!(!secret_display.contains(&payload));
        let untrusted = untrusted_ai_output("prop-test", payload.clone());
        let untrusted_debug = format!("{untrusted:?}");
        prop_assert!(!untrusted_debug.contains(&payload));
    }

    #[test]
    fn interop_frame_roundtrips(payload in prop::collection::vec(any::<u8>(), 0..4096)) {
        let limits = FrameLimits { max_payload_bytes: 8192 };
        let wire = encode_frame(CodecId::Json, &payload, limits)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(wire.len(), 16 + payload.len());

        let decoded = decode_frame(&wire, "prop-test", limits)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let extracted = decoded
            .validate_with(|f| -> core::result::Result<Vec<u8>, &str> { Ok(f.payload) })
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(extracted.get(), &payload);
    }

    #[test]
    fn interop_frame_detects_any_single_bit_payload_flip(
        payload in prop::collection::vec(any::<u8>(), 1..4096),
        flip_idx_seed in any::<usize>(),
        bit_pos in 0u8..8u8,
    ) {
        let limits = FrameLimits { max_payload_bytes: 8192 };
        let mut wire = encode_frame(CodecId::Json, &payload, limits)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Flip exactly one bit inside the payload region (the
        // 16-byte header is untouched, so only the CRC can catch it).
        let target_offset = 16 + (flip_idx_seed % payload.len());
        wire[target_offset] ^= 1u8 << bit_pos;

        prop_assert!(decode_frame(&wire, "prop-test", limits).is_err());
    }

    #[test]
    fn interop_frame_detects_magic_version_and_crc_header_flips(
        payload in prop::collection::vec(any::<u8>(), 0..256),
        // Magic (0..4), version (4..6), and CRC (12..16) bytes.
        // Codec/length bytes are excluded deliberately: flipping a
        // codec bit can yield another *valid* codec, which CRC32
        // (corruption detection, not authentication) cannot and
        // does not claim to catch.
        header_idx in prop::sample::select(vec![0usize, 1, 2, 3, 4, 5, 12, 13, 14, 15]),
        bit_pos in 0u8..8u8,
    ) {
        let limits = FrameLimits { max_payload_bytes: 8192 };
        let mut wire = encode_frame(CodecId::Json, &payload, limits)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        wire[header_idx] ^= 1u8 << bit_pos;
        prop_assert!(decode_frame(&wire, "prop-test", limits).is_err());
    }

    #[test]
    fn latency_histogram_percentiles_are_always_monotonic(
        samples in prop::collection::vec(any::<u64>(), 1..500),
    ) {
        let mut hist = LatencyHistogram::new();
        for &s in &samples {
            hist.record_nanos(s);
        }
        let summary = hist
            .summarize()
            .ok_or_else(|| TestCaseError::fail("non-empty histogram must summarize"))?;
        prop_assert_eq!(summary.count, samples.len() as u64);
        prop_assert_eq!(summary.min_ns, *samples.iter().min().unwrap_or(&0));
        prop_assert_eq!(summary.max_ns, *samples.iter().max().unwrap_or(&0));
        prop_assert!(summary.min_ns <= summary.p50_ns);
        prop_assert!(summary.p50_ns <= summary.p95_ns);
        prop_assert!(summary.p95_ns <= summary.p99_ns);
        // Percentiles are bucket upper-bound estimates, capped at
        // the observed maximum — never above it.
        prop_assert!(summary.p99_ns <= summary.max_ns);
    }
}
