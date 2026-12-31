#![no_main]
#![forbid(unsafe_code)]

//! Fuzz the interop frame decoder: arbitrary bytes must never
//! panic, and anything that decodes must re-encode cleanly.

use libfuzzer_sys::fuzz_target;
use getrusty_interop::{FrameLimits, decode_frame, encode_frame};

fuzz_target!(|data: &[u8]| {
    let limits = FrameLimits {
        max_payload_bytes: 64 * 1024,
    };
    if let Ok(untrusted) = decode_frame(data, "fuzzer", limits) {
        let frame = untrusted.into_unvalidated_for_audit("fuzz round-trip invariant check");
        let reencoded = encode_frame(frame.codec, &frame.payload, limits);
        assert!(reencoded.is_ok(), "decoded frame must re-encode");
        if let Ok(bytes) = reencoded {
            assert_eq!(bytes.len(), data.len(), "re-encoded frame length drifted");
        }
    }
});
