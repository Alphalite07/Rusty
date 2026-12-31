#![no_main]
#![forbid(unsafe_code)]

//! Fuzz hostile LLM structured-output extraction and capability
//! id parsing with arbitrary UTF-8.

use libfuzzer_sys::fuzz_target;
use getrusty_ai::extract_validated_json;
use getrusty_core::CapabilityId;
use getrusty_core::taint::untrusted_ai_output;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct FuzzModelReply {
    action: String,
    confidence: u8,
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = CapabilityId::parse(text);
        let untrusted = untrusted_ai_output("fuzzer", text.to_string());
        if let Ok(validated) = extract_validated_json::<FuzzModelReply>(untrusted) {
            // Touch the fields so the struct is not dead code and
            // the validated value is observably consumed.
            let reply = validated.get();
            assert!(reply.action.len() <= text.len());
            let _ = reply.confidence;
        }
    }
});
