#![no_main]
#![forbid(unsafe_code)]

//! Fuzz bounded parsing of untrusted server-sent-event chunks.

use libfuzzer_sys::fuzz_target;
use getrusty_ai_cloud::http_guard::parse_sse_frame;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    if let Ok(event) = parse_sse_frame(data) {
        let _ = event.event.as_deref();
        let _ = event.data.len();
    }
});
