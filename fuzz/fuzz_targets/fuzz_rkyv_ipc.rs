#![no_main]
#![forbid(unsafe_code)]

//! Fuzz validated rkyv IPC decoding: untrusted archives must be
//! rejected by bytecheck, never cause UB or panics.

use libfuzzer_sys::fuzz_target;
use rkyv::{Archive, Deserialize, Serialize};
use getrusty_interop::rkyv_ipc::decode_validated_rkyv;

#[derive(Archive, Serialize, Deserialize, Debug)]
struct FuzzEnvelope {
    id: u64,
    tags: Vec<String>,
    payload: Vec<u8>,
}

fuzz_target!(|data: &[u8]| {
    let _ = decode_validated_rkyv::<FuzzEnvelope>(data, 64 * 1024);
});
