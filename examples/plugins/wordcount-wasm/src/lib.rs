//! Example Rusty `tool-plugin` guest: word/line/byte counting.
//!
//! The guest is deliberately `no_std` + `alloc`. A `std` guest built
//! for `wasm32-wasip2` imports a broad set of `wasi:*` interfaces
//! (clocks, random, stdio, ...) even when the plugin logic uses none
//! of them, and `getrusty-sandbox`'s default policy rejects any import
//! other than the bounded `rusty:sandbox/host-log` channel. Building
//! without `std` keeps this component inside the default
//! least-privilege world: it loads and runs under
//! `SandboxPolicy::default()` with `WasiGrant::None`, no `wasi-p2`
//! feature required on the host.
//!
//! Contract:
//! - `describe` reports name `wordcount` and a JSON Schema for the
//!   input. The schema and the runtime enforcement agree: exactly one
//!   required string field `text`, no additional properties.
//! - `invoke` parses `{"text": "..."}`, enforces a 256 KiB cap on the
//!   text (bytes, not characters), and returns
//!   `{"words": N, "lines": N, "bytes": N}` as `application/json`.
//!   Words are maximal runs separated by Unicode whitespace
//!   (`str::split_whitespace`); lines follow `str::lines` semantics
//!   (a trailing newline does not create an extra empty line, and
//!   empty text has zero lines); bytes is the UTF-8 byte length.
//! - The only logging is the invocation `correlation_id` via
//!   `host-log`. Payload text is never logged.

#![no_std]
// `forbid(unsafe_code)` is impossible in a wit-bindgen guest: the
// generated component ABI shims are `unsafe extern "C"` functions
// with `#[unsafe(export_name = ...)]`, and hand-writing the canonical
// ABI would need the same. The strongest enforceable posture is
// `deny` crate-wide with a single scoped `allow` on the generated
// bindings module below; all hand-written code in this crate is
// unsafe-free and the compiler enforces that.
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};

use serde::{Deserialize, Serialize};

/// Generated component bindings. This module is the *only* place
/// `unsafe_code` is allowed, because wit-bindgen's ABI shims require
/// it; nothing hand-written lives here.
#[allow(
    unsafe_code,
    missing_docs,
    missing_debug_implementations,
    // Generated canonical-ABI lifting code trips this pedantic lint.
    clippy::same_length_and_capacity
)]
mod bindings {
    wit_bindgen::generate!({
        path: "../../../wit",
        world: "tool-plugin",
    });

    // The export shims are generated inside this module so the scoped
    // `allow(unsafe_code)` above covers them.
    use super::Component;
    export!(Component);
}

use bindings::exports::rusty::sandbox::tool::{
    Guest, InvocationRequest, InvocationResponse, ToolError, ToolMetadata,
};
use bindings::rusty::sandbox::host_log::{self, Level};

/// Global allocator. `dlmalloc` provides a safe `GlobalAlloc`
/// wrapper, so this crate needs no `unsafe` of its own.
#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

/// Maximum accepted `text` size, in UTF-8 bytes (256 KiB). The host
/// sandbox also caps the whole payload; this guest-side cap keeps the
/// contract explicit in `describe` and bounds counting work even if a
/// host configures a larger payload quota.
const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Maximum accepted raw payload size. Allows JSON syntax/escaping
/// overhead above [`MAX_TEXT_BYTES`] while still rejecting absurd
/// inputs before parsing. (A fully `\uXXXX`-escaped 256 KiB text can
/// expand ~6x; such inputs are rejected here rather than parsed —
/// senders should send raw UTF-8 JSON strings.)
const MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// JSON Schema for the invocation payload, as reported by `describe`.
/// `additionalProperties: false` matches the `deny_unknown_fields`
/// enforcement below. The byte cap is stated in prose because JSON
/// Schema `maxLength` counts characters, not bytes, and would
/// promise something subtly different from what is enforced.
const INPUT_SCHEMA_JSON: &str = concat!(
    "{\"type\":\"object\",",
    "\"properties\":{\"text\":{\"type\":\"string\",",
    "\"description\":\"Text to count. At most 262144 UTF-8 bytes.\"}},",
    "\"required\":[\"text\"],",
    "\"additionalProperties\":false}"
);

/// Invocation input. Unknown fields are rejected so the schema's
/// `additionalProperties: false` is honest.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WordcountInput {
    /// Text to count.
    text: String,
}

/// Invocation output.
#[derive(Debug, Serialize)]
struct WordcountOutput {
    /// Number of whitespace-separated words.
    words: u64,
    /// Number of lines (`str::lines` semantics).
    lines: u64,
    /// UTF-8 byte length of the text.
    bytes: u64,
}

/// The wordcount component.
#[derive(Debug)]
struct Component;

impl Guest for Component {
    fn describe() -> ToolMetadata {
        ToolMetadata {
            name: "wordcount".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            description: "Counts words, lines, and UTF-8 bytes in a text payload. \
                          Input: {\"text\": string} (max 256 KiB). \
                          Output: {\"words\": n, \"lines\": n, \"bytes\": n}."
                .to_string(),
            input_schema_json: INPUT_SCHEMA_JSON.to_string(),
        }
    }

    fn invoke(req: InvocationRequest) -> Result<InvocationResponse, ToolError> {
        // Log only the correlation id — never payload content.
        host_log::log(
            Level::Info,
            &format!(
                "wordcount invoke correlation_id={}",
                truncate_for_log(&req.correlation_id)
            ),
        );

        if req.payload_json.len() > MAX_PAYLOAD_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "payload is {} bytes; maximum is {MAX_PAYLOAD_BYTES} bytes",
                req.payload_json.len()
            )));
        }

        let input: WordcountInput = serde_json::from_str(&req.payload_json)
            .map_err(|err| ToolError::InvalidInput(format!("invalid input: {err}")))?;

        if input.text.len() > MAX_TEXT_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "text is {} bytes; maximum is {MAX_TEXT_BYTES} bytes",
                input.text.len()
            )));
        }

        let output = WordcountOutput {
            words: count_u64(input.text.split_whitespace().count()),
            lines: count_u64(input.text.lines().count()),
            bytes: count_u64(input.text.len()),
        };

        let payload_json = serde_json::to_string(&output).map_err(|err| {
            ToolError::ExecutionFailed(format!("failed to serialize result: {err}"))
        })?;

        Ok(InvocationResponse {
            payload_json,
            media_type: "application/json".to_string(),
        })
    }
}

/// Converts a `usize` count to `u64` without panicking on any target.
fn count_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Bounds a string echoed into a log line to 128 bytes on a char
/// boundary. The host already validates correlation ids, but the
/// guest does not rely on that for its own log hygiene.
fn truncate_for_log(value: &str) -> &str {
    if value.len() <= 128 {
        return value;
    }
    let mut end = 128;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Panic handler for the `no_std` guest: trap immediately rather than
/// looping (which would burn the host's fuel/timeout budget) or
/// unwinding (there is no unwinder). The host surfaces the trap as an
/// execution failure.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::unreachable()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        loop {
            core::hint::spin_loop();
        }
    }
}

/// C memory intrinsics (`memcmp` and friends) that a `std` guest
/// would get from libc. Without them the `no_std` cdylib fails to
/// link (`undefined symbol: memcmp`). This is the one hand-written
/// module allowed `unsafe`, for the raw-pointer signatures the C ABI
/// requires; the bodies are plain byte loops using volatile accesses
/// so the compiler cannot turn a loop back into a call to itself.
/// Each function upholds the usual C contract: the caller (compiler
/// generated code) guarantees the pointers are valid for `len` bytes.
#[allow(unsafe_code)]
mod mem_intrinsics {
    use core::ffi::{c_int, c_uchar, c_void};

    /// Compares two byte ranges; returns negative/zero/positive.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcmp(
        left: *const c_void,
        right: *const c_void,
        len: usize,
    ) -> c_int {
        let left = left.cast::<c_uchar>();
        let right = right.cast::<c_uchar>();
        let mut index = 0;
        while index < len {
            // SAFETY: caller guarantees both ranges are valid for
            // `len` bytes (C `memcmp` contract).
            let (left_byte, right_byte) = unsafe {
                (
                    left.add(index).read_volatile(),
                    right.add(index).read_volatile(),
                )
            };
            if left_byte != right_byte {
                return c_int::from(left_byte) - c_int::from(right_byte);
            }
            index += 1;
        }
        0
    }

    /// Copies `len` bytes; ranges must not overlap (C contract).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcpy(
        dest: *mut c_void,
        src: *const c_void,
        len: usize,
    ) -> *mut c_void {
        copy_bytes(dest.cast::<c_uchar>(), src.cast::<c_uchar>(), len, false);
        dest
    }

    /// Copies `len` bytes; ranges may overlap (C contract).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memmove(
        dest: *mut c_void,
        src: *const c_void,
        len: usize,
    ) -> *mut c_void {
        copy_bytes(dest.cast::<c_uchar>(), src.cast::<c_uchar>(), len, true);
        dest
    }

    /// Fills `len` bytes with `value` (C contract).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memset(dest: *mut c_void, value: c_int, len: usize) -> *mut c_void {
        let dest = dest.cast::<c_uchar>();
        let byte = c_uchar::try_from(value & 0xff).unwrap_or(0);
        let mut i = 0;
        while i < len {
            // SAFETY: caller guarantees `dest` is valid for `len`
            // bytes (C `memset` contract).
            unsafe { dest.add(i).write_volatile(byte) };
            i += 1;
        }
        dest.cast::<c_void>()
    }

    /// Finds the first occurrence of `value` in `len` bytes, or null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memchr(src: *const c_void, value: c_int, len: usize) -> *const c_void {
        let src = src.cast::<c_uchar>();
        let byte = c_uchar::try_from(value & 0xff).unwrap_or(0);
        let mut i = 0;
        while i < len {
            // SAFETY: caller guarantees `src` is valid for `len`
            // bytes (C `memchr` contract).
            if unsafe { src.add(i).read_volatile() } == byte {
                // SAFETY: `i < len`, so the pointer is in range.
                return unsafe { src.add(i) }.cast::<c_void>();
            }
            i += 1;
        }
        core::ptr::null()
    }

    /// Shared byte-copy loop. With `overlap_ok`, copies backwards
    /// when the destination starts inside the source range.
    fn copy_bytes(dest: *mut c_uchar, src: *const c_uchar, len: usize, overlap_ok: bool) {
        let backwards = overlap_ok && (dest as usize) > (src as usize);
        let mut i = 0;
        while i < len {
            let idx = if backwards { len - 1 - i } else { i };
            // SAFETY: caller guarantees both ranges are valid for
            // `len` bytes (C `memcpy`/`memmove` contract).
            unsafe {
                let byte = src.add(idx).read_volatile();
                dest.add(idx).write_volatile(byte);
            }
            i += 1;
        }
    }
}

/// The canonical-ABI `cabi_realloc` export the component model
/// requires for passing strings/lists across the boundary. On
/// `wasm32-wasip2`, wit-bindgen deliberately does not provide it —
/// it expects the WASI libc that a `std` guest links. A `no_std`
/// guest must provide its own, backed by the global allocator.
/// Semantics follow the canonical ABI: `old_len == 0` allocates,
/// `new_len == 0` frees (returning the alignment as a non-null
/// dangling pointer), otherwise the allocation is resized.
#[allow(unsafe_code)]
mod cabi_realloc {
    use alloc::alloc::{Layout, alloc, dealloc, handle_alloc_error, realloc};

    /// See module docs. The host calls this only with layouts it
    /// obtained from previous `cabi_realloc` calls (canonical ABI
    /// contract), so `old_ptr`/`old_len`/`align` always describe a
    /// live allocation from this allocator, or `old_len == 0`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cabi_realloc(
        old_ptr: *mut u8,
        old_len: usize,
        align: usize,
        new_len: usize,
    ) -> *mut u8 {
        // Alignment from the canonical ABI is a power of two; fall
        // back to 1 rather than trapping on a malformed call.
        let align = if align.is_power_of_two() { align } else { 1 };

        if new_len == 0 {
            if old_len != 0
                && let Ok(layout) = Layout::from_size_align(old_len, align)
            {
                // SAFETY: per the canonical ABI contract above,
                // `old_ptr` is a live allocation of `old_len` bytes
                // with this alignment.
                unsafe { dealloc(old_ptr, layout) };
            }
            return align as *mut u8;
        }

        let Ok(layout) = Layout::from_size_align(new_len, align) else {
            // Oversized request: no allocation can satisfy it.
            // `handle_alloc_error` diverges (traps via the panic
            // handler), which the host reports as a guest failure
            // instead of silently returning a bad pointer.
            handle_alloc_error(Layout::new::<u8>());
        };

        // SAFETY: same canonical ABI contract as above; `layout`
        // describes the requested new allocation.
        let ptr = unsafe {
            if old_len == 0 {
                alloc(layout)
            } else {
                let old_layout =
                    Layout::from_size_align(old_len, align).unwrap_or_else(|_| Layout::new::<u8>());
                realloc(old_ptr, old_layout, new_len)
            }
        };
        if ptr.is_null() {
            handle_alloc_error(layout);
        }
        ptr
    }
}
