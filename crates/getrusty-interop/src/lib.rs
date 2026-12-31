//! # `getrusty-interop`
//!
//! Safe polyglot and cross-process data interchange for Rusty:
//!
//! - `#![forbid(unsafe_code)]`
//! - Size-bounded, CRC32-checksummed wire framing ([`framing`])
//!   returning [`getrusty_core::Untrusted`] envelopes. CRC32 detects
//!   accidental corruption; it is not authentication.
//! - Opt-in `rkyv` IPC (`rkyv-ipc` feature, pinned `>= 0.8.17` in
//!   `deny.toml`) with mandatory alignment handling and `bytecheck`
//!   validation before deserialization.
//! - Opt-in Apache Arrow IPC (`arrow` feature) for columnar and
//!   embedding interchange with Python/Polars/C++/Go/Java, with
//!   stream, batch, column, row, and cell quotas.
//!
//! Binding generators for specific languages (`PyO3`, `UniFFI`,
//! Diplomat, NAPI-RS, `cxx`) are deliberately not reimplemented
//! here; this crate provides the data plane they can sit on.

#![forbid(unsafe_code)]

#[cfg(feature = "arrow")]
pub mod arrow_bridge;
pub mod framing;
#[cfg(feature = "rkyv-ipc")]
pub mod rkyv_ipc;

pub use framing::{CodecId, DecodedFrame, FrameLimits, decode_frame, encode_frame};
