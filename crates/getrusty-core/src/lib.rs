//! # `getrusty-core`
//!
//! Tier-0 foundational layer for Rusty: the small, dependency-light crate
//! every other Rusty crate is allowed to depend on.
//!
//! Design invariants:
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Zero coupling to any async runtime (`tokio`, `smol`, `compio`, etc.).
//! - Zero ambient I/O, network calls, or global mutable state.
//! - Explicit capability discovery and deterministic fallback negotiation.
//! - Type-level isolation for secrets ([`secret::SecretString`]) and
//!   untrusted external/AI/plugin payloads ([`taint::Untrusted`]).
//! - `no_std` + `alloc` compatible with default features disabled; the
//!   `std` feature only adds the `lifecycle` shutdown primitives and
//!   `std::error::Error` source chaining.
//!
//! # Example
//!
//! ```
//! use getrusty_core::{
//!     CapabilityDescriptor, CapabilityId, CapabilityNegotiator, CapabilitySet,
//!     Requirement, SecretString,
//! };
//!
//! fn main() -> getrusty_core::Result<()> {
//!     let streaming = CapabilityId::parse("ai.inference.streaming")?;
//!
//!     let mut local = CapabilitySet::new();
//!     local.insert(CapabilityDescriptor::available(streaming.clone()));
//!
//!     let plan = CapabilityNegotiator::plan(
//!         vec![("local".to_owned(), local, ())],
//!         &[Requirement::Required {
//!             id: streaming,
//!             allow_degraded: false,
//!         }],
//!     )?;
//!     assert_eq!(
//!         plan.primary().map(|c| c.provider_name.as_str()),
//!         Some("local")
//!     );
//!
//!     // Secrets never print their contents.
//!     let secret = SecretString::new("sk-example");
//!     assert_eq!(format!("{secret}"), "[REDACTED]");
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(test)]
use serde_json as _;

pub mod capability;
pub mod error;
#[cfg(feature = "std")]
pub mod lifecycle;
pub mod secret;
pub mod taint;

pub use capability::{
    CapabilityDescriptor, CapabilityId, CapabilityNegotiator, CapabilitySet, CapabilityStatus,
    NegotiationPlan, RejectionReason, Requirement, SelectedCandidate,
};
pub use error::{ErrorKind, Result, Retryability, RustyError};
#[cfg(feature = "std")]
pub use lifecycle::{ShutdownController, ShutdownFuture, ShutdownToken};
pub use secret::{SecretBytes, SecretString};
pub use taint::{
    TaintSource, Untrusted, Validated, untrusted_ai_output, validate_safe_relative_path,
};
