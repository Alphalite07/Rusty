//! # `getrusty-ai-local`
//!
//! Local-inference support for Rusty: host hardware capability
//! probing, hash-pinned verified model storage, and an optional
//! in-process inference adapter.
//!
//! - [`hardware`] probes CPU SIMD features and GPU accelerators and
//!   advertises them as [`getrusty_core::CapabilitySet`] entries.
//!   Accelerator detection is heuristic (device nodes, driver
//!   libraries, environment visibility) and is advertised as
//!   *degraded* — detected, not probed — never as guaranteed usable.
//! - [`model_store`] verifies model artifacts inside a root directory
//!   against a pinned SHA-256 and a per-format header sanity check,
//!   with symlink containment and streaming hashing. The hash pin is
//!   the integrity mechanism; header checks (especially the minimal
//!   ONNX protobuf-prefix check) are not a substitute for it.
//! - `mistralrs_adapter` (feature `mistralrs`, off by default)
//!   implements the `getrusty_ai::AiProvider` trait over an in-process
//!   mistral.rs model. The feature pulls a large inference-engine
//!   dependency tree (candle, tokenizers, and friends) with long
//!   build times; default consumers pay none of that cost. Model
//!   *loading* (which files, which device, which quantisation) is the
//!   caller's responsibility — pair it with [`model_store`]
//!   verification before handing paths to the engine.
//!
//! Design invariants, shared with the rest of Rusty:
//! - `#![forbid(unsafe_code)]` across the entire crate. Probes that
//!   would require FFI (for example loading `nvcuda.dll` to query
//!   CUDA) are therefore heuristics, and are documented as such.
//! - Model-generated text is only ever returned inside
//!   [`getrusty_core::Untrusted`].
//! - Error messages never contain absolute filesystem paths, prompts,
//!   or secrets.
//!
//! # Example
//!
//! ```
//! use getrusty_ai_local::HardwareProfile;
//!
//! let profile = HardwareProfile::detect();
//! assert!(profile.logical_cpus >= 1);
//! let capabilities = profile.advertise_capabilities();
//! assert!(!capabilities.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod hardware;
#[cfg(feature = "mistralrs")]
pub mod mistralrs_adapter;
pub mod model_store;

pub use hardware::{AcceleratorKind, HardwareProfile};
#[cfg(feature = "mistralrs")]
pub use mistralrs_adapter::MistralRsProvider;
pub use model_store::{
    MAX_SAFETENSORS_HEADER_BYTES, ModelFormat, VerifiedArtifact, VerifiedModelStore,
};
