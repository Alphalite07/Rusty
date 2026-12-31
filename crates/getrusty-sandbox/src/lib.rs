//! # `getrusty-sandbox`
//!
//! Defense-in-depth WebAssembly sandbox for untrusted plugins and AI
//! agent tools, built on **Wasmtime 48 LTS**.
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]` in this crate. (Wasmtime itself contains
//!   `unsafe` internally; the guarantee is about Rusty's own code.)
//! - Zero ambient authority by default: the `tool-plugin` WIT world
//!   (see `wit/rusty-plugin.wit` in the workspace) imports only a
//!   bounded host-log channel. A component declaring any other import
//!   — filesystem, sockets, HTTP, environment, clocks, random — is
//!   rejected at load time, before any guest code runs.
//! - Hard resource quotas per invocation: linear memory cap, table
//!   cap, deterministic CPU fuel cap, epoch-based wall-clock timeout,
//!   host log flood cap, and input/output/metadata payload caps.
//! - A fresh `Store` per execution, so no guest state survives between
//!   invocations.
//! - All guest outputs are returned as [`getrusty_core::Untrusted`]
//!   values; guest-reported metadata, error messages, and log lines
//!   are treated as untrusted text and size-bounded before they reach
//!   the host.
//!
//! The optional `wasi-p2` feature enables
//! `WasiGrant::MinimalNullContext` on [`policy::WasiGrant`]: WASI
//! Preview 2 with no environment, arguments, preopened directories,
//! or network access.
//! Host clocks and the host RNG remain reachable under that grant, so
//! it is a deliberate, documented widening of the default surface —
//! never the default.
//!
//! Create one [`SandboxEngine`] per process and share it; each engine
//! owns a background epoch-ticker thread that is stopped and joined
//! when the last engine handle is dropped.

#![forbid(unsafe_code)]

pub mod core_guard;
pub mod policy;
pub mod runtime;

pub use core_guard::{CoreExecutionReport, CoreModuleSandbox};
pub use policy::{SandboxPolicy, WasiGrant};
pub use runtime::{
    CapturedLogEntry, CompiledToolPlugin, LogLevel, SandboxEngine, ToolExecutionReport,
    ToolMetadata, ToolPayload,
};
