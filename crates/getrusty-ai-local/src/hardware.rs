//! Host hardware capability probing.
//!
//! Detection is deliberately conservative and honest about its limits:
//!
//! - CPU SIMD features are reported only where they can be established
//!   soundly (runtime feature detection on `x86`/`x86_64`; the compile-time
//!   baseline on `AArch64`). Architectures without a sound probe report
//!   no SIMD features rather than guessing.
//! - GPU/accelerator presence is a *heuristic*: device-node or driver
//!   library presence plus environment-visibility rules. No GPU context
//!   is created and no driver is initialised, so a detected accelerator
//!   is not proof that inference on it will succeed (the driver may be
//!   broken, the device may be out of memory, userspace libraries may
//!   be missing, and so on). For that reason
//!   [`HardwareProfile::advertise_capabilities`] advertises accelerators
//!   as [`CapabilityStatus::Degraded`] ("detected, not probed"), never
//!   as fully [`CapabilityStatus::Available`]. Callers that require a
//!   working GPU must still handle engine initialisation failure.
//!
//! [`CapabilityStatus::Degraded`]: getrusty_core::CapabilityStatus::Degraded
//! [`CapabilityStatus::Available`]: getrusty_core::CapabilityStatus::Available

use std::collections::BTreeSet;

use getrusty_core::{CapabilityDescriptor, CapabilityId, CapabilitySet};
use serde::{Deserialize, Serialize};

/// GPU / accelerator families this crate knows how to detect.
///
/// Detection is heuristic; see the [module documentation](self) for
/// exactly what presence does and does not prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AcceleratorKind {
    /// Apple Metal (macOS). Detected on every macOS host, Intel or
    /// Apple Silicon; see [`HardwareProfile::detect`].
    Metal,
    /// NVIDIA CUDA. Detected from NVIDIA device nodes (Linux) or the
    /// driver library (Windows), subject to `CUDA_VISIBLE_DEVICES`.
    Cuda,
    /// AMD `ROCm`. Detected from the `/dev/kfd` compute node (Linux),
    /// subject to `ROCR_VISIBLE_DEVICES` / `HIP_VISIBLE_DEVICES`.
    Rocm,
}

impl AcceleratorKind {
    /// Stable lowercase name (`"metal"`, `"cuda"`, or `"rocm"`),
    /// matching the serde representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Metal => "metal",
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
        }
    }

    /// Namespaced capability identifier advertising this accelerator,
    /// for example `hw.gpu.cuda`.
    #[must_use]
    pub const fn capability_id(self) -> &'static str {
        match self {
            Self::Metal => "hw.gpu.metal",
            Self::Cuda => "hw.gpu.cuda",
            Self::Rocm => "hw.gpu.rocm",
        }
    }
}

impl core::fmt::Display for AcceleratorKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Snapshot of the host hardware relevant to local inference.
///
/// Constructed by [`HardwareProfile::detect`] or manually (for example
/// in tests or when a host application has better information than the
/// built-in heuristics). Manual construction is trusted as-is:
/// [`HardwareProfile::advertise_capabilities`] sanitises SIMD feature
/// names into valid capability identifiers and silently drops names
/// that cannot be represented, but it does not second-guess the
/// profile's claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfile {
    /// Operating system name, as in [`std::env::consts::OS`]
    /// (for example `"linux"`, `"macos"`, `"windows"`).
    pub os: String,
    /// CPU architecture, as in [`std::env::consts::ARCH`]
    /// (for example `"x86_64"`, `"aarch64"`).
    pub arch: String,
    /// Number of logical CPUs available to this process. Detection
    /// reports at least 1; a manually constructed profile may report 0.
    pub logical_cpus: usize,
    /// SIMD instruction-set features established for this host, using
    /// lowercase vendor names (for example `"avx2"`, `"sse4.1"`,
    /// `"neon"`). Empty when no sound probe exists for the
    /// architecture; empty therefore means "unknown", not "none".
    pub simd_features: Vec<String>,
    /// Accelerators detected heuristically. Presence is not proof of
    /// usability; see the [module documentation](self).
    pub accelerators: Vec<AcceleratorKind>,
}

impl HardwareProfile {
    /// Probes the current host.
    ///
    /// - `os` / `arch` come from [`std::env::consts`]; `logical_cpus`
    ///   from [`std::thread::available_parallelism`] (falling back to 1
    ///   if the platform cannot report it).
    /// - SIMD: on `x86`/`x86_64`, runtime detection via
    ///   `std::is_x86_feature_detected!`. On `AArch64`, `"neon"` is
    ///   reported only when the binary was compiled with the NEON
    ///   target feature enabled (the baseline on all mainstream
    ///   `AArch64` Rust targets: Linux, macOS, Windows, Android), so the
    ///   claim is true by construction for any CPU that can run this
    ///   binary; `AArch64` features beyond that baseline are not probed.
    ///   All other architectures report no SIMD features.
    /// - Metal: claimed on macOS on any architecture. Intel Macs ship
    ///   Metal-capable GPUs just as Apple Silicon does, so restricting
    ///   to `AArch64` would under-report; conversely a virtualised macOS
    ///   guest may expose no usable GPU, which is why the capability
    ///   is advertised as degraded rather than available. iOS/tvOS are
    ///   not claimed (conservative; local-inference hosts are desktop
    ///   and server systems).
    /// - CUDA (Linux): requires both the `/dev/nvidiactl` control node
    ///   *and* at least one per-GPU `/dev/nvidia<N>` node, each a
    ///   character device. The control node alone can exist when the
    ///   driver is installed but no GPU is present, so it is not
    ///   sufficient evidence. CUDA (Windows): presence of
    ///   `nvcuda.dll` under `%SystemRoot%\System32`. This is the
    ///   weakest probe in this module — the DLL can be present without
    ///   a usable GPU — and is one reason GPU capabilities are
    ///   advertised as degraded. Loading the DLL to probe properly
    ///   would require FFI, which this crate forbids (`unsafe_code`
    ///   is forbidden workspace-wide).
    /// - `ROCm` (Linux only): presence of the `/dev/kfd` character
    ///   device, which exists only when the amdgpu/KFD driver has a
    ///   compute-capable device. It does not prove the `ROCm` userspace
    ///   stack is installed.
    /// - Environment visibility is honoured before claiming CUDA or
    ///   `ROCm`: `CUDA_VISIBLE_DEVICES` (and the container-runtime
    ///   `NVIDIA_VISIBLE_DEVICES=none|void`) for CUDA, and
    ///   `ROCR_VISIBLE_DEVICES` / `HIP_VISIBLE_DEVICES` for `ROCm`. An
    ///   empty value or `-1` hides all devices; a list of indices or
    ///   GPU UUIDs restricts visibility but still counts as "some
    ///   device visible"; unrecognised values are treated
    ///   conservatively as hiding devices, since no visible device can
    ///   be confirmed from them. If either `ROCm` variable hides devices,
    ///   `ROCm` is not claimed.
    #[must_use]
    pub fn detect() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            logical_cpus: std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            simd_features: detect_simd_features(),
            accelerators: detect_accelerators(),
        }
    }

    /// Returns `true` if at least one accelerator was detected.
    ///
    /// Detection is heuristic and does not guarantee the accelerator
    /// is usable; see the [module documentation](self).
    #[must_use]
    pub fn has_gpu(&self) -> bool {
        !self.accelerators.is_empty()
    }

    /// Advertises this profile as a [`CapabilitySet`]:
    ///
    /// - `hw.cpu.compute` ([`Available`]) with `os`, `arch`, and
    ///   `logical_cpus` attributes.
    /// - `hw.simd.<feature>` ([`Available`]) per SIMD feature, with
    ///   the feature name sanitised into a valid capability segment
    ///   (`sse4.1` becomes `hw.simd.sse4_1`). Names that cannot be
    ///   sanitised into a valid identifier are dropped.
    /// - `hw.gpu.<kind>` ([`Degraded`], reason recorded) per detected
    ///   accelerator, with `detection=heuristic` and `probed=false`
    ///   attributes, because presence was inferred, not probed.
    ///
    /// [`Available`]: getrusty_core::CapabilityStatus::Available
    /// [`Degraded`]: getrusty_core::CapabilityStatus::Degraded
    #[must_use]
    pub fn advertise_capabilities(&self) -> CapabilitySet {
        let mut set = CapabilitySet::new();

        if let Ok(id) = CapabilityId::parse("hw.cpu.compute") {
            set.insert(
                CapabilityDescriptor::available(id)
                    .with_attr("os", self.os.clone())
                    .with_attr("arch", self.arch.clone())
                    .with_attr("logical_cpus", self.logical_cpus.to_string()),
            );
        }

        let mut seen_simd = BTreeSet::new();
        for feature in &self.simd_features {
            let Some(segment) = sanitize_capability_segment(feature) else {
                continue;
            };
            if !seen_simd.insert(segment.clone()) {
                continue;
            }
            if let Ok(id) = CapabilityId::parse(format!("hw.simd.{segment}")) {
                set.insert(
                    CapabilityDescriptor::available(id).with_attr("feature", feature.clone()),
                );
            }
        }

        let mut seen_accelerators = BTreeSet::new();
        for accelerator in &self.accelerators {
            if !seen_accelerators.insert(*accelerator) {
                continue;
            }
            if let Ok(id) = CapabilityId::parse(accelerator.capability_id()) {
                set.insert(
                    CapabilityDescriptor::degraded(
                        id,
                        "accelerator detected heuristically; usability not probed",
                    )
                    .with_attr("detection", "heuristic")
                    .with_attr("probed", "false"),
                );
            }
        }

        set
    }
}

/// Sanitises a free-form feature name into a single valid capability
/// identifier segment: lowercase ASCII letters/digits are kept, every
/// other character becomes `_`, leading/trailing underscores are
/// trimmed, and the result must start and end with a letter or digit.
/// Returns `None` when nothing usable remains.
fn sanitize_capability_segment(raw: &str) -> Option<String> {
    let mut segment = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            segment.push(ch);
        } else if ch.is_ascii_uppercase() {
            segment.push(ch.to_ascii_lowercase());
        } else {
            segment.push('_');
        }
    }
    let trimmed = segment.trim_matches('_');
    if trimmed.is_empty() {
        return None;
    }
    // After trimming, the first/last characters are alphanumeric by
    // construction; interior underscores are valid in a segment.
    Some(trimmed.to_string())
}

/// Runtime/compile-time SIMD detection. See [`HardwareProfile::detect`]
/// for the per-architecture policy.
fn detect_simd_features() -> Vec<String> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        // `is_x86_feature_detected!` pattern-matches on string
        // literals, so each probe is written out explicitly.
        let mut features = Vec::new();
        if std::is_x86_feature_detected!("sse") {
            features.push("sse".to_string());
        }
        if std::is_x86_feature_detected!("sse2") {
            features.push("sse2".to_string());
        }
        if std::is_x86_feature_detected!("sse3") {
            features.push("sse3".to_string());
        }
        if std::is_x86_feature_detected!("ssse3") {
            features.push("ssse3".to_string());
        }
        if std::is_x86_feature_detected!("sse4.1") {
            features.push("sse4.1".to_string());
        }
        if std::is_x86_feature_detected!("sse4.2") {
            features.push("sse4.2".to_string());
        }
        if std::is_x86_feature_detected!("popcnt") {
            features.push("popcnt".to_string());
        }
        if std::is_x86_feature_detected!("avx") {
            features.push("avx".to_string());
        }
        if std::is_x86_feature_detected!("avx2") {
            features.push("avx2".to_string());
        }
        if std::is_x86_feature_detected!("bmi1") {
            features.push("bmi1".to_string());
        }
        if std::is_x86_feature_detected!("bmi2") {
            features.push("bmi2".to_string());
        }
        if std::is_x86_feature_detected!("fma") {
            features.push("fma".to_string());
        }
        if std::is_x86_feature_detected!("avx512f") {
            features.push("avx512f".to_string());
        }
        if std::is_x86_feature_detected!("avx512bw") {
            features.push("avx512bw".to_string());
        }
        if std::is_x86_feature_detected!("avx512vl") {
            features.push("avx512vl".to_string());
        }
        features
    }
    #[cfg(target_arch = "aarch64")]
    {
        // NEON (AdvSIMD) is part of the ARMv8-A baseline, but not every
        // conceivable AArch64 target enables it (soft-float and some
        // bare-metal targets do not). Claiming it from the compile-time
        // target feature is sound: any CPU running this binary must
        // support the features the binary was compiled to assume.
        #[cfg(target_feature = "neon")]
        {
            vec!["neon".to_string()]
        }
        #[cfg(not(target_feature = "neon"))]
        {
            Vec::new()
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Vec::new()
    }
}

/// How an accelerator-visibility environment variable
/// (`CUDA_VISIBLE_DEVICES` and friends) constrains device visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visibility {
    /// Variable unset: no restriction expressed.
    Unset,
    /// Devices explicitly hidden (empty, `-1`, `none`/`void` where
    /// applicable, or a value from which no visible device can be
    /// confirmed).
    Hidden,
    /// A non-empty list of device indices/UUIDs: at least one device
    /// is nominally visible (it may still not exist physically).
    Restricted,
}

impl Visibility {
    /// Whether this visibility setting permits claiming an accelerator
    /// that hardware probing found.
    const fn permits_claim(self) -> bool {
        matches!(self, Self::Unset | Self::Restricted)
    }
}

/// Parses a `*_VISIBLE_DEVICES` value (CUDA/ROCR/HIP share the same
/// grammar): unset means unrestricted; empty or `-1` hides all
/// devices; otherwise a comma-separated list whose entries must each
/// be a non-negative device index or a GPU UUID (`GPU-…` / `MIG-…`)
/// for any device to count as visible. Anything else (including
/// negative indices other than the whole-value `-1`, empty list
/// entries, or free-form strings) is treated as hiding devices,
/// because no visible device can be confirmed from it.
fn parse_visible_devices(value: Option<&str>) -> Visibility {
    let Some(raw) = value else {
        return Visibility::Unset;
    };
    let raw = raw.trim();
    if raw.is_empty() || raw == "-1" {
        return Visibility::Hidden;
    }
    let mut any = false;
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Visibility::Hidden;
        }
        let is_index = entry.bytes().all(|b| b.is_ascii_digit());
        let is_uuid = (entry.starts_with("GPU-") || entry.starts_with("MIG-"))
            && entry.len() > 4
            && entry[4..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'/');
        if !is_index && !is_uuid {
            return Visibility::Hidden;
        }
        any = true;
    }
    if any {
        Visibility::Restricted
    } else {
        Visibility::Hidden
    }
}

/// Parses `NVIDIA_VISIBLE_DEVICES`, the container-runtime variable.
/// Only the documented device-hiding values `none` and `void` are
/// treated as hiding; anything else (including unset) imposes no
/// additional restriction here, because the runtime enforces the rest
/// by which device nodes it injects, and node presence is probed
/// directly.
fn parse_nvidia_visible_devices(value: Option<&str>) -> Visibility {
    match value {
        None => Visibility::Unset,
        Some(raw) if matches!(raw.trim(), "none" | "void") => Visibility::Hidden,
        Some(_) => Visibility::Restricted,
    }
}

/// Raw hardware-probe results, before environment-visibility rules are
/// applied. Split out so the decision logic is a pure function.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AcceleratorProbes {
    /// Running on macOS (Metal claimed for any Mac architecture).
    metal_os: bool,
    /// NVIDIA device evidence found (device nodes or driver library).
    cuda_device: bool,
    /// AMD KFD compute node found.
    rocm_device: bool,
}

/// Pure decision function combining probe results with environment
/// visibility. Metal has no visibility variable and is claimed
/// whenever the OS probe matches.
fn resolve_accelerators(
    probes: AcceleratorProbes,
    cuda_visible: Option<&str>,
    nvidia_visible: Option<&str>,
    rocr_visible: Option<&str>,
    hip_visible: Option<&str>,
) -> Vec<AcceleratorKind> {
    let mut accelerators = Vec::new();
    if probes.metal_os {
        accelerators.push(AcceleratorKind::Metal);
    }
    if probes.cuda_device
        && parse_visible_devices(cuda_visible).permits_claim()
        && parse_nvidia_visible_devices(nvidia_visible).permits_claim()
    {
        accelerators.push(AcceleratorKind::Cuda);
    }
    // Both ROCm variables must permit the claim: HIP is layered on
    // ROCR, so a hiding value in either hides the device in practice.
    if probes.rocm_device
        && parse_visible_devices(rocr_visible).permits_claim()
        && parse_visible_devices(hip_visible).permits_claim()
    {
        accelerators.push(AcceleratorKind::Rocm);
    }
    accelerators
}

/// Reads an environment variable as UTF-8, treating non-UTF-8 values
/// as absent. A non-UTF-8 visibility value cannot name a device index
/// or UUID, but `std::env::var` conflates it with "unset"; the
/// conservative reading would be "hidden". Visibility values are
/// ASCII by specification, so this only matters for a deliberately
/// corrupted environment, where either reading is defensible; absent
/// is chosen and documented here.
fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Probes the host for accelerators and applies visibility rules.
fn detect_accelerators() -> Vec<AcceleratorKind> {
    let probes = AcceleratorProbes {
        metal_os: cfg!(target_os = "macos"),
        cuda_device: probe_cuda_device(),
        rocm_device: probe_rocm_device(),
    };
    resolve_accelerators(
        probes,
        env_var("CUDA_VISIBLE_DEVICES").as_deref(),
        env_var("NVIDIA_VISIBLE_DEVICES").as_deref(),
        env_var("ROCR_VISIBLE_DEVICES").as_deref(),
        env_var("HIP_VISIBLE_DEVICES").as_deref(),
    )
}

/// Returns `true` if `path` exists and is a character device (Unix).
/// A planted regular file at a device-node path must not count as GPU
/// evidence.
#[cfg(target_os = "linux")]
fn is_char_device(path: &std::path::Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_char_device())
}

/// Linux CUDA probe: control node plus at least one per-GPU node.
#[cfg(target_os = "linux")]
fn probe_cuda_device() -> bool {
    if !is_char_device(std::path::Path::new("/dev/nvidiactl")) {
        return false;
    }
    let Ok(entries) = std::fs::read_dir("/dev") else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        // Per-GPU nodes are /dev/nvidia<N>; this excludes nvidiactl,
        // nvidia-uvm, nvidia-modeset, and similar non-GPU nodes.
        let Some(suffix) = name.strip_prefix("nvidia") else {
            return false;
        };
        !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && is_char_device(&entry.path())
    })
}

/// Windows CUDA probe: driver library presence. Weak evidence (the DLL
/// can exist without a usable GPU); see [`HardwareProfile::detect`].
#[cfg(target_os = "windows")]
fn probe_cuda_device() -> bool {
    windows_cuda_dll_candidates(env_var("SystemRoot").as_deref())
        .iter()
        .any(|candidate| std::path::Path::new(candidate).is_file())
}

/// Candidate locations of `nvcuda.dll`, derived from `%SystemRoot%`
/// with the conventional fallback. Pure so it can be unit-tested on
/// any platform; only used by the Windows probe.
#[cfg(any(target_os = "windows", test))]
fn windows_cuda_dll_candidates(system_root: Option<&str>) -> Vec<String> {
    let root = system_root
        .map(str::trim)
        .filter(|root| !root.is_empty())
        .unwrap_or(r"C:\Windows");
    vec![format!(r"{root}\System32\nvcuda.dll")]
}

/// No CUDA probe exists for other operating systems; claiming nothing
/// is the honest answer.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn probe_cuda_device() -> bool {
    false
}

/// Linux `ROCm` probe: the KFD compute node.
#[cfg(target_os = "linux")]
fn probe_rocm_device() -> bool {
    is_char_device(std::path::Path::new("/dev/kfd"))
}

/// `ROCm` is not claimed off Linux.
#[cfg(not(target_os = "linux"))]
fn probe_rocm_device() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_core::CapabilityStatus;

    fn profile(simd: Vec<String>, accelerators: Vec<AcceleratorKind>) -> HardwareProfile {
        HardwareProfile {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            logical_cpus: 8,
            simd_features: simd,
            accelerators,
        }
    }

    #[test]
    fn accelerator_names_and_capability_ids_are_stable() -> getrusty_core::Result<()> {
        for (kind, name, cap) in [
            (AcceleratorKind::Metal, "metal", "hw.gpu.metal"),
            (AcceleratorKind::Cuda, "cuda", "hw.gpu.cuda"),
            (AcceleratorKind::Rocm, "rocm", "hw.gpu.rocm"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
            assert_eq!(kind.capability_id(), cap);
            // Every advertised identifier must actually parse.
            CapabilityId::parse(cap)?;
            assert_eq!(
                serde_json::to_string(&kind).map_err(|err| getrusty_core::RustyError::new(
                    getrusty_core::ErrorKind::Internal,
                    err.to_string()
                ))?,
                format!("\"{name}\"")
            );
        }
        Ok(())
    }

    #[test]
    fn detect_reports_sane_basics() {
        let detected = HardwareProfile::detect();
        assert_eq!(detected.os, std::env::consts::OS);
        assert_eq!(detected.arch, std::env::consts::ARCH);
        assert!(detected.logical_cpus >= 1);
        assert_eq!(detected.has_gpu(), !detected.accelerators.is_empty());
        // Whatever was detected must advertise without panicking and
        // every advertised id must be valid by construction.
        let caps = detected.advertise_capabilities();
        assert!(!caps.is_empty());
    }

    #[test]
    fn advertise_cpu_simd_and_degraded_gpu() -> getrusty_core::Result<()> {
        let caps = profile(
            vec![
                "avx2".to_string(),
                "sse4.1".to_string(),
                "AVX512F".to_string(),
                "avx2".to_string(), // duplicate must collapse
            ],
            vec![AcceleratorKind::Cuda, AcceleratorKind::Cuda],
        )
        .advertise_capabilities();

        let cpu = caps.get(&CapabilityId::parse("hw.cpu.compute")?);
        assert!(matches!(
            cpu.map(|d| &d.status),
            Some(CapabilityStatus::Available)
        ));
        assert_eq!(
            cpu.and_then(|d| d.attributes.get("logical_cpus"))
                .map(String::as_str),
            Some("8")
        );

        for cap in ["hw.simd.avx2", "hw.simd.sse4_1", "hw.simd.avx512f"] {
            let descriptor = caps.get(&CapabilityId::parse(cap)?);
            assert!(
                matches!(
                    descriptor.map(|d| &d.status),
                    Some(CapabilityStatus::Available)
                ),
                "missing {cap}"
            );
        }

        // GPU presence is heuristic: degraded, never available, and
        // deduplicated.
        let gpu = caps.get(&CapabilityId::parse("hw.gpu.cuda")?);
        assert!(matches!(
            gpu.map(|d| &d.status),
            Some(CapabilityStatus::Degraded { .. })
        ));
        assert_eq!(
            gpu.and_then(|d| d.attributes.get("probed"))
                .map(String::as_str),
            Some("false")
        );
        // cpu + 3 simd + 1 gpu
        assert_eq!(caps.len(), 5);
        Ok(())
    }

    #[test]
    fn advertise_drops_unsanitizable_simd_names() {
        let caps = profile(
            vec![
                String::new(),
                "!!!".to_string(),
                "---".to_string(),
                "ok_feature".to_string(),
            ],
            vec![],
        )
        .advertise_capabilities();
        // cpu + hw.simd.ok_feature only
        assert_eq!(caps.len(), 2);
    }

    #[test]
    fn sanitize_segment_rules() {
        assert_eq!(sanitize_capability_segment("avx2").as_deref(), Some("avx2"));
        assert_eq!(
            sanitize_capability_segment("sse4.1").as_deref(),
            Some("sse4_1")
        );
        assert_eq!(
            sanitize_capability_segment("AVX-512").as_deref(),
            Some("avx_512")
        );
        assert_eq!(sanitize_capability_segment("").as_deref(), None);
        assert_eq!(sanitize_capability_segment("...").as_deref(), None);
        assert_eq!(sanitize_capability_segment("_x_").as_deref(), Some("x"));
    }

    #[test]
    fn visible_devices_parsing() {
        // Unset: unrestricted.
        assert_eq!(parse_visible_devices(None), Visibility::Unset);
        // Hiding values.
        for hidden in ["", " ", "-1", " -1 "] {
            assert_eq!(
                parse_visible_devices(Some(hidden)),
                Visibility::Hidden,
                "{hidden:?}"
            );
        }
        // Restricting lists still expose a device.
        for restricted in [
            "0",
            "0,2",
            " 1 , 3 ",
            "GPU-1234abcd-1234-1234-1234-1234567890ab",
            "MIG-GPU-1234abcd/0/0",
            "0,GPU-abcdef",
        ] {
            assert_eq!(
                parse_visible_devices(Some(restricted)),
                Visibility::Restricted,
                "{restricted:?}"
            );
        }
        // Unconfirmable values hide devices conservatively.
        for garbage in ["foo", "-2", "0,,1", "0,", ",0", "all", "NoDevFiles", "GPU-"] {
            assert_eq!(
                parse_visible_devices(Some(garbage)),
                Visibility::Hidden,
                "{garbage:?}"
            );
        }
    }

    #[test]
    fn nvidia_visible_devices_parsing() {
        assert_eq!(parse_nvidia_visible_devices(None), Visibility::Unset);
        assert_eq!(
            parse_nvidia_visible_devices(Some("none")),
            Visibility::Hidden
        );
        assert_eq!(
            parse_nvidia_visible_devices(Some(" void ")),
            Visibility::Hidden
        );
        assert_eq!(
            parse_nvidia_visible_devices(Some("all")),
            Visibility::Restricted
        );
        assert_eq!(
            parse_nvidia_visible_devices(Some("0")),
            Visibility::Restricted
        );
    }

    #[test]
    fn resolve_accelerators_applies_visibility() {
        let all_probes = AcceleratorProbes {
            metal_os: true,
            cuda_device: true,
            rocm_device: true,
        };
        assert_eq!(
            resolve_accelerators(all_probes, None, None, None, None),
            vec![
                AcceleratorKind::Metal,
                AcceleratorKind::Cuda,
                AcceleratorKind::Rocm
            ]
        );
        // CUDA hidden by empty visibility; ROCm hidden by HIP even
        // though ROCR is unset; Metal unaffected by either.
        assert_eq!(
            resolve_accelerators(all_probes, Some(""), None, None, Some("-1")),
            vec![AcceleratorKind::Metal]
        );
        // Container runtime hiding NVIDIA devices also suppresses CUDA.
        assert_eq!(
            resolve_accelerators(all_probes, None, Some("none"), None, None),
            vec![AcceleratorKind::Metal, AcceleratorKind::Rocm]
        );
        // Restricted lists still claim.
        assert_eq!(
            resolve_accelerators(all_probes, Some("0"), None, Some("GPU-abc123"), None),
            vec![
                AcceleratorKind::Metal,
                AcceleratorKind::Cuda,
                AcceleratorKind::Rocm
            ]
        );
        // No probe evidence, no claim, regardless of environment.
        assert_eq!(
            resolve_accelerators(
                AcceleratorProbes::default(),
                Some("0"),
                None,
                Some("0"),
                None
            ),
            Vec::<AcceleratorKind>::new()
        );
    }

    #[test]
    fn windows_cuda_candidates_use_system_root() {
        assert_eq!(
            windows_cuda_dll_candidates(Some(r"D:\WinNT")),
            vec![r"D:\WinNT\System32\nvcuda.dll".to_string()]
        );
        assert_eq!(
            windows_cuda_dll_candidates(None),
            vec![r"C:\Windows\System32\nvcuda.dll".to_string()]
        );
        assert_eq!(
            windows_cuda_dll_candidates(Some("  ")),
            vec![r"C:\Windows\System32\nvcuda.dll".to_string()]
        );
    }

    #[test]
    fn profile_serde_round_trip() -> getrusty_core::Result<()> {
        let original = profile(vec!["avx2".to_string()], vec![AcceleratorKind::Rocm]);
        let json = serde_json::to_string(&original).map_err(|err| {
            getrusty_core::RustyError::new(getrusty_core::ErrorKind::Internal, err.to_string())
        })?;
        assert!(json.contains("\"rocm\""));
        let decoded: HardwareProfile = serde_json::from_str(&json).map_err(|err| {
            getrusty_core::RustyError::new(getrusty_core::ErrorKind::Internal, err.to_string())
        })?;
        assert_eq!(decoded, original);
        Ok(())
    }
}
