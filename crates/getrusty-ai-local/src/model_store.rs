//! Verified local model artifact storage.
//!
//! A [`VerifiedModelStore`] is a directory (the *root*) plus a strict
//! verification procedure. [`VerifiedModelStore::verify_artifact`]
//! returns a [`VerifiedArtifact`] only when **all** of the following
//! hold:
//!
//! 1. The caller-supplied path is a safe relative path (see
//!    [`getrusty_core::validate_safe_relative_path`]) and its canonical
//!    form is contained inside the canonical root. Symlinks are
//!    permitted only when their final target remains inside the root;
//!    a symlink (or symlinked directory) escaping the root is
//!    rejected. Hard links are not distinguished: a hard-linked file
//!    whose canonical path is inside the root is accepted, which is
//!    safe because integrity comes from the hash pin, not the path.
//! 2. The artifact is a regular file (directories, FIFOs, devices, and
//!    sockets are rejected before opening, so verification can never
//!    block opening a FIFO).
//! 3. The format header is structurally sane for the claimed
//!    [`ModelFormat`] (see below).
//! 4. The SHA-256 of the file contents, streamed in 64 KiB chunks,
//!    equals the caller-pinned expected hash, and the file did not
//!    change size while being read.
//!
//! The hash pin is the integrity mechanism. Header checks are a
//! format sanity check that catches wrong-file/wrong-format mistakes
//! early; they are **not** a full model parser and do not prove the
//! model is loadable or safe for an inference engine to parse. In
//! particular the ONNX check validates only a bounded protobuf field
//! prefix (see [`ModelFormat::Onnx`]).
//!
//! # Time-of-check/time-of-use
//!
//! Verification opens the file once and checks the opened file's
//! identity against the canonical path's metadata (device + inode on
//! Unix), re-checks containment and identity after hashing, and
//! detects size changes during the read. A residual race remains on
//! any platform: an attacker who can mutate the store directory
//! concurrently could swap files between verification and a later
//! open by the inference engine. The hash pin bounds the impact —
//! substituted content would have to match the pinned SHA-256 — but
//! callers that need a stronger guarantee should keep the store
//! directory writable only by trusted principals, or copy the verified
//! artifact to a private location before loading it. On non-Unix
//! platforms file identity comparison falls back to length and
//! modification time, which is weaker; the hash pin remains the
//! primary defence there.
//!
//! Error messages never contain the store root or other absolute
//! paths; at most they echo the caller-supplied relative path.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use getrusty_core::{ErrorKind, Result, RustyError, validate_safe_relative_path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Streaming hash chunk size: 64 KiB.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum accepted Safetensors JSON header size: 16 MiB. Real model
/// headers are orders of magnitude smaller (a few hundred bytes per
/// tensor); the bound exists so a hostile header-length prefix cannot
/// force an unbounded allocation.
pub const MAX_SAFETENSORS_HEADER_BYTES: u64 = 16 * 1024 * 1024;

/// Bytes of prefix examined for the ONNX protobuf field scan.
const ONNX_PREFIX_BYTES: usize = 4096;

/// Model file formats whose headers this store can sanity-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ModelFormat {
    /// GGUF (llama.cpp / mistral.rs GGUF). Header check: `GGUF`
    /// magic, format version 2 or 3, and tensor/metadata counts
    /// consistent with the file size.
    Gguf,
    /// Safetensors. Header check: little-endian header length within
    /// bounds, header parses as a JSON object, and every tensor entry
    /// has a string `dtype`, an array `shape`, and `data_offsets`
    /// within the data region. Duplicate JSON keys, overlapping
    /// tensor data, and dtype/shape plausibility beyond that are not
    /// checked.
    Safetensors,
    /// ONNX. Header check is intentionally minimal: the file must be
    /// non-empty and begin with a plausible protobuf `ModelProto`
    /// field prefix (valid field tags/wire types, with at least one
    /// of `ir_version`, `graph`, or `opset_import` among the first
    /// fields). This rejects empty files and obvious non-protobuf
    /// content (for example a text or JSON file renamed to `.onnx`),
    /// but it is **not** ONNX validation: a crafted protobuf prefix
    /// passes, and nothing about the graph is verified. The SHA-256
    /// pin is what makes an ONNX artifact trustworthy here.
    Onnx,
}

impl ModelFormat {
    /// Stable lowercase name (`"gguf"`, `"safetensors"`, `"onnx"`),
    /// matching the serde representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gguf => "gguf",
            Self::Safetensors => "safetensors",
            Self::Onnx => "onnx",
        }
    }
}

impl core::fmt::Display for ModelFormat {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A model artifact that passed [`VerifiedModelStore::verify_artifact`].
///
/// This type is deliberately not `Deserialize`: it is a proof-carrying
/// value that should only be produced by verification, never
/// reconstructed from wire data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    /// Canonical absolute path of the verified file, contained inside
    /// the store root at verification time.
    pub canonical_path: PathBuf,
    /// Format the header was checked against.
    pub format: ModelFormat,
    /// File length in bytes at verification time.
    pub byte_len: u64,
    /// Lowercase hex SHA-256 of the file contents, equal to the
    /// caller-pinned hash.
    pub sha256_hex: String,
}

/// A directory of model artifacts with hash-pinned verification.
///
/// See the [module documentation](self) for the verification contract,
/// symlink policy, and residual TOCTOU limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedModelStore {
    /// Canonical root directory.
    root: PathBuf,
}

impl VerifiedModelStore {
    /// Opens a model store rooted at `root`.
    ///
    /// The root is canonicalised (so the root itself may be a symlink
    /// to a directory) and must exist and be a directory.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Configuration`] if the root does not exist,
    /// is not a directory, or cannot be canonicalised. The error
    /// message does not echo the supplied path.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let canonical = std::fs::canonicalize(root.as_ref()).map_err(|err| {
            RustyError::new(
                ErrorKind::Configuration,
                "model store root does not exist or is not accessible",
            )
            .with_source(err)
        })?;
        let metadata = std::fs::metadata(&canonical).map_err(|err| {
            RustyError::new(
                ErrorKind::Configuration,
                "model store root is not accessible",
            )
            .with_source(err)
        })?;
        if !metadata.is_dir() {
            return Err(RustyError::new(
                ErrorKind::Configuration,
                "model store root is not a directory",
            ));
        }
        Ok(Self { root: canonical })
    }

    /// Canonical root directory of this store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Verifies the artifact at `relative_path` inside the store
    /// against its claimed `format` and the pinned
    /// `expected_sha256_hex` (64 hex characters, case-insensitive).
    ///
    /// The expected-hash format and the relative path are validated
    /// before any filesystem access. File contents are hashed by
    /// streaming in 64 KiB chunks, so arbitrarily large models verify
    /// in constant memory (plus the bounded Safetensors header).
    ///
    /// The file-name extension is not required to match `format`:
    /// the header check and hash pin, not the name, establish what
    /// the artifact is.
    ///
    /// # Errors
    /// - [`ErrorKind::InvalidInput`]: malformed expected hash or
    ///   unsafe relative path (absolute, traversal, backslashes, …).
    /// - [`ErrorKind::PermissionDenied`]: the canonical path escapes
    ///   the store root (for example via a symlink).
    /// - [`ErrorKind::ValidationFailed`]: artifact missing, not a
    ///   regular file, header invalid for `format`, hash mismatch, or
    ///   the file changed while being verified.
    ///
    /// Error messages contain at most the caller-supplied relative
    /// path, never absolute paths.
    pub fn verify_artifact(
        &self,
        relative_path: &str,
        format: ModelFormat,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedArtifact> {
        // 1. Validate caller inputs before touching the filesystem.
        let expected = normalize_expected_hash(expected_sha256_hex)?;
        let safe_relative = validate_safe_relative_path(relative_path.to_string())
            .map_err(|reason| RustyError::new(ErrorKind::InvalidInput, reason))?;

        // 2. Canonicalise and check containment. This resolves every
        //    symlink in the path; the final target must stay inside.
        let joined = self.root.join(&safe_relative);
        let canonical = std::fs::canonicalize(&joined).map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' not found in store"),
            )
            .with_source(err)
        })?;
        if canonical == self.root || !canonical.starts_with(&self.root) {
            return Err(RustyError::new(
                ErrorKind::PermissionDenied,
                format!("model artifact '{safe_relative}' resolves outside the store root"),
            ));
        }

        // 3. Reject non-regular files before opening: opening a FIFO
        //    would block, and devices/sockets are never model files.
        let path_metadata = std::fs::metadata(&canonical).map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' is not accessible"),
            )
            .with_source(err)
        })?;
        if !path_metadata.is_file() {
            return Err(RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' is not a regular file"),
            ));
        }
        let initial_len = path_metadata.len();

        // 4. Open once and confirm the opened file is the file the
        //    canonical path named (device+inode on Unix).
        let mut file = File::open(&canonical).map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' could not be opened"),
            )
            .with_source(err)
        })?;
        let opened_metadata = file.metadata().map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' is not accessible"),
            )
            .with_source(err)
        })?;
        if !opened_metadata.is_file() || !same_identity(&path_metadata, &opened_metadata) {
            return Err(RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' changed while being verified"),
            ));
        }

        // 5. Format header sanity check on the opened file.
        validate_header(&mut file, format, initial_len, &safe_relative)?;

        // 6. Stream the whole file through SHA-256 from the start.
        let (actual, bytes_read) = hash_file(&mut file, &safe_relative)?;

        // 7. The file must not have changed size during the read, and
        //    the path must still name the same contained file.
        let final_metadata = file.metadata().map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' is not accessible"),
            )
            .with_source(err)
        })?;
        ensure_unchanged(
            initial_len,
            bytes_read,
            final_metadata.len(),
            &safe_relative,
        )?;

        self.ensure_still_contained(&joined, &canonical, &opened_metadata, &safe_relative)?;

        // 8. Compare against the pin. The expected hash is a public
        //    integrity pin, not a secret, so a plain comparison is
        //    appropriate.
        if actual != expected {
            return Err(RustyError::new(
                ErrorKind::ValidationFailed,
                format!(
                    "model artifact '{safe_relative}' SHA-256 mismatch: \
                     expected {expected}, got {actual}"
                ),
            ));
        }

        Ok(VerifiedArtifact {
            canonical_path: canonical,
            format,
            byte_len: initial_len,
            sha256_hex: actual,
        })
    }

    /// Re-canonicalises `joined` after hashing and confirms it still
    /// names the same file inside the root that was opened. This
    /// narrows (but, as documented at module level, cannot eliminate)
    /// the swap-during-verification race.
    fn ensure_still_contained(
        &self,
        joined: &Path,
        canonical: &Path,
        opened_metadata: &std::fs::Metadata,
        safe_relative: &str,
    ) -> Result<()> {
        let changed = |err: std::io::Error| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' changed while being verified"),
            )
            .with_source(err)
        };
        let recanonical = std::fs::canonicalize(joined).map_err(&changed)?;
        let recanonical_metadata = std::fs::metadata(&recanonical).map_err(&changed)?;
        if recanonical != canonical
            || !recanonical.starts_with(&self.root)
            || !same_identity(opened_metadata, &recanonical_metadata)
        {
            return Err(RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' changed while being verified"),
            ));
        }
        Ok(())
    }
}

/// Rewinds `file` and streams its entire contents through SHA-256
/// in 64 KiB chunks, returning the lowercase hex digest and the
/// number of bytes actually read.
fn hash_file(file: &mut File, safe_relative: &str) -> Result<(String, u64)> {
    let read_error = |err: std::io::Error| {
        RustyError::new(
            ErrorKind::ValidationFailed,
            format!("model artifact '{safe_relative}' could not be read"),
        )
        .with_source(err)
    };
    file.seek(SeekFrom::Start(0)).map_err(&read_error)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_CHUNK_BYTES];
    let mut bytes_read: u64 = 0;
    loop {
        let read = file.read(&mut buffer).map_err(&read_error)?;
        if read == 0 {
            break;
        }
        let chunk = buffer
            .get(..read)
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "hash chunk larger than buffer"))?;
        hasher.update(chunk);
        bytes_read = bytes_read
            .checked_add(read as u64)
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "artifact size overflowed u64"))?;
    }
    Ok((hex_lower(&hasher.finalize()), bytes_read))
}

/// Validates the pinned hash format (exactly 64 hex characters) and
/// normalises it to lowercase. Runs before any filesystem access so a
/// malformed pin fails fast and identically whether or not the
/// artifact exists.
fn normalize_expected_hash(expected: &str) -> Result<String> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            "expected SHA-256 must be exactly 64 hexadecimal characters",
        ));
    }
    Ok(expected.to_ascii_lowercase())
}

/// Lowercase hex encoding of a digest.
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Indexing is in-bounds by construction (nibbles are 0..=15);
        // `get` keeps the no-panic invariant obvious to the compiler
        // and clippy alike.
        if let (Some(hi), Some(lo)) = (
            HEX.get(usize::from(byte >> 4)),
            HEX.get(usize::from(byte & 0x0f)),
        ) {
            out.push(char::from(*hi));
            out.push(char::from(*lo));
        }
    }
    out
}

/// Whether two metadata snapshots describe the same file. On Unix
/// this is device + inode identity; elsewhere it falls back to length
/// and modification time (weaker — see module docs).
fn same_identity(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len() && a.modified().ok() == b.modified().ok()
    }
}

/// Detects a file that grew or shrank while being hashed: the byte
/// count actually read and the final length must both equal the
/// length observed before reading.
fn ensure_unchanged(
    initial_len: u64,
    bytes_read: u64,
    final_len: u64,
    safe_relative: &str,
) -> Result<()> {
    if bytes_read != initial_len || final_len != initial_len {
        return Err(RustyError::new(
            ErrorKind::ValidationFailed,
            format!("model artifact '{safe_relative}' changed size while being verified"),
        ));
    }
    Ok(())
}

/// Reads up to `count` bytes from the current position, returning
/// fewer only at end of file.
fn read_up_to(file: &mut File, count: usize, safe_relative: &str) -> Result<Vec<u8>> {
    let mut buffer = vec![0_u8; count];
    let mut filled = 0_usize;
    while filled < count {
        let slice = buffer.get_mut(filled..).ok_or_else(|| {
            RustyError::new(ErrorKind::Internal, "header buffer offset out of range")
        })?;
        let read = file.read(slice).map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("model artifact '{safe_relative}' could not be read"),
            )
            .with_source(err)
        })?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// Dispatches the per-format header check. The file is positioned at
/// offset 0 on entry; callers rewind before hashing.
fn validate_header(
    file: &mut File,
    format: ModelFormat,
    byte_len: u64,
    safe_relative: &str,
) -> Result<()> {
    let invalid = |reason: &str| {
        RustyError::new(
            ErrorKind::ValidationFailed,
            format!(
                "model artifact '{safe_relative}' is not a valid {} file: {reason}",
                format.as_str()
            ),
        )
    };
    match format {
        ModelFormat::Gguf => {
            // Fixed GGUF header: magic(4) + version(4) +
            // tensor_count(8) + metadata_kv_count(8).
            let prefix = read_up_to(file, 24, safe_relative)?;
            validate_gguf_header(&prefix, byte_len).map_err(&invalid)
        }
        ModelFormat::Safetensors => {
            let len_bytes = read_up_to(file, 8, safe_relative)?;
            let header_len =
                parse_safetensors_header_len(&len_bytes, byte_len).map_err(&invalid)?;
            let header_len_usize = usize::try_from(header_len)
                .map_err(|_| invalid("safetensors header length does not fit in memory"))?;
            let header = read_up_to(file, header_len_usize, safe_relative)?;
            if header.len() != header_len_usize {
                return Err(invalid("safetensors header is truncated"));
            }
            let data_len = byte_len
                .checked_sub(8 + header_len)
                .ok_or_else(|| invalid("safetensors header exceeds file size"))?;
            validate_safetensors_header_json(&header, data_len).map_err(invalid)
        }
        ModelFormat::Onnx => {
            let prefix = read_up_to(file, ONNX_PREFIX_BYTES, safe_relative)?;
            validate_onnx_prefix(&prefix, byte_len).map_err(invalid)
        }
    }
}

/// GGUF header sanity: magic, version 2/3, and counts that can
/// physically fit in the file. Each tensor-info entry occupies at
/// least ~33 bytes and each metadata entry at least ~17 bytes, so
/// `tensor_count * 32 + metadata_kv_count * 16 <= byte_len` is a
/// conservative necessary condition that rejects absurd counts from
/// corrupt or hostile headers.
fn validate_gguf_header(prefix: &[u8], byte_len: u64) -> core::result::Result<(), &'static str> {
    if byte_len < 24 || prefix.len() < 24 {
        return Err("file is smaller than the 24-byte GGUF header");
    }
    if prefix.get(..4) != Some(b"GGUF".as_slice()) {
        return Err("missing GGUF magic");
    }
    let version = u32::from_le_bytes(read_array(prefix, 4)?);
    if version != 2 && version != 3 {
        return Err("unsupported GGUF version (expected 2 or 3)");
    }
    let tensor_count = u64::from_le_bytes(read_array(prefix, 8)?);
    let metadata_kv_count = u64::from_le_bytes(read_array(prefix, 16)?);
    let minimum = tensor_count
        .checked_mul(32)
        .and_then(|tensors| {
            metadata_kv_count
                .checked_mul(16)
                .and_then(|kv| tensors.checked_add(kv))
        })
        .and_then(|entries| entries.checked_add(24));
    match minimum {
        Some(minimum) if minimum <= byte_len => Ok(()),
        _ => Err("GGUF tensor/metadata counts exceed file size"),
    }
}

/// Extracts a fixed-size array from `bytes` at `offset`.
fn read_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> core::result::Result<[u8; N], &'static str> {
    let slice = bytes
        .get(offset..offset + N)
        .ok_or("unexpected end of header")?;
    slice.try_into().map_err(|_| "unexpected end of header")
}

/// Parses and bounds-checks the Safetensors header length prefix.
fn parse_safetensors_header_len(
    len_bytes: &[u8],
    byte_len: u64,
) -> core::result::Result<u64, &'static str> {
    if byte_len < 8 || len_bytes.len() < 8 {
        return Err("file is smaller than the 8-byte safetensors header length");
    }
    let header_len = u64::from_le_bytes(read_array(len_bytes, 0)?);
    if header_len < 2 {
        return Err("safetensors header is too small to be a JSON object");
    }
    if header_len > MAX_SAFETENSORS_HEADER_BYTES {
        return Err("safetensors header exceeds the 16 MiB bound");
    }
    if header_len > byte_len - 8 {
        return Err("safetensors header length exceeds file size");
    }
    Ok(header_len)
}

/// Validates the Safetensors JSON header: it must parse as a JSON
/// object; `__metadata__`, if present, must map strings to strings;
/// every other entry must describe a tensor with a string `dtype`, an
/// array-of-non-negative-integers `shape`, and `data_offsets`
/// `[start, end]` with `start <= end <= data_len`.
fn validate_safetensors_header_json(
    header: &[u8],
    data_len: u64,
) -> core::result::Result<(), &'static str> {
    let value: serde_json::Value =
        serde_json::from_slice(header).map_err(|_| "safetensors header is not valid JSON")?;
    let object = value
        .as_object()
        .ok_or("safetensors header is not a JSON object")?;
    for (name, entry) in object {
        if name == "__metadata__" {
            let metadata = entry
                .as_object()
                .ok_or("safetensors __metadata__ is not a JSON object")?;
            if !metadata.values().all(serde_json::Value::is_string) {
                return Err("safetensors __metadata__ values must be strings");
            }
            continue;
        }
        let tensor = entry
            .as_object()
            .ok_or("safetensors tensor entry is not a JSON object")?;
        match tensor.get("dtype") {
            Some(dtype) if dtype.is_string() => {}
            _ => return Err("safetensors tensor entry lacks a string dtype"),
        }
        match tensor.get("shape") {
            Some(serde_json::Value::Array(dims))
                if dims.iter().all(|dim| dim.as_u64().is_some()) => {}
            _ => return Err("safetensors tensor entry lacks a valid shape array"),
        }
        match tensor.get("data_offsets") {
            Some(serde_json::Value::Array(offsets)) if offsets.len() == 2 => {
                let start = offsets.first().and_then(serde_json::Value::as_u64);
                let end = offsets.get(1).and_then(serde_json::Value::as_u64);
                match (start, end) {
                    (Some(start), Some(end)) if start <= end && end <= data_len => {}
                    _ => return Err("safetensors data_offsets are outside the data region"),
                }
            }
            _ => return Err("safetensors tensor entry lacks data_offsets"),
        }
    }
    Ok(())
}

/// Reads one protobuf varint from `bytes` at `*offset`, advancing the
/// offset. Returns `None` on truncation or an overlong (>10 byte /
/// overflowing) encoding.
fn read_varint(bytes: &[u8], offset: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    for i in 0..10_u32 {
        let byte = *bytes.get(*offset)?;
        *offset += 1;
        let low = u64::from(byte & 0x7f);
        // The 10th byte may only contribute bit 63.
        if i == 9 && low > 1 {
            return None;
        }
        result |= low << (i * 7);
        if byte & 0x80 == 0 {
            return Some(result);
        }
    }
    None
}

/// Minimal ONNX prefix check; see [`ModelFormat::Onnx`] for exactly
/// what this does and does not establish. Scans protobuf field
/// headers from the start of the file: every tag must name a field in
/// `1..=25` (the `ModelProto` field range) with a valid wire type
/// (0, 1, 2, or 5), length-delimited fields must not claim more than
/// the file holds, and at least one of `ir_version` (1), `graph` (7),
/// or `opset_import` (8) must appear among the scanned fields. The
/// scan stops at the first field whose value extends beyond the
/// examined prefix.
fn validate_onnx_prefix(prefix: &[u8], byte_len: u64) -> core::result::Result<(), &'static str> {
    if byte_len == 0 || prefix.is_empty() {
        return Err("file is empty");
    }
    let mut offset = 0_usize;
    let mut saw_model_field = false;
    let mut fields_scanned = 0_usize;
    while offset < prefix.len() && fields_scanned < 16 {
        let tag = read_varint(prefix, &mut offset).ok_or("truncated protobuf field tag")?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if !(1..=25).contains(&field_number) {
            return Err("protobuf field number outside the ModelProto range");
        }
        if matches!(field_number, 1 | 7 | 8) {
            saw_model_field = true;
        }
        fields_scanned += 1;
        match wire_type {
            // Varint value.
            0 => {
                if read_varint(prefix, &mut offset).is_none() {
                    // Value may extend past the prefix only if the
                    // file does too; a varint is at most 10 bytes, so
                    // truncation inside a 4 KiB prefix of a larger
                    // file means the scan simply stops here.
                    break;
                }
            }
            // 64-bit / 32-bit fixed values.
            1 => {
                if offset + 8 > prefix.len() {
                    break;
                }
                offset += 8;
            }
            5 => {
                if offset + 4 > prefix.len() {
                    break;
                }
                offset += 4;
            }
            // Length-delimited value.
            2 => {
                let Some(length) = read_varint(prefix, &mut offset) else {
                    break;
                };
                let remaining_file = byte_len.saturating_sub(offset as u64);
                if length > remaining_file {
                    return Err("protobuf length-delimited field exceeds file size");
                }
                let length_usize = usize::try_from(length).unwrap_or(usize::MAX);
                if offset.saturating_add(length_usize) > prefix.len() {
                    // Value continues past the prefix; the header
                    // itself was plausible, which is all this check
                    // establishes.
                    break;
                }
                offset += length_usize;
            }
            _ => return Err("invalid protobuf wire type"),
        }
    }
    if fields_scanned == 0 {
        return Err("no protobuf fields found");
    }
    if !saw_model_field {
        return Err("no ir_version, graph, or opset_import field in ONNX prefix");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique temporary directory, removed on drop even when the test
    /// fails or returns early.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Result<Self> {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "getrusty-ai-local-test-{}-{unique}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).map_err(|err| {
                RustyError::new(ErrorKind::Internal, "create temp dir").with_source(err)
            })?;
            Ok(Self { path })
        }

        fn write(&self, relative: &str, bytes: &[u8]) -> Result<PathBuf> {
            let path = self.path.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    RustyError::new(ErrorKind::Internal, "create parent").with_source(err)
                })?;
            }
            let mut file = File::create(&path).map_err(|err| {
                RustyError::new(ErrorKind::Internal, "create file").with_source(err)
            })?;
            file.write_all(bytes).map_err(|err| {
                RustyError::new(ErrorKind::Internal, "write file").with_source(err)
            })?;
            Ok(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex_lower(&Sha256::digest(bytes))
    }

    fn gguf_bytes(version: u32, tensor_count: u64, kv_count: u64, total_len: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GGUF");
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&tensor_count.to_le_bytes());
        bytes.extend_from_slice(&kv_count.to_le_bytes());
        bytes.resize(total_len.max(24), 0);
        bytes
    }

    fn safetensors_bytes(header_json: &str, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(header_json.len() as u64).to_le_bytes());
        bytes.extend_from_slice(header_json.as_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    fn valid_safetensors() -> Vec<u8> {
        // One F32 tensor of 4 elements = 16 data bytes.
        safetensors_bytes(
            r#"{"__metadata__":{"format":"pt"},"w":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}"#,
            &[0_u8; 16],
        )
    }

    fn valid_onnx() -> Vec<u8> {
        // ModelProto: ir_version=8 (field 1, varint),
        // producer_name="test" (field 2, length-delimited),
        // opset_import={version:17} (field 8, length-delimited).
        vec![
            0x08, 0x08, //
            0x12, 0x04, b't', b'e', b's', b't', //
            0x42, 0x02, 0x10, 0x11,
        ]
    }

    #[test]
    fn verifies_each_format() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        for (name, format, bytes) in [
            ("model.gguf", ModelFormat::Gguf, gguf_bytes(3, 1, 1, 128)),
            (
                "model.safetensors",
                ModelFormat::Safetensors,
                valid_safetensors(),
            ),
            ("model.onnx", ModelFormat::Onnx, valid_onnx()),
            // Extension need not match the format.
            ("weights.bin", ModelFormat::Gguf, gguf_bytes(2, 0, 0, 24)),
            // Nested paths are fine.
            (
                "sub/dir/model.gguf",
                ModelFormat::Gguf,
                gguf_bytes(3, 0, 0, 24),
            ),
        ] {
            dir.write(name, &bytes)?;
            let artifact = store.verify_artifact(name, format, &sha256_hex(&bytes))?;
            assert_eq!(artifact.format, format);
            assert_eq!(artifact.byte_len, bytes.len() as u64);
            assert_eq!(artifact.sha256_hex, sha256_hex(&bytes));
            assert!(artifact.canonical_path.starts_with(store.root()));
        }
        Ok(())
    }

    #[test]
    fn uppercase_expected_hash_is_accepted() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        let bytes = gguf_bytes(3, 0, 0, 24);
        dir.write("m.gguf", &bytes)?;
        let artifact = store.verify_artifact(
            "m.gguf",
            ModelFormat::Gguf,
            &sha256_hex(&bytes).to_uppercase(),
        )?;
        assert_eq!(artifact.sha256_hex, sha256_hex(&bytes));
        Ok(())
    }

    #[test]
    fn malformed_expected_hash_rejected_before_filesystem() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        // The artifact does not exist; InvalidInput (not "not found")
        // proves hash-format validation runs first.
        for bad in [
            "",
            "abcd",
            &"a".repeat(63),
            &"a".repeat(65),
            &"g".repeat(64),
        ] {
            let err = store
                .verify_artifact("missing.gguf", ModelFormat::Gguf, bad)
                .err()
                .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn unsafe_relative_paths_rejected() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        let hash = "a".repeat(64);
        for bad in [
            "../escape.gguf",
            "/absolute.gguf",
            "a/../../escape.gguf",
            "a\\windows.gguf",
            "",
            "./m.gguf",
        ] {
            let err = store
                .verify_artifact(bad, ModelFormat::Gguf, &hash)
                .err()
                .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn hash_mismatch_and_missing_file() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        let bytes = gguf_bytes(3, 0, 0, 24);
        dir.write("m.gguf", &bytes)?;
        let err = store
            .verify_artifact("m.gguf", ModelFormat::Gguf, &"0".repeat(64))
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert!(err.message().contains("mismatch"));

        let err = store
            .verify_artifact("missing.gguf", ModelFormat::Gguf, &sha256_hex(&bytes))
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        Ok(())
    }

    #[test]
    fn error_messages_do_not_leak_absolute_paths() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        let root_string = store.root().to_string_lossy().into_owned();
        let err = store
            .verify_artifact("missing.gguf", ModelFormat::Gguf, &"0".repeat(64))
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert!(
            !err.message().contains(&root_string),
            "message leaked root: {}",
            err.message()
        );
        Ok(())
    }

    #[test]
    fn directory_artifact_rejected() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        std::fs::create_dir(dir.path.join("subdir")).map_err(|err| {
            RustyError::new(ErrorKind::Internal, "create subdir").with_source(err)
        })?;
        let err = store
            .verify_artifact("subdir", ModelFormat::Gguf, &"0".repeat(64))
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert!(err.message().contains("not a regular file"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escaping_root_rejected_but_internal_symlink_allowed() -> Result<()> {
        let dir = TempDir::new()?;
        let outside = TempDir::new()?;
        let bytes = gguf_bytes(3, 0, 0, 24);
        let outside_file = outside.write("secret.gguf", &bytes)?;
        dir.write("real.gguf", &bytes)?;
        std::os::unix::fs::symlink(&outside_file, dir.path.join("escape.gguf")).map_err(|err| {
            RustyError::new(ErrorKind::Internal, "symlink escape").with_source(err)
        })?;
        std::os::unix::fs::symlink("real.gguf", dir.path.join("alias.gguf")).map_err(|err| {
            RustyError::new(ErrorKind::Internal, "symlink alias").with_source(err)
        })?;

        let store = VerifiedModelStore::open(&dir.path)?;
        // Even with the correct hash pin, escaping the root is denied:
        // containment is a policy boundary, not just integrity.
        let err = store
            .verify_artifact("escape.gguf", ModelFormat::Gguf, &sha256_hex(&bytes))
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // A symlink whose target stays inside the root is allowed and
        // resolves to the target's canonical path.
        let artifact =
            store.verify_artifact("alias.gguf", ModelFormat::Gguf, &sha256_hex(&bytes))?;
        assert!(artifact.canonical_path.ends_with("real.gguf"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fifo_artifact_rejected_without_blocking() -> Result<()> {
        let dir = TempDir::new()?;
        let fifo = dir.path.join("pipe.gguf");
        // No libc dependency: use mkfifo(1). If it is unavailable the
        // test is skipped rather than failing the suite.
        let created = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|status| status.success());
        if !created {
            return Ok(());
        }
        let store = VerifiedModelStore::open(&dir.path)?;
        // Would hang forever if the store opened the FIFO before
        // checking the file type.
        let err = store
            .verify_artifact("pipe.gguf", ModelFormat::Gguf, &"0".repeat(64))
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        Ok(())
    }

    #[test]
    fn open_rejects_missing_and_file_roots() -> Result<()> {
        let dir = TempDir::new()?;
        let missing = dir.path.join("does-not-exist");
        let err = VerifiedModelStore::open(&missing)
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::Configuration);

        let file = dir.write("plain.txt", b"hello")?;
        let err = VerifiedModelStore::open(&file)
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::Configuration);
        Ok(())
    }

    #[test]
    fn gguf_header_validation() {
        assert!(validate_gguf_header(&gguf_bytes(3, 1, 1, 128), 128).is_ok());
        assert!(validate_gguf_header(&gguf_bytes(2, 0, 0, 24), 24).is_ok());
        // Too small.
        assert!(validate_gguf_header(b"GGUF", 4).is_err());
        // Bad magic.
        let mut bad_magic = gguf_bytes(3, 0, 0, 24);
        bad_magic[0] = b'X';
        assert!(validate_gguf_header(&bad_magic, 24).is_err());
        // Unsupported versions.
        assert!(validate_gguf_header(&gguf_bytes(1, 0, 0, 24), 24).is_err());
        assert!(validate_gguf_header(&gguf_bytes(4, 0, 0, 24), 24).is_err());
        // Counts that cannot fit in the file.
        assert!(validate_gguf_header(&gguf_bytes(3, 1_000_000, 0, 24), 24).is_err());
        assert!(validate_gguf_header(&gguf_bytes(3, 0, u64::MAX, 24), 24).is_err());
    }

    #[test]
    fn safetensors_header_validation() {
        // Length prefix bounds.
        assert!(parse_safetensors_header_len(&2_u64.to_le_bytes(), 10).is_ok());
        assert!(parse_safetensors_header_len(&0_u64.to_le_bytes(), 10).is_err());
        assert!(parse_safetensors_header_len(&100_u64.to_le_bytes(), 50).is_err());
        assert!(
            parse_safetensors_header_len(
                &(MAX_SAFETENSORS_HEADER_BYTES + 1).to_le_bytes(),
                MAX_SAFETENSORS_HEADER_BYTES + 100
            )
            .is_err()
        );
        assert!(parse_safetensors_header_len(&[0_u8; 4], 4).is_err());

        // JSON structure.
        assert!(validate_safetensors_header_json(b"{}", 0).is_ok());
        assert!(validate_safetensors_header_json(b"[]", 0).is_err());
        assert!(validate_safetensors_header_json(b"not json", 0).is_err());
        assert!(
            validate_safetensors_header_json(
                br#"{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}"#,
                16
            )
            .is_ok()
        );
        // Offsets beyond the data region.
        assert!(
            validate_safetensors_header_json(
                br#"{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,17]}}"#,
                16
            )
            .is_err()
        );
        // Reversed offsets.
        assert!(
            validate_safetensors_header_json(
                br#"{"w":{"dtype":"F32","shape":[4],"data_offsets":[16,0]}}"#,
                16
            )
            .is_err()
        );
        // Missing dtype / bad shape / bad metadata.
        assert!(
            validate_safetensors_header_json(br#"{"w":{"shape":[4],"data_offsets":[0,16]}}"#, 16)
                .is_err()
        );
        assert!(
            validate_safetensors_header_json(
                br#"{"w":{"dtype":"F32","shape":[-1],"data_offsets":[0,16]}}"#,
                16
            )
            .is_err()
        );
        assert!(validate_safetensors_header_json(br#"{"__metadata__":{"k":1}}"#, 0).is_err());
        // Trailing-space padding is legal in safetensors headers.
        assert!(validate_safetensors_header_json(b"{}   ", 0).is_ok());
    }

    #[test]
    fn safetensors_wrong_format_content_rejected_end_to_end() -> Result<()> {
        let dir = TempDir::new()?;
        let store = VerifiedModelStore::open(&dir.path)?;
        // A GGUF file claimed as safetensors: header check fires even
        // with a correct hash pin.
        let bytes = gguf_bytes(3, 0, 0, 64);
        dir.write("m.safetensors", &bytes)?;
        let err = store
            .verify_artifact(
                "m.safetensors",
                ModelFormat::Safetensors,
                &sha256_hex(&bytes),
            )
            .err()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected error"))?;
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        Ok(())
    }

    #[test]
    fn onnx_prefix_validation() {
        assert!(validate_onnx_prefix(&valid_onnx(), valid_onnx().len() as u64).is_ok());
        // Empty.
        assert!(validate_onnx_prefix(&[], 0).is_err());
        // JSON/text renamed to .onnx: '{' is field 15, wire type 3.
        assert!(validate_onnx_prefix(b"{\"model\": true}", 15).is_err());
        assert!(validate_onnx_prefix(b"hello world, plain text", 23).is_err());
        // Valid protobuf but no ModelProto identifying field:
        // field 2 (producer_name) only.
        assert!(validate_onnx_prefix(&[0x12, 0x04, b't', b'e', b's', b't'], 6).is_err());
        // Length-delimited field claiming more than the file holds:
        // graph field (7) with length 100 in a 4-byte file.
        assert!(validate_onnx_prefix(&[0x3a, 0x64, 0x00, 0x00], 4).is_err());
        // Graph field whose value extends beyond the prefix but within
        // the file is accepted (prefix-only check).
        let mut prefix = vec![0x08, 0x08, 0x3a];
        // length varint for 100_000
        prefix.extend_from_slice(&[0xa0, 0x8d, 0x06]);
        prefix.extend_from_slice(&[0_u8; 16]);
        assert!(validate_onnx_prefix(&prefix, 100_016).is_ok());
        // Field number beyond ModelProto range.
        assert!(validate_onnx_prefix(&[0xd0, 0x01, 0x00], 3).is_err());
    }

    #[test]
    fn unchanged_size_check() {
        assert!(ensure_unchanged(100, 100, 100, "m.gguf").is_ok());
        // Grew during read.
        assert!(ensure_unchanged(100, 101, 101, "m.gguf").is_err());
        // Shrank during read.
        assert!(ensure_unchanged(100, 90, 90, "m.gguf").is_err());
        // Same bytes read but final length differs (rewritten).
        assert!(ensure_unchanged(100, 100, 99, "m.gguf").is_err());
    }

    #[test]
    fn format_names_are_stable() -> Result<()> {
        for (format, name) in [
            (ModelFormat::Gguf, "gguf"),
            (ModelFormat::Safetensors, "safetensors"),
            (ModelFormat::Onnx, "onnx"),
        ] {
            assert_eq!(format.as_str(), name);
            assert_eq!(format.to_string(), name);
            let json = serde_json::to_string(&format)
                .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
            assert_eq!(json, format!("\"{name}\""));
        }
        Ok(())
    }
}
