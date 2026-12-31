//! Shared helpers: PATH lookup, bounded version capture, directory
//! sizing, and workspace validation.
//!
//! Security posture: discovering whether a tool exists never executes
//! it. [`find_in_path`] only stats files. The single place this CLI
//! runs an external program is [`capture_version`], used for
//! `rustc`/`cargo --version`, and even there the child is spawned
//! with null stdin/stderr, a hard deadline, and a bounded output
//! read, so a hostile or broken binary on `PATH` cannot hang the
//! doctor or flood its output.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use getrusty_core::{ErrorKind, Result, RustyError};

/// Maximum bytes read from a `--version` invocation. Real version
/// strings are a few dozen bytes; anything beyond this is discarded.
const MAX_VERSION_OUTPUT_BYTES: u64 = 8 * 1024;

/// Maximum length of a reported version line, in bytes.
const MAX_VERSION_LINE_BYTES: usize = 512;

/// Validates that `path` exists and is a directory, returning its
/// canonical form for stable reporting.
///
/// # Errors
/// [`ErrorKind::InvalidInput`] if the path does not exist or is not a
/// directory; [`ErrorKind::Configuration`] if canonicalisation fails
/// for another reason (for example a permission error).
pub(crate) fn validate_workspace(path: &Path) -> Result<PathBuf> {
    let metadata = std::fs::metadata(path).map_err(|err| {
        RustyError::new(
            ErrorKind::InvalidInput,
            format!("workspace '{}' cannot be accessed: {err}", path.display()),
        )
        .with_source(err)
    })?;
    if !metadata.is_dir() {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("workspace '{}' is not a directory", path.display()),
        ));
    }
    path.canonicalize().map_err(|err| {
        RustyError::new(
            ErrorKind::Configuration,
            format!(
                "workspace '{}' cannot be canonicalised: {err}",
                path.display()
            ),
        )
        .with_source(err)
    })
}

/// Finds an executable named `name` in `path_var` (the value of the
/// `PATH` environment variable, passed in for testability) without
/// executing anything.
///
/// On Unix a candidate must be a regular file with at least one
/// execute permission bit. On Windows the extensions from `PATHEXT`
/// (defaulting to `.EXE;.CMD;.BAT;.COM`) are appended when `name`
/// carries no extension of its own, matching how Windows resolves
/// commands; there is no execute bit to check, so a regular file
/// with a matching extension counts. This is a presence check, not a
/// guarantee the file is a runnable program for this architecture.
pub(crate) fn find_in_path(name: &str, path_var: Option<&OsString>) -> Option<PathBuf> {
    let path_var = path_var?;
    for dir in std::env::split_paths(path_var) {
        // An empty PATH entry means "current directory" on Unix.
        // Skipping it is deliberate: a diagnostics tool should not
        // treat whatever happens to be in the caller's cwd as an
        // installed tool.
        if dir.as_os_str().is_empty() {
            continue;
        }
        for candidate in candidate_names(name) {
            let full = dir.join(&candidate);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

/// Candidate file names for `name` on this platform.
fn candidate_names(name: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        if Path::new(name).extension().is_some() {
            return vec![name.to_string()];
        }
        let pathext = std::env::var_os("PATHEXT")
            .and_then(|value| value.into_string().ok())
            .unwrap_or_else(|| ".EXE;.CMD;.BAT;.COM".to_string());
        let mut names = vec![name.to_string()];
        for ext in pathext.split(';').filter(|ext| !ext.is_empty()) {
            names.push(format!("{name}{ext}"));
        }
        names
    }
    #[cfg(not(windows))]
    {
        vec![name.to_string()]
    }
}

/// Returns `true` if `path` is a regular file that looks executable.
/// Symlinks are followed here (a symlinked tool in `~/.cargo/bin` is
/// normal); the target must still be a regular executable file.
fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

/// Runs `program --version` and returns the first line of its stdout,
/// bounded in time and size. Returns `None` on any failure: spawn
/// error, non-zero exit, timeout (the child is killed), empty or
/// non-UTF-8 output.
///
/// `std` has no process timeout, so this polls `try_wait` against a
/// deadline while a reader thread drains stdout into a bounded
/// buffer (so a child writing more than a pipe buffer cannot block
/// forever on a full pipe while we wait for it to exit).
pub(crate) fn capture_version(program: &Path, timeout: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let (sender, receiver) = mpsc::channel::<Vec<u8>>();
    if let Some(mut stdout) = child.stdout.take() {
        // Detached reader: it ends when the pipe closes (child exit
        // or kill). The channel send simply fails if we have already
        // given up and dropped the receiver.
        let _reader = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = stdout
                .by_ref()
                .take(MAX_VERSION_OUTPUT_BYTES)
                .read_to_end(&mut buffer);
            let _ = sender.send(buffer);
        });
    }

    let status = wait_with_deadline(&mut child, timeout)?;
    if !status.success() {
        return None;
    }
    // The child has exited; its stdout is closed, so the reader
    // thread will deliver promptly. Bound the wait anyway.
    let output = receiver.recv_timeout(Duration::from_secs(1)).ok()?;
    let text = String::from_utf8_lossy(&output);
    let first_line = text.lines().next()?.trim();
    if first_line.is_empty() {
        return None;
    }
    Some(truncate_bytes(first_line, MAX_VERSION_LINE_BYTES).to_string())
}

/// Polls `child` until it exits or `timeout` elapses; on timeout the
/// child is killed and reaped. Returns `None` on timeout or wait
/// error.
fn wait_with_deadline(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

/// Truncates `value` to at most `max_bytes` on a char boundary.
pub(crate) fn truncate_bytes(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Result of walking a directory tree for its total size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DirSize {
    /// Total bytes of regular files. Saturates at `u64::MAX`.
    pub(crate) bytes: u64,
    /// Number of regular files counted.
    pub(crate) files: u64,
    /// Entries skipped because they could not be read (permission
    /// errors, races with concurrent deletion, and so on). A
    /// non-zero count means `bytes` is a lower bound.
    pub(crate) skipped_errors: u64,
}

/// Computes the total size of regular files under `root`.
///
/// - Symlinks are never followed and contribute 0 bytes, so a
///   symlinked directory cannot make the walk escape `root` or loop.
/// - On Unix, hardlinked files (same device+inode, link count > 1)
///   are counted once, matching what deleting the tree would
///   actually reclaim. On other platforms hardlinks may be counted
///   once per link.
/// - Unreadable entries are counted in
///   [`DirSize::skipped_errors`] and skipped, never fatal: a
///   diagnostics tool must still report on a partially readable
///   `target/` directory.
pub(crate) fn dir_size(root: &Path) -> DirSize {
    let mut size = DirSize::default();
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            size.skipped_errors = size.skipped_errors.saturating_add(1);
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                size.skipped_errors = size.skipped_errors.saturating_add(1);
                continue;
            };
            // symlink_metadata: do not follow links.
            let Ok(metadata) = entry.path().symlink_metadata() else {
                size.skipped_errors = size.skipped_errors.saturating_add(1);
                continue;
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                if is_duplicate_hardlink(&metadata, &mut seen_hardlinks) {
                    continue;
                }
                size.bytes = size.bytes.saturating_add(metadata.len());
                size.files = size.files.saturating_add(1);
            }
            // Sockets, FIFOs, devices: not build artifacts; ignore.
        }
    }
    size
}

/// On Unix, records `(device, inode)` for multiply-linked files and
/// reports whether this file was already counted. Single-link files
/// skip the set entirely (the common case in `target/`).
#[cfg(unix)]
fn is_duplicate_hardlink(metadata: &std::fs::Metadata, seen: &mut HashSet<(u64, u64)>) -> bool {
    use std::os::unix::fs::MetadataExt;
    if metadata.nlink() <= 1 {
        return false;
    }
    !seen.insert((metadata.dev(), metadata.ino()))
}

/// Non-Unix fallback: no portable inode identity, so hardlinks are
/// counted once per link (documented in [`dir_size`]).
#[cfg(not(unix))]
fn is_duplicate_hardlink(_metadata: &std::fs::Metadata, _seen: &mut HashSet<(u64, u64)>) -> bool {
    false
}

/// Formats a byte count for humans (binary units, one decimal).
#[allow(clippy::cast_precision_loss)] // display only; exact value is in the JSON report
pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Unique temporary directories with cleanup, shared by the
    //! command test modules. Hand-rolled instead of pulling in a
    //! dev-dependency for one helper.

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use getrusty_core::{ErrorKind, Result, RustyError};

    /// A temporary directory removed on drop (best effort).
    #[derive(Debug)]
    pub(crate) struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        /// Creates a fresh, uniquely named directory under the
        /// system temp dir.
        pub(crate) fn new(label: &str) -> Result<Self> {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "getrusty-cli-test-{label}-{}-{unique}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).map_err(|err| {
                RustyError::new(
                    ErrorKind::Internal,
                    format!("cannot create temp dir '{}': {err}", path.display()),
                )
                .with_source(err)
            })?;
            Ok(Self { path })
        }

        /// The directory path.
        pub(crate) fn path(&self) -> &std::path::Path {
            &self.path
        }

        /// Writes `contents` to `relative` under the temp dir,
        /// creating parent directories.
        pub(crate) fn write(&self, relative: &str, contents: &str) -> Result<PathBuf> {
            let full = self.path.join(relative);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    RustyError::new(ErrorKind::Internal, format!("mkdir: {err}")).with_source(err)
                })?;
            }
            std::fs::write(&full, contents).map_err(|err| {
                RustyError::new(ErrorKind::Internal, format!("write fixture: {err}"))
                    .with_source(err)
            })?;
            Ok(full)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// Creates an executable stub file named `name` in `dir`.
    #[cfg(unix)]
    pub(crate) fn write_executable(
        dir: &std::path::Path,
        name: &str,
        body: &str,
    ) -> Result<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, body).map_err(|err| {
            RustyError::new(ErrorKind::Internal, format!("write stub: {err}")).with_source(err)
        })?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).map_err(|err| {
            RustyError::new(ErrorKind::Internal, format!("chmod stub: {err}")).with_source(err)
        })?;
        Ok(path)
    }

    /// Creates a `.cmd` executable stub named `<name>.cmd` in `dir`
    /// on Windows so PATH-lookup and audit tests run identically
    /// across platforms.
    #[cfg(windows)]
    pub(crate) fn write_executable(
        dir: &std::path::Path,
        name: &str,
        body: &str,
    ) -> Result<PathBuf> {
        let filename = if std::path::Path::new(name).extension().is_some() {
            name.to_string()
        } else {
            format!("{name}.cmd")
        };
        let path = dir.join(filename);
        std::fs::write(&path, body).map_err(|err| {
            RustyError::new(ErrorKind::Internal, format!("write stub: {err}")).with_source(err)
        })?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::TempDir;
    use super::*;

    #[test]
    fn validate_workspace_rejects_missing_and_file() -> Result<()> {
        let temp = TempDir::new("validate")?;
        assert!(validate_workspace(temp.path()).is_ok());
        assert!(validate_workspace(&temp.path().join("nope")).is_err());
        let file = temp.write("file.txt", "x")?;
        assert!(validate_workspace(&file).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn find_in_path_requires_executable_bit_and_skips_empty_entries() -> Result<()> {
        use super::test_support::write_executable;
        let temp = TempDir::new("path")?;
        write_executable(temp.path(), "mytool", "#!/bin/sh\necho hi\n")?;
        std::fs::write(temp.path().join("notexec"), "x")
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;

        let path_var = OsString::from(format!(":{}", temp.path().display()));
        assert_eq!(
            find_in_path("mytool", Some(&path_var)),
            Some(temp.path().join("mytool"))
        );
        assert_eq!(find_in_path("notexec", Some(&path_var)), None);
        assert_eq!(find_in_path("absent", Some(&path_var)), None);
        assert_eq!(find_in_path("mytool", None), None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn capture_version_reads_first_line() -> Result<()> {
        use super::test_support::write_executable;
        let temp = TempDir::new("version")?;
        let stub = write_executable(
            temp.path(),
            "faketool",
            "#!/bin/sh\necho 'faketool 1.2.3'\necho 'second line'\n",
        )?;
        assert_eq!(
            capture_version(&stub, Duration::from_secs(5)).as_deref(),
            Some("faketool 1.2.3")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn capture_version_times_out_and_kills() -> Result<()> {
        use super::test_support::write_executable;
        let temp = TempDir::new("version-timeout")?;
        let stub = write_executable(temp.path(), "slowtool", "#!/bin/sh\nsleep 30\n")?;
        let started = Instant::now();
        assert_eq!(capture_version(&stub, Duration::from_millis(200)), None);
        // Must return promptly after the deadline, not after 30s.
        assert!(started.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn capture_version_rejects_nonzero_exit() -> Result<()> {
        use super::test_support::write_executable;
        let temp = TempDir::new("version-fail")?;
        let stub = write_executable(
            temp.path(),
            "badtool",
            "#!/bin/sh\necho 'badtool 0.0.1'\nexit 3\n",
        )?;
        assert_eq!(capture_version(&stub, Duration::from_secs(5)), None);
        Ok(())
    }

    #[test]
    fn dir_size_counts_files_and_ignores_missing_root() -> Result<()> {
        let temp = TempDir::new("dirsize")?;
        temp.write("a.txt", "12345")?;
        temp.write("sub/b.txt", "123")?;
        let size = dir_size(temp.path());
        assert_eq!(size.bytes, 8);
        assert_eq!(size.files, 2);
        assert_eq!(size.skipped_errors, 0);

        let missing = dir_size(&temp.path().join("does-not-exist"));
        assert_eq!(missing.bytes, 0);
        assert_eq!(missing.skipped_errors, 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dir_size_does_not_follow_symlinks_and_dedups_hardlinks() -> Result<()> {
        let temp = TempDir::new("dirsize-links")?;
        let outside = TempDir::new("dirsize-outside")?;
        outside.write("big.bin", &"x".repeat(10_000))?;

        let real = temp.write("real.bin", &"y".repeat(100))?;
        std::fs::hard_link(&real, temp.path().join("hardlink.bin"))
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        std::os::unix::fs::symlink(outside.path(), temp.path().join("linkdir"))
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        std::os::unix::fs::symlink(&real, temp.path().join("linkfile"))
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;

        let size = dir_size(temp.path());
        // Only the real file, counted once despite the hardlink;
        // neither symlink is followed.
        assert_eq!(size.bytes, 100);
        assert_eq!(size.files, 1);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn find_in_path_resolves_windows_pathext_and_skips_empty_entries() -> Result<()> {
        use super::test_support::write_executable;
        let temp = TempDir::new("path-win")?;
        let stub = write_executable(temp.path(), "mytool", "@echo off\r\necho mytool 1.2.3\r\n")?;

        let path_var = OsString::from(format!(";{}", temp.path().display()));
        let found = find_in_path("mytool", Some(&path_var)).ok_or_else(|| {
            RustyError::new(ErrorKind::Internal, "expected mytool on Windows PATH")
        })?;
        // PATHEXT extensions are typically uppercase (`.CMD`) on Windows
        // while NTFS is case-insensitive; canonicalize compares the same file.
        assert_eq!(
            found
                .canonicalize()
                .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?,
            stub.canonicalize()
                .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?
        );
        assert_eq!(find_in_path("absent", Some(&path_var)), None);
        assert_eq!(find_in_path("mytool", None), None);
        Ok(())
    }

    #[test]
    fn format_bytes_uses_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MiB");
    }
}
