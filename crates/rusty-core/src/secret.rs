//! Redacted, zeroizing secret wrappers preventing accidental credential
//! leaks into logs, tracing spans, error messages, or serialization output.
//!
//! Both types intentionally implement neither `Serialize` nor
//! `Deserialize`: a secret must be exposed explicitly with
//! `expose_secret()` at the exact call site that needs it, never swept
//! into a serialized payload by a derive.
//!
//! Equality is constant-time with respect to the secret *contents* (via
//! the `subtle` crate) so comparing a presented credential against a
//! stored one does not leak a matching prefix through timing. Length is
//! not hidden: values of different lengths compare unequal, and `len()` /
//! `is_empty()` expose the length by design. Neither type implements
//! `Eq` or `Hash`, so secrets cannot be used as map keys.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Redacted UTF-8 secret (API key, bearer token, database credential)
/// whose heap buffer is zeroized on drop.
///
/// Cloning creates a second, independently zeroized copy of the secret.
/// Prefer borrowing over cloning where possible: every copy is another
/// buffer that must be protected until it is dropped.
#[derive(Clone)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wraps a sensitive string value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// Explicitly exposes the underlying secret slice at the exact call
    /// site where it is required (e.g. constructing an HTTP authorization
    /// header). The returned slice must not be logged or stored in
    /// diagnostics.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Returns the secret length in bytes, without exposing its contents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.inner.as_bytes().ct_eq(other.inner.as_bytes()).into()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Redacted binary secret (signing key, symmetric key material) zeroized
/// on drop. See [`SecretString`] for the cloning and equality contract.
#[derive(Clone)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Wraps sensitive byte material.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            inner: bytes.into(),
        }
    }

    /// Explicitly exposes the raw byte slice at the exact call site where
    /// it is required. The returned slice must not be logged or stored in
    /// diagnostics.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the secret length in bytes, without exposing its contents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the byte vector is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.inner.ct_eq(&other.inner).into()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn secret_string_never_leaks_through_debug_or_display() {
        let secret = SecretString::new("sk-live-super-sensitive-999");
        let debug = format!("{secret:?}");
        let display = format!("{secret}");
        assert!(!debug.contains("sk-live"));
        assert!(!display.contains("sk-live"));
        assert_eq!(display, "[REDACTED]");
        assert_eq!(secret.expose_secret(), "sk-live-super-sensitive-999");
        assert_eq!(secret.len(), 27);
        assert!(!secret.is_empty());
        assert!(SecretString::new("").is_empty());
    }

    #[test]
    fn secret_bytes_never_leaks_through_debug_or_display() {
        let secret = SecretBytes::new(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(secret.len(), 4);
        assert!(!secret.is_empty());
        assert!(SecretBytes::new(Vec::new()).is_empty());
    }

    #[test]
    fn equality_matches_contents() {
        assert_eq!(SecretString::new("abc"), SecretString::new("abc"));
        assert_ne!(SecretString::new("abc"), SecretString::new("abd"));
        assert_ne!(SecretString::new("abc"), SecretString::new("abcd"));
        assert_eq!(SecretBytes::new(vec![1, 2]), SecretBytes::new(vec![1, 2]));
        assert_ne!(SecretBytes::new(vec![1, 2]), SecretBytes::new(vec![1, 3]));
        assert_ne!(SecretBytes::new(vec![1, 2]), SecretBytes::new(vec![1]));
    }

    #[test]
    fn clones_are_redacted_and_equal() {
        let secret = SecretString::new("clone-me-not");
        let cloned = secret.clone();
        assert_eq!(secret, cloned);
        assert_eq!(format!("{cloned:?}"), "SecretString([REDACTED])");
    }
}
