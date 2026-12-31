//! Hardened HTTP plumbing shared by the cloud providers.
//!
//! Everything in this module exists because provider base URLs and
//! provider responses are both attack surface:
//!
//! - [`validate_endpoint_url`] only accepts canonical `https://`
//!   endpoints, plus exact-loopback `http://` endpoints when the
//!   operator explicitly opts in. Userinfo, query strings, fragments,
//!   whitespace/control characters, non-canonical IP forms
//!   (`127.1`, `0x7f.1`, octal, single-integer), trailing-dot hosts,
//!   and invalid ports are all rejected before parsing, so the URL
//!   that is validated is byte-for-byte the URL that is dialled (no
//!   parser-differential SSRF).
//! - [`build_http_client`] disables redirects (a redirect could
//!   bounce an authenticated request at an internal service or a
//!   different origin) and disables proxies (an environment proxy
//!   must not silently intercept API keys), and bounds the whole
//!   request, body included, with a timeout.
//! - Response bodies are read through a hard byte cap while
//!   streaming; an unbounded `resp.text()` is never used. Error
//!   bodies contribute only a sanitised, length-capped snippet to
//!   error messages, and callers must never pass headers or
//!   credentials as that snippet.
//!
//! DNS resolution is deliberately out of scope: a base URL is
//! operator configuration, and a public hostname that resolves to a
//! private address is an operator/DNS problem this layer cannot
//! distinguish from a legitimate internal gateway. What this layer
//! guarantees is that the configured URL cannot be smuggled into a
//! different scheme, host, or credential than the one written down.

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::Duration;

use getrusty_ai::caps;
use getrusty_ai::types::{MAX_ID_BYTES, validate_tool_name};
use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, Retryability, RustyError,
    SecretString, ShutdownToken,
};
use serde_json::Value;

/// Maximum accepted length, in bytes, of a provider base URL.
pub const MAX_BASE_URL_BYTES: usize = 2048;
/// Hard cap on a successful response body, enforced while streaming.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes of an error body retained for diagnostics before
/// snippet extraction. The rest is never read into memory.
pub const MAX_ERROR_BODY_BYTES: usize = 4096;
/// Maximum length, in bytes, of the sanitised error-body snippet
/// embedded in an error message.
pub const ERROR_SNIPPET_BYTES: usize = 512;
/// Maximum length, in characters, of a base64 media payload or a
/// `data:` media URL accepted in a request (roughly 12 MiB of
/// decoded media). Bounds request size before it is serialised.
pub const MAX_MEDIA_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of tool calls accepted from one response.
pub const MAX_TOOL_CALLS: usize = 64;
/// Maximum length, in bytes, of one tool call's arguments JSON.
pub const MAX_TOOL_ARGUMENTS_BYTES: usize = 256 * 1024;
/// Maximum size of one SSE frame, excluding its separator.
pub const MAX_SSE_FRAME_BYTES: usize = 64 * 1024;

/// Shortest accepted request timeout.
pub const MIN_TIMEOUT: Duration = Duration::from_secs(1);
/// Longest accepted request timeout.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(600);
/// Default request timeout used by the config constructors.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// Whether an endpoint is on this machine or a remote service.
///
/// Determined purely by the host, never by the scheme: an
/// `https://127.0.0.1` endpoint is [`EndpointLocality::Local`] (it
/// is a local server that happens to speak TLS), and an
/// `http://` endpoint can only ever be local because plaintext to
/// a remote host is rejected outright. Locality drives the
/// `ai.execution.local` / `ai.execution.cloud` capability and
/// whether an API key may be omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EndpointLocality {
    /// Exact loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
    Local,
    /// Any other host.
    Cloud,
}

/// A base URL that passed [`validate_endpoint_url`], together with
/// its locality. Providers store this and build request URLs from
/// [`ValidatedEndpoint::base_url`] only, never from the raw string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    base_url: String,
    locality: EndpointLocality,
}

impl ValidatedEndpoint {
    /// The canonical base URL, with no trailing slash, query,
    /// fragment, or userinfo. Append `/path` to build request URLs.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Whether this endpoint is local or cloud; see
    /// [`EndpointLocality`].
    #[must_use]
    pub const fn locality(&self) -> EndpointLocality {
        self.locality
    }
}

fn config_error(message: impl Into<String>) -> RustyError {
    RustyError::new(ErrorKind::Configuration, message)
}

/// Validates a provider base URL and classifies its locality.
///
/// Rules, all enforced on the raw string before parsing so nothing
/// is silently normalised into a different endpoint:
///
/// - length at most [`MAX_BASE_URL_BYTES`]; no whitespace, control
///   characters, or backslashes anywhere;
/// - scheme exactly lowercase `https://`, or `http://` only when
///   `allow_insecure_loopback` is set *and* the host is exactly
///   `localhost`, `127.0.0.1`, or `[::1]` (uppercase schemes are
///   rejected: config must be written canonically);
/// - no userinfo (`user:pass@`), no query string (query strings are
///   where API keys get smuggled into logs), no fragment;
/// - host is ASCII, has no trailing dot, no empty/underscore
///   labels, and IP literals are canonical: dotted-quad IPv4 with
///   no leading zeros, or bracketed IPv6. Shorthand forms such as
///   `127.1`, `0x7f.1`, `0177.0.0.1`, and `2130706433` are
///   rejected even though some parsers resolve them to loopback.
///   IPv4-mapped IPv6 (`::ffff:127.0.0.1`), the unspecified
///   addresses, multicast, and broadcast are rejected;
/// - an explicit port, if present, is decimal with no leading
///   zeros and within `1..=65535`.
///
/// A path prefix such as `https://gateway.example/v1` is allowed
/// and preserved. Hostname case is insignificant (DNS semantics)
/// and is lowercased by parsing; locality classification uses the
/// lowercased host, so `LOCALHOST` is local — and still requires
/// the loopback opt-in over plaintext.
///
/// # Errors
/// Returns [`ErrorKind::Configuration`] describing the first rule
/// violated. The offending URL is never echoed into the message:
/// it may contain a credential the caller pasted by mistake.
pub fn validate_endpoint_url(
    raw: &str,
    allow_insecure_loopback: bool,
) -> Result<ValidatedEndpoint> {
    if raw.is_empty() || raw.len() > MAX_BASE_URL_BYTES {
        return Err(config_error(format!(
            "base_url must be 1..={MAX_BASE_URL_BYTES} bytes"
        )));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(config_error(
            "base_url must not contain whitespace, control characters, or backslashes",
        ));
    }
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(config_error(
            "base_url must start with lowercase https:// (or http:// for opted-in loopback)",
        ));
    };
    if rest.contains('#') {
        return Err(config_error("base_url must not contain a fragment"));
    }
    if rest.contains('?') {
        return Err(config_error(
            "base_url must not contain a query string; credentials belong in the api_key field",
        ));
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path = &rest[authority_end..];
    if authority.is_empty() {
        return Err(config_error("base_url must contain a host"));
    }
    if authority.contains('@') {
        return Err(config_error(
            "base_url must not contain userinfo; credentials belong in the api_key field",
        ));
    }
    if authority.contains('%') {
        return Err(config_error(
            "base_url authority must not contain percent-encoding or zone ids",
        ));
    }
    if !authority.is_ascii() {
        return Err(config_error(
            "base_url host must be ASCII (use punycode for internationalised names)",
        ));
    }
    let (host, port) = split_authority(authority)?;
    if let Some(port) = port {
        validate_port(port)?;
    }
    let locality = classify_host(host)?;
    if scheme == "http" {
        let exact_loopback = matches!(
            host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "[::1]"
        );
        if !allow_insecure_loopback || !exact_loopback {
            return Err(config_error(
                "plaintext http:// base_url is only allowed for exact loopback hosts \
                 (localhost, 127.0.0.1, [::1]) with allow_insecure_loopback enabled",
            ));
        }
    }
    if path.contains("//") {
        return Err(config_error(
            "base_url path must not contain empty segments",
        ));
    }
    // The raw string passed every lexical rule; parse it with the
    // same parser reqwest will use and keep only the canonical
    // form, so validation and dialling can never disagree.
    let parsed =
        reqwest::Url::parse(raw).map_err(|_| config_error("base_url is not a valid URL"))?;
    if parsed.username() != ""
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.host_str().is_none()
    {
        return Err(config_error("base_url failed canonical validation"));
    }
    if parsed.port() == Some(0) {
        return Err(config_error("base_url port must not be zero"));
    }
    let canonical = parsed.as_str().trim_end_matches('/').to_string();
    Ok(ValidatedEndpoint {
        base_url: canonical,
        locality,
    })
}

/// Splits `host`, `host:port`, `[ipv6]`, or `[ipv6]:port`.
fn split_authority(authority: &str) -> Result<(&str, Option<&str>)> {
    if let Some(stripped) = authority.strip_prefix('[') {
        let Some(close) = stripped.find(']') else {
            return Err(config_error(
                "base_url IPv6 host is missing a closing bracket",
            ));
        };
        let host = &authority[..close + 2];
        let tail = &authority[close + 2..];
        if tail.is_empty() {
            Ok((host, None))
        } else if let Some(port) = tail.strip_prefix(':') {
            Ok((host, Some(port)))
        } else {
            Err(config_error(
                "base_url authority is malformed after IPv6 host",
            ))
        }
    } else {
        match authority.matches(':').count() {
            0 => Ok((authority, None)),
            1 => {
                let Some((host, port)) = authority.split_once(':') else {
                    return Err(config_error("base_url authority is malformed"));
                };
                Ok((host, Some(port)))
            }
            _ => Err(config_error(
                "base_url host contains multiple colons; bracket IPv6 literals",
            )),
        }
    }
}

fn validate_port(port: &str) -> Result<()> {
    let valid = !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && !(port.len() > 1 && port.starts_with('0'));
    if !valid {
        return Err(config_error(
            "base_url port must be decimal with no leading zeros",
        ));
    }
    let value: u32 = port
        .parse()
        .map_err(|_| config_error("base_url port is not a number"))?;
    if value == 0 || value > 65535 {
        return Err(config_error("base_url port must be within 1..=65535"));
    }
    Ok(())
}

/// Classifies a raw host (bracketed for IPv6) and rejects
/// non-canonical or dangerous literal forms.
fn classify_host(host: &str) -> Result<EndpointLocality> {
    if host.is_empty() {
        return Err(config_error("base_url must contain a host"));
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let addr: std::net::Ipv6Addr = inner
            .parse()
            .map_err(|_| config_error("base_url IPv6 host is not a valid IPv6 literal"))?;
        if addr.is_unspecified() || addr.is_multicast() {
            return Err(config_error(
                "base_url host must not be the unspecified or a multicast address",
            ));
        }
        // ::ffff:a.b.c.d and ::a.b.c.d can reach IPv4 loopback on
        // dual-stack sockets while looking like neither form.
        if addr.to_ipv4_mapped().is_some()
            || (addr.segments()[..6] == [0; 6] && addr != std::net::Ipv6Addr::LOCALHOST)
        {
            return Err(config_error(
                "base_url host must not be an IPv4-mapped or IPv4-compatible IPv6 address",
            ));
        }
        return Ok(if addr.is_loopback() {
            EndpointLocality::Local
        } else {
            EndpointLocality::Cloud
        });
    }
    let lower = host.to_ascii_lowercase();
    if lower.ends_with('.') {
        return Err(config_error(
            "base_url host must not end with a trailing dot",
        ));
    }
    if lower == "localhost" {
        return Ok(EndpointLocality::Local);
    }
    if looks_like_ip_literal(&lower) {
        return classify_ipv4_literal(&lower);
    }
    // DNS name: dot-separated labels of [a-z0-9-], not starting or
    // ending with a hyphen, total length bounded by DNS rules.
    if lower.len() > 253 {
        return Err(config_error("base_url host exceeds 253 bytes"));
    }
    for label in lower.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(config_error(
                "base_url host is not a valid DNS name (labels must be [a-z0-9-])",
            ));
        }
    }
    Ok(EndpointLocality::Cloud)
}

/// True when the host could be interpreted as an IP literal by
/// *some* parser: all-numeric/hex labels, `0x` prefixes, or a
/// single integer. Such hosts must then be canonical dotted-quad.
fn looks_like_ip_literal(lower: &str) -> bool {
    lower.split('.').all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label.strip_prefix("0x").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                }))
    })
}

fn classify_ipv4_literal(lower: &str) -> Result<EndpointLocality> {
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() != 4 {
        return Err(config_error(
            "base_url IP host must be a canonical dotted-quad IPv4 address",
        ));
    }
    let mut octets = [0u8; 4];
    for (slot, part) in octets.iter_mut().zip(&parts) {
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(config_error(
                "base_url IPv4 octets must be decimal with no leading zeros",
            ));
        }
        *slot = part
            .parse()
            .map_err(|_| config_error("base_url IPv4 octet exceeds 255"))?;
    }
    let addr = std::net::Ipv4Addr::from(octets);
    if addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
        return Err(config_error(
            "base_url host must not be the unspecified, multicast, or broadcast address",
        ));
    }
    Ok(if addr.is_loopback() {
        EndpointLocality::Local
    } else {
        EndpointLocality::Cloud
    })
}

/// Builds the HTTP client used by every provider in this crate.
///
/// Redirects are disabled: a 3xx response is returned to the
/// caller and classified as an error, never followed, so an
/// authenticated request cannot be bounced to a different origin
/// or an internal service. Proxies are disabled so environment
/// proxy variables cannot silently intercept API keys. The timeout
/// covers connect, request, and reading the response body.
///
/// # Errors
/// Returns [`ErrorKind::Configuration`] if `timeout` is outside
/// [`MIN_TIMEOUT`]..=[`MAX_TIMEOUT`] or the client cannot be built
/// (for example, TLS initialisation failure).
pub fn build_http_client(timeout: Duration) -> Result<reqwest::Client> {
    validate_timeout(timeout)?;
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(30)))
        .user_agent(concat!("getrusty-ai-cloud/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| config_error("failed to build HTTP client").with_source(err))
}

/// Sanitises an error-body snippet for inclusion in an error
/// message: control characters (including CR/LF, so a hostile body
/// cannot forge log lines) are replaced with spaces, and the
/// result is capped at [`ERROR_SNIPPET_BYTES`] on a char boundary.
///
/// This function cannot know any secret; callers must pass only
/// response-body text, never headers or credentials. Providers in
/// this crate additionally scrub their exact API key out of the
/// body before calling it.
#[must_use]
pub fn sanitize_snippet(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(ERROR_SNIPPET_BYTES));
    for ch in raw.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.len() + ch.len_utf8() > ERROR_SNIPPET_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

/// Classifies a non-success HTTP status into a [`RustyError`],
/// embedding a sanitised snippet of the response body.
///
/// Retryability is the contract the router depends on:
/// client/config errors (400/404/422 and other 4xx, 401/403) are
/// non-retryable so a bad or unauthorised request is not leaked to
/// fallback providers; 408 and 5xx are retryable; 402/429 are
/// [`Retryability::FallbackRecommended`]. A 3xx status means the
/// endpoint tried to redirect an authenticated request, which this
/// crate never follows, so it is a non-retryable upstream failure.
///
/// `body_snippet` must be response-body text only — never headers,
/// never credentials (see [`sanitize_snippet`]).
#[must_use]
pub fn classify_http_status(status: u16, body_snippet: &str) -> RustyError {
    let snippet = sanitize_snippet(body_snippet);
    let detail = if snippet.is_empty() {
        String::new()
    } else {
        format!(": {snippet}")
    };
    let (kind, retryability, label) = match status {
        401 | 403 => (
            ErrorKind::PermissionDenied,
            Retryability::NonRetryable,
            "provider rejected the credentials",
        ),
        402 | 429 => (
            ErrorKind::ResourceExhausted,
            Retryability::FallbackRecommended,
            "provider quota or rate limit exhausted",
        ),
        408 => (
            ErrorKind::Timeout,
            Retryability::Retryable,
            "provider timed out the request",
        ),
        300..=399 => (
            ErrorKind::UpstreamFailure,
            Retryability::NonRetryable,
            "provider attempted a redirect, which is never followed for authenticated requests",
        ),
        500..=599 => (
            ErrorKind::UpstreamFailure,
            Retryability::Retryable,
            "provider returned a server error",
        ),
        // Includes 400/404/409/413/422: the request itself is wrong.
        400..=499 => (
            ErrorKind::InvalidInput,
            Retryability::NonRetryable,
            "provider rejected the request",
        ),
        _ => (
            ErrorKind::UpstreamFailure,
            Retryability::NonRetryable,
            "provider returned an unexpected status",
        ),
    };
    RustyError::new(kind, format!("{label} (HTTP {status}){detail}"))
        .with_retryability(retryability)
}

/// Classifies a transport-level reqwest failure (no HTTP response
/// was received, or the body stream broke).
///
/// The reqwest error's own message is deliberately not copied into
/// the result: it can embed the request URL, and error messages
/// end up in routing audit trails. Only the failure category is
/// reported.
#[must_use]
pub fn classify_transport_error(err: &reqwest::Error) -> RustyError {
    if err.is_timeout() {
        RustyError::new(ErrorKind::Timeout, "request to provider timed out")
            .with_retryability(Retryability::Retryable)
    } else if err.is_connect() {
        RustyError::new(
            ErrorKind::UpstreamFailure,
            "could not connect to provider endpoint",
        )
        .with_retryability(Retryability::Retryable)
    } else if err.is_redirect() {
        RustyError::new(
            ErrorKind::UpstreamFailure,
            "provider attempted a redirect, which is never followed",
        )
        .with_retryability(Retryability::NonRetryable)
    } else if err.is_body() || err.is_decode() {
        RustyError::new(
            ErrorKind::UpstreamFailure,
            "provider response body stream failed",
        )
        .with_retryability(Retryability::Retryable)
    } else if err.is_request() || err.is_builder() {
        RustyError::new(
            ErrorKind::Configuration,
            "provider request could not be constructed",
        )
        .with_retryability(Retryability::NonRetryable)
    } else {
        RustyError::new(ErrorKind::UpstreamFailure, "provider transport failure")
            .with_retryability(Retryability::Retryable)
    }
}

// ---------------------------------------------------------------------------
// Crate-internal shared helpers
// ---------------------------------------------------------------------------

/// Validates a provider id / model id: non-empty, bounded, ASCII
/// graphic only (no whitespace or control characters, so the value
/// can never smuggle header or log injection).
pub(crate) fn validate_label(field: &str, value: &str, max_bytes: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(config_error(format!(
            "{field} must be 1..={max_bytes} bytes"
        )));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(config_error(format!(
            "{field} must contain only printable ASCII with no whitespace"
        )));
    }
    Ok(())
}

/// Validates an API key before it is ever placed in a header:
/// non-empty, bounded, printable ASCII with no whitespace (CR/LF
/// header injection is impossible by construction).
pub(crate) fn validate_api_key(key: &SecretString) -> Result<()> {
    let exposed = key.expose_secret();
    if exposed.is_empty() || exposed.len() > 8192 {
        return Err(config_error("api_key must be 1..=8192 bytes"));
    }
    if !exposed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(config_error(
            "api_key must contain only printable ASCII with no whitespace",
        ));
    }
    Ok(())
}

/// Validates a configured timeout against the supported bounds.
pub(crate) fn validate_timeout(timeout: Duration) -> Result<()> {
    if timeout < MIN_TIMEOUT || timeout > MAX_TIMEOUT {
        return Err(config_error(format!(
            "timeout must be within {}s..={}s",
            MIN_TIMEOUT.as_secs(),
            MAX_TIMEOUT.as_secs()
        )));
    }
    Ok(())
}

/// Removes every occurrence of `secret` from `text`. Used on error
/// bodies: a misbehaving provider that echoes the credential back
/// must not get it written into our error messages or logs.
pub(crate) fn scrub_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() && text.contains(secret) => {
            text.replace(secret, "[REDACTED]")
        }
        _ => text.to_string(),
    }
}

/// Appends one streamed chunk under a hard cap. Factored out of the
/// read loop so the cap logic is unit-testable without a socket.
pub(crate) fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) -> Result<()> {
    if buf.len().saturating_add(chunk.len()) > cap {
        return Err(RustyError::new(
            ErrorKind::UpstreamFailure,
            format!("provider response body exceeds {cap} byte cap"),
        )
        .with_retryability(Retryability::NonRetryable));
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Sends a prepared JSON request and returns the success body
/// bytes, enforcing every guard in this module: status
/// classification, capped streaming reads (with a `Content-Length`
/// pre-check), and API-key scrubbing of error snippets.
///
/// `api_key` is used only to scrub the error body; it is never
/// logged or embedded in an error.
pub(crate) async fn send_json(
    request: reqwest::RequestBuilder,
    api_key: Option<&SecretString>,
) -> Result<Vec<u8>> {
    let mut response = request
        .send()
        .await
        .map_err(|err| classify_transport_error(&err))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        // Error path: read only enough for a snippet, then stop.
        // The remainder of a hostile body is never buffered.
        let mut buf: Vec<u8> = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            let room = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
            if room == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if buf.len() >= MAX_ERROR_BODY_BYTES {
                break;
            }
        }
        let body = String::from_utf8_lossy(&buf);
        let scrubbed = scrub_secret(&body, api_key.map(SecretString::expose_secret));
        #[cfg(feature = "tracing")]
        tracing::warn!(status, "provider returned non-success status");
        return Err(classify_http_status(status, &scrubbed));
    }
    if let Some(length) = response.content_length()
        && length > MAX_RESPONSE_BYTES as u64
    {
        return Err(RustyError::new(
            ErrorKind::UpstreamFailure,
            format!(
                "provider response Content-Length {length} exceeds {MAX_RESPONSE_BYTES} byte cap"
            ),
        )
        .with_retryability(Retryability::NonRetryable));
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => append_capped(&mut buf, &chunk, MAX_RESPONSE_BYTES)?,
            Ok(None) => break,
            Err(err) => return Err(classify_transport_error(&err)),
        }
    }
    Ok(buf)
}

/// Sends a streaming JSON request and validates its status and
/// advertised response size before exposing the body reader.
pub(crate) async fn send_sse(
    request: reqwest::RequestBuilder,
    api_key: Option<&SecretString>,
) -> Result<reqwest::Response> {
    let mut response = request
        .send()
        .await
        .map_err(|err| classify_transport_error(&err))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let mut buf: Vec<u8> = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            let room = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
            if room == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if buf.len() >= MAX_ERROR_BODY_BYTES {
                break;
            }
        }
        let body = String::from_utf8_lossy(&buf);
        let scrubbed = scrub_secret(&body, api_key.map(SecretString::expose_secret));
        return Err(classify_http_status(status, &scrubbed));
    }
    if let Some(length) = response.content_length()
        && length > MAX_RESPONSE_BYTES as u64
    {
        return Err(RustyError::new(
            ErrorKind::UpstreamFailure,
            format!(
                "provider streaming response Content-Length {length} exceeds {MAX_RESPONSE_BYTES} byte cap"
            ),
        )
        .with_retryability(Retryability::NonRetryable));
    }
    Ok(response)
}

/// A parsed server-sent event. Unknown SSE fields are intentionally
/// ignored, while `data` is kept verbatim for provider-specific JSON
/// decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Optional SSE `event` field.
    pub event: Option<String>,
    /// Joined SSE `data` fields.
    pub data: String,
}

/// Incremental SSE body parser with total-response and per-frame caps.
pub(crate) struct SseReader {
    response: reqwest::Response,
    shutdown: ShutdownToken,
    buffered: Vec<u8>,
    received_bytes: usize,
    ended: bool,
}

impl SseReader {
    pub(crate) fn new(response: reqwest::Response, shutdown: ShutdownToken) -> Self {
        Self {
            response,
            shutdown,
            buffered: Vec::new(),
            received_bytes: 0,
            ended: false,
        }
    }

    pub(crate) async fn next_event(&mut self) -> Result<Option<SseEvent>> {
        loop {
            if self.shutdown.is_cancelled() {
                return Err(stream_cancelled());
            }
            if let Some(frame) = take_sse_frame(&mut self.buffered)? {
                let event = parse_sse_frame(&frame)?;
                if !event.data.is_empty() {
                    return Ok(Some(event));
                }
                continue;
            }
            if self.buffered.len() > MAX_SSE_FRAME_BYTES {
                return Err(sse_failure("provider SSE frame exceeds the frame-size cap"));
            }
            if self.ended {
                if self.buffered.is_empty() {
                    return Ok(None);
                }
                return Err(sse_failure(
                    "provider SSE stream ended with a truncated frame",
                ));
            }

            let Some(chunk) = self.next_chunk().await? else {
                self.ended = true;
                continue;
            };
            self.received_bytes = self.received_bytes.saturating_add(chunk.len());
            if self.received_bytes > MAX_RESPONSE_BYTES {
                return Err(sse_failure(
                    "provider streaming response exceeds the total body-size cap",
                ));
            }
            self.buffered.extend_from_slice(&chunk);
        }
    }

    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let response = &mut self.response;
        let shutdown = self.shutdown.clone();
        let mut chunk = Box::pin(response.chunk());
        let mut cancelled = Box::pin(shutdown.cancelled());
        poll_fn(move |cx| {
            if cancelled.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(stream_cancelled()));
            }
            match chunk.as_mut().poll(cx) {
                Poll::Ready(Ok(Some(bytes))) => Poll::Ready(Ok(Some(bytes.to_vec()))),
                Poll::Ready(Ok(None)) => Poll::Ready(Ok(None)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(classify_transport_error(&error))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }
}

fn take_sse_frame(buffered: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let lf = buffered.windows(2).position(|window| window == b"\n\n");
    let crlf = buffered
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| (index, 4));
    let delimiter = match (lf.map(|index| (index, 2)), crlf) {
        (Some(lf), Some(crlf)) => Some(if lf.0 <= crlf.0 { lf } else { crlf }),
        (Some(lf), None) => Some(lf),
        (None, Some(crlf)) => Some(crlf),
        (None, None) => None,
    };
    let Some((index, separator_len)) = delimiter else {
        return Ok(None);
    };
    if index > MAX_SSE_FRAME_BYTES {
        return Err(sse_failure("provider SSE frame exceeds the frame-size cap"));
    }
    let frame_len = index + separator_len;
    let frame: Vec<u8> = buffered.drain(..frame_len).collect();
    Ok(Some(frame[..index].to_vec()))
}

/// Parses one bounded server-sent-event frame.
///
/// Input is required to be UTF-8 and is interpreted as untrusted
/// provider output. Unknown fields are ignored; malformed frames
/// return a structured upstream-failure error.
///
/// # Errors
/// Returns [`ErrorKind::UpstreamFailure`] when `frame` is not UTF-8.
pub fn parse_sse_frame(frame: &[u8]) -> Result<SseEvent> {
    let text = std::str::from_utf8(frame)
        .map_err(|_| sse_failure("provider SSE frame is not valid UTF-8"))?;
    let mut event = None;
    let mut data = Vec::new();
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with(':') || line.is_empty() {
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event = Some(value.to_string()),
            "data" => data.push(value),
            _ => {}
        }
    }
    Ok(SseEvent {
        event,
        data: data.join("\n"),
    })
}

fn sse_failure(message: &str) -> RustyError {
    RustyError::new(ErrorKind::UpstreamFailure, message.to_string())
        .with_retryability(Retryability::NonRetryable)
}

fn stream_cancelled() -> RustyError {
    RustyError::new(ErrorKind::Cancelled, "provider streaming was cancelled")
}

/// Parses a response body as JSON, mapping malformed payloads to a
/// non-retryable upstream failure (retrying the identical request
/// against a provider speaking garbage is not useful; the router
/// may still fall back on other error kinds).
pub(crate) fn parse_json_body(body: &[u8]) -> Result<Value> {
    serde_json::from_slice(body).map_err(|_| {
        RustyError::new(
            ErrorKind::UpstreamFailure,
            "provider response body is not valid JSON",
        )
        .with_retryability(Retryability::NonRetryable)
    })
}

/// Extracts a provider `{"error": {"message": ...}}` payload that
/// arrived with a success status (some OpenAI-compatible servers
/// do this), returning a classified error with a sanitised,
/// secret-scrubbed message.
pub(crate) fn embedded_error(value: &Value, api_key: Option<&SecretString>) -> Option<RustyError> {
    let error = value.get("error")?;
    if error.is_null() {
        return None;
    }
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| error.as_str())
        .unwrap_or("provider reported an error");
    let scrubbed = scrub_secret(message, api_key.map(SecretString::expose_secret));
    Some(
        RustyError::new(
            ErrorKind::UpstreamFailure,
            format!(
                "provider reported an error: {}",
                sanitize_snippet(&scrubbed)
            ),
        )
        .with_retryability(Retryability::NonRetryable),
    )
}

/// Validates one decoded tool call's shape before it is wrapped in
/// `Untrusted`: bounded id with no control characters, a tool name
/// matching the shared `[a-z0-9_-]{1,64}` rule, and bounded
/// arguments. A provider emitting malformed tool calls is an
/// upstream failure, not something to pass downstream.
pub(crate) fn validate_decoded_tool_call(
    call_id: &str,
    name: &str,
    arguments_json: &str,
) -> Result<()> {
    let upstream = |msg: &str| {
        RustyError::new(ErrorKind::UpstreamFailure, msg.to_string())
            .with_retryability(Retryability::NonRetryable)
    };
    if call_id.is_empty() || call_id.len() > MAX_ID_BYTES || call_id.chars().any(char::is_control) {
        return Err(upstream("provider tool call has a missing or malformed id"));
    }
    if validate_tool_name(name).is_err() {
        return Err(upstream("provider tool call has a malformed tool name"));
    }
    if arguments_json.len() > MAX_TOOL_ARGUMENTS_BYTES {
        return Err(upstream("provider tool call arguments exceed size cap"));
    }
    Ok(())
}

/// Checks a media part before encoding: the media type must match
/// the part kind (`image/*`), and inline payloads / `data:` URLs
/// are size-capped. `CompletionRequest::validate` has already
/// checked media-type shape, the `https:`/`data:` scheme, and
/// base64 alphabet; this adds the provider-side bounds so a data
/// URI is never built from an unvalidated media type.
pub(crate) fn check_media(
    kind_prefix: &str,
    media_type: &str,
    source: &getrusty_ai::MediaSource,
) -> Result<()> {
    if !media_type.starts_with(kind_prefix) {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("media_type '{media_type}' does not match its content part kind"),
        ));
    }
    let payload_len = match source {
        getrusty_ai::MediaSource::Base64(payload) => payload.len(),
        getrusty_ai::MediaSource::Url(url) if url.starts_with("data:") => url.len(),
        _ => 0,
    };
    if payload_len > MAX_MEDIA_PAYLOAD_BYTES {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("inline media payload exceeds {MAX_MEDIA_PAYLOAD_BYTES} byte cap"),
        ));
    }
    Ok(())
}

/// Builds the honest capability set shared by both providers.
/// Streaming is available; grammar-constrained decoding and audio
/// are unavailable. Vision / JSON-schema / tool-calling follow the
/// config flags; execution locality follows the validated endpoint.
pub(crate) fn build_capabilities(
    locality: EndpointLocality,
    supports_vision: bool,
    supports_json_schema: bool,
    supports_tools: bool,
) -> CapabilitySet {
    let mut set = CapabilitySet::new();
    let mut insert = |id: &str, available: bool, reason: &str| {
        if let Ok(id) = CapabilityId::parse(id) {
            let descriptor = if available {
                CapabilityDescriptor::available(id)
            } else {
                CapabilityDescriptor::unavailable(id, reason.to_string())
            };
            set.insert(descriptor);
        }
    };
    insert(caps::TEXT_COMPLETION, true, "");
    insert(
        caps::MODALITY_VISION,
        supports_vision,
        "disabled in provider config",
    );
    insert(
        caps::JSON_SCHEMA,
        supports_json_schema,
        "not supported by this provider",
    );
    insert(
        caps::TOOL_CALLING,
        supports_tools,
        "disabled in provider config",
    );
    insert(
        caps::MODALITY_AUDIO,
        false,
        "audio input is not implemented",
    );
    insert(caps::STREAMING, true, "");
    insert(
        caps::GRAMMAR_CONSTRAINED,
        false,
        "grammar-constrained decoding is not implemented",
    );
    insert(
        caps::EXECUTION_LOCAL,
        locality == EndpointLocality::Local,
        "endpoint is not loopback",
    );
    insert(
        caps::EXECUTION_CLOUD,
        locality == EndpointLocality::Cloud,
        "endpoint is loopback",
    );
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locality(raw: &str, allow: bool) -> Option<EndpointLocality> {
        validate_endpoint_url(raw, allow).ok().map(|e| e.locality())
    }

    #[test]
    fn accepts_canonical_https_and_path_prefix() -> Result<()> {
        let endpoint = validate_endpoint_url("https://api.example.com/v1/", false)?;
        assert_eq!(endpoint.base_url(), "https://api.example.com/v1");
        assert_eq!(endpoint.locality(), EndpointLocality::Cloud);
        let endpoint = validate_endpoint_url("https://API.Example.COM:8443", false)?;
        assert_eq!(endpoint.base_url(), "https://api.example.com:8443");
        Ok(())
    }

    #[test]
    fn https_to_loopback_is_local_without_opt_in() {
        // Locality follows the host, not the scheme.
        assert_eq!(
            locality("https://127.0.0.1:8443", false),
            Some(EndpointLocality::Local)
        );
        assert_eq!(
            locality("https://localhost", false),
            Some(EndpointLocality::Local)
        );
        assert_eq!(
            locality("https://[::1]", false),
            Some(EndpointLocality::Local)
        );
        // The wider 127/8 loopback range is local over TLS...
        assert_eq!(
            locality("https://127.0.0.2", false),
            Some(EndpointLocality::Local)
        );
    }

    #[test]
    fn plaintext_only_exact_loopback_with_opt_in() {
        for raw in [
            "http://localhost:11434",
            "http://127.0.0.1:11434/v1",
            "http://[::1]:11434",
            "http://LOCALHOST:11434",
        ] {
            assert_eq!(locality(raw, true), Some(EndpointLocality::Local), "{raw}");
            assert!(validate_endpoint_url(raw, false).is_err(), "{raw}");
        }
        // ...but plaintext requires the exact host, not the range.
        assert!(validate_endpoint_url("http://127.0.0.2:11434", true).is_err());
        assert!(validate_endpoint_url("http://api.example.com", true).is_err());
        assert!(validate_endpoint_url("http://192.168.1.10:11434", true).is_err());
    }

    #[test]
    fn rejects_smuggled_or_noncanonical_urls() {
        for raw in [
            "",
            "api.example.com",
            "HTTPS://api.example.com", // uppercase scheme: canonical form required
            "Https://api.example.com",
            "ftp://api.example.com",
            "https://user:pass@api.example.com",
            "https://api.example.com?api_key=secret",
            "https://api.example.com/v1?x=1",
            "https://api.example.com#frag",
            "https://api.example.com ",
            " https://api.example.com",
            "https://api.example.com/\n",
            "https://api.example.com\\@evil.example",
            "https://",
            "https:///v1",
            "https://:443",
            "https://api.example.com:0",
            "https://api.example.com:65536",
            "https://api.example.com:0443",
            "https://api.example.com:https",
            "https://api.example.com:",
            "https://localhost./",
            "https://api.example.com./",
            "https://127.1",
            "http://127.1:11434",
            "https://0x7f.0.0.1",
            "https://0x7f.1",
            "https://0177.0.0.1",
            "https://2130706433",
            "https://127.0.0.1.5",
            "https://256.0.0.1",
            "https://0.0.0.0",
            "https://255.255.255.255",
            "https://224.0.0.1",
            "https://[::]",
            "https://[::ffff:127.0.0.1]",
            "https://[0:0:0:0:0:ffff:7f00:1]",
            "https://[::1%25lo]",
            "https://api_example.com",
            "https://-api.example.com",
            "https://api-.example.com",
            "https://api..example.com",
            "https://.api.example.com",
            "https://api.example.com//v1",
            "https://éxample.com",
        ] {
            assert!(
                validate_endpoint_url(raw, true).is_err(),
                "expected rejection: {raw:?}"
            );
        }
    }

    #[test]
    fn url_errors_never_echo_the_url() {
        let err = validate_endpoint_url("https://api.example.com?api_key=sk-secret", false);
        assert!(err.is_err());
        if let Err(err) = err {
            assert_eq!(err.kind(), ErrorKind::Configuration);
            assert!(!err.message().contains("sk-secret"));
        }
    }

    #[test]
    fn status_classification_table() {
        let cases = [
            (400, ErrorKind::InvalidInput, Retryability::NonRetryable),
            (404, ErrorKind::InvalidInput, Retryability::NonRetryable),
            (422, ErrorKind::InvalidInput, Retryability::NonRetryable),
            (418, ErrorKind::InvalidInput, Retryability::NonRetryable),
            (401, ErrorKind::PermissionDenied, Retryability::NonRetryable),
            (403, ErrorKind::PermissionDenied, Retryability::NonRetryable),
            (408, ErrorKind::Timeout, Retryability::Retryable),
            (
                429,
                ErrorKind::ResourceExhausted,
                Retryability::FallbackRecommended,
            ),
            (
                402,
                ErrorKind::ResourceExhausted,
                Retryability::FallbackRecommended,
            ),
            (500, ErrorKind::UpstreamFailure, Retryability::Retryable),
            (503, ErrorKind::UpstreamFailure, Retryability::Retryable),
            (302, ErrorKind::UpstreamFailure, Retryability::NonRetryable),
            (307, ErrorKind::UpstreamFailure, Retryability::NonRetryable),
        ];
        for (status, kind, retryability) in cases {
            let err = classify_http_status(status, "detail");
            assert_eq!(err.kind(), kind, "status {status}");
            assert_eq!(err.retryability(), retryability, "status {status}");
            assert!(err.message().contains(&status.to_string()));
        }
    }

    #[test]
    fn snippet_sanitisation_strips_controls_and_caps() {
        let hostile = format!("bad\r\nFAKE LOG LINE\u{1b}[31m{}", "x".repeat(2000));
        let snippet = sanitize_snippet(&hostile);
        assert!(snippet.len() <= ERROR_SNIPPET_BYTES);
        assert!(!snippet.contains('\r'));
        assert!(!snippet.contains('\n'));
        assert!(!snippet.contains('\u{1b}'));
        // Multi-byte chars are never split at the cap.
        let snippet = sanitize_snippet(&"é".repeat(1000));
        assert!(snippet.len() <= ERROR_SNIPPET_BYTES);
        assert_eq!(snippet.len() % 2, 0);
    }

    #[test]
    fn secret_scrubbing_removes_echoed_key() {
        let body = "error: key sk-live-123 was rejected (sk-live-123)";
        let scrubbed = scrub_secret(body, Some("sk-live-123"));
        assert!(!scrubbed.contains("sk-live-123"));
        assert!(scrubbed.contains("[REDACTED]"));
        assert_eq!(scrub_secret(body, None), body);
        assert_eq!(scrub_secret(body, Some("")), body);
    }

    #[test]
    fn capped_append_enforces_limit() {
        let mut buf = Vec::new();
        assert!(append_capped(&mut buf, &[1, 2, 3], 4).is_ok());
        assert!(append_capped(&mut buf, &[4], 4).is_ok());
        assert!(append_capped(&mut buf, &[5], 4).is_err());
        assert_eq!(buf.len(), 4);
    }

    #[test]
    fn parses_sse_multiline_data_and_crlf_frames() -> Result<()> {
        let mut bytes = b"event: token\r\ndata: first\r\ndata: second\r\n\r\n".to_vec();
        let frame = take_sse_frame(&mut bytes)?
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected complete SSE frame"))?;
        let parsed = parse_sse_frame(&frame)?;
        assert_eq!(parsed.event.as_deref(), Some("token"));
        assert_eq!(parsed.data, "first\nsecond");
        assert_eq!(bytes.len(), 0);
        Ok(())
    }

    #[test]
    fn rejects_oversized_sse_frame() {
        let mut bytes = format!("data: {}\n\n", "x".repeat(MAX_SSE_FRAME_BYTES)).into_bytes();
        assert_eq!(
            take_sse_frame(&mut bytes).err().map(|error| error.kind()),
            Some(ErrorKind::UpstreamFailure)
        );
    }

    #[test]
    fn client_builds_and_timeout_is_bounded() {
        assert!(build_http_client(DEFAULT_TIMEOUT).is_ok());
        assert!(build_http_client(Duration::ZERO).is_err());
        assert!(build_http_client(Duration::from_millis(999)).is_err());
        assert!(build_http_client(Duration::from_secs(601)).is_err());
        assert!(build_http_client(MIN_TIMEOUT).is_ok());
        assert!(build_http_client(MAX_TIMEOUT).is_ok());
    }

    #[test]
    fn label_and_key_validation() {
        assert!(validate_label("model", "gpt-4o", 256).is_ok());
        assert!(validate_label("model", "meta-llama/Llama-3.1:8b", 256).is_ok());
        for bad in ["", "has space", "line\nbreak", "tab\tchar", "émoji"] {
            assert!(validate_label("model", bad, 256).is_err(), "{bad:?}");
        }
        assert!(validate_label("model", &"x".repeat(257), 256).is_err());

        assert!(validate_api_key(&SecretString::new("sk-abc123")).is_ok());
        for bad in ["", "key with space", "key\r\nInjected: header", "key\n"] {
            assert!(
                validate_api_key(&SecretString::new(bad)).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn capabilities_are_honest() -> Result<()> {
        let cloud = build_capabilities(EndpointLocality::Cloud, true, false, true);
        let get = |set: &CapabilitySet, id: &str| -> Result<bool> {
            let id = CapabilityId::parse(id)?;
            Ok(set.get(&id).is_some_and(|d| d.status.is_usable()))
        };
        assert!(get(&cloud, caps::TEXT_COMPLETION)?);
        assert!(get(&cloud, caps::MODALITY_VISION)?);
        assert!(!get(&cloud, caps::JSON_SCHEMA)?);
        assert!(get(&cloud, caps::TOOL_CALLING)?);
        assert!(!get(&cloud, caps::MODALITY_AUDIO)?);
        assert!(get(&cloud, caps::STREAMING)?);
        assert!(!get(&cloud, caps::EXECUTION_LOCAL)?);
        assert!(get(&cloud, caps::EXECUTION_CLOUD)?);

        let local = build_capabilities(EndpointLocality::Local, false, false, false);
        assert!(get(&local, caps::EXECUTION_LOCAL)?);
        assert!(!get(&local, caps::EXECUTION_CLOUD)?);
        Ok(())
    }
}
