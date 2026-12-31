//! Bearer-token loading, constant-time verification, and authentication
//! middleware.
//!
//! Token values are never logged. Verification hashes both sides with SHA-256
//! and compares the digests with `subtle::ConstantTimeEq`, so neither content
//! nor length leaks through comparison timing. Multi-token lookup compares the
//! presented token against every configured candidate without stopping on the
//! first match.
//!
//! The legacy single-token configuration (`SANDBOX_MCP_TOKEN` or
//! `SANDBOX_MCP_TOKEN_FILE`) is an implicit token with id `default`. The
//! optional multi-token configuration (`SANDBOX_MCP_TOKENS` JSON or
//! `SANDBOX_MCP_TOKENS_FILE`) is mutually exclusive with it.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use axum::{
    Json,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tracing::{info, warn};

use crate::metrics::Metrics;
use crate::rate_limit::{RateLimitDecision, RateLimiter};

/// Minimum accepted token length in bytes.
pub const MIN_TOKEN_LEN: usize = 16;
/// Maximum accepted token length in bytes.
pub const MAX_TOKEN_LEN: usize = 4096;
/// Maximum number of tokens accepted in the multi-token configuration.
pub const MAX_TOKENS: usize = 64;
/// Maximum accepted multi-token JSON configuration size in bytes.
pub const MAX_TOKENS_CONFIG_BYTES: usize = 512 * 1024;
/// Maximum accepted per-token or default rate limit (requests per minute).
pub const MAX_RATE_LIMIT_PER_MIN: u32 = 1_000_000;
/// Default failed-authentication throttle (requests per minute, 0 disables).
pub const DEFAULT_AUTH_FAILURE_RATE_LIMIT_PER_MIN: u32 = 60;
/// Implicit identity id for the legacy single-token configuration.
pub const DEFAULT_TOKEN_ID: &str = "default";
/// Metric label used for authentication failures (no configured token id).
pub const UNKNOWN_TOKEN_ID: &str = "unknown";

/// A verified bearer token, stored only as a SHA-256 digest.
#[derive(Clone)]
pub struct BearerToken {
    digest: [u8; 32],
}

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

/// Token loading and validation error. Messages never contain token material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("bearer token is not configured: set the token environment variable or --token-file")]
    Missing,
    #[error("both token environment variable and token file are set; configure exactly one")]
    Ambiguous,
    #[error("both SANDBOX_MCP_TOKENS and SANDBOX_MCP_TOKENS_FILE are set; configure exactly one")]
    AmbiguousTokens,
    #[error("both single-token and multi-token configuration are set; configure exactly one mode")]
    AmbiguousTokenModes,
    #[error("token file could not be read: {0}")]
    ReadFile(String),
    #[error("token file is not a regular file")]
    NotRegularFile,
    #[error("token configuration is not valid UTF-8")]
    NonUnicode,
    #[error("multi-token configuration exceeds {MAX_TOKENS_CONFIG_BYTES} bytes")]
    ConfigTooLarge,
    #[error("token must be at least {MIN_TOKEN_LEN} and at most {MAX_TOKEN_LEN} bytes")]
    Length,
    #[error("token must not contain whitespace or control characters")]
    InvalidCharacters,
    #[error("token configuration is not valid JSON: {0}")]
    InvalidJson(String),
    #[error("token list must not be empty")]
    EmptyTokenList,
    #[error("too many tokens: {0} (maximum {MAX_TOKENS})")]
    TooManyTokens(usize),
    #[error("token id must match [a-z0-9][a-z0-9_-]{{0,31}}")]
    InvalidTokenId,
    #[error("token id {0:?} is reserved for the single-token configuration")]
    ReservedTokenId(String),
    #[error("duplicate token id {0:?}")]
    DuplicateTokenId(String),
    #[error("rate_limit_per_min must not exceed {MAX_RATE_LIMIT_PER_MIN}")]
    RateLimitTooHigh,
}

impl BearerToken {
    /// Validate and digest a raw token value.
    pub fn new(token: &str) -> Result<Self, TokenError> {
        if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token.len()) {
            return Err(TokenError::Length);
        }
        if token
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || !c.is_ascii())
        {
            return Err(TokenError::InvalidCharacters);
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        Ok(Self { digest })
    }

    /// Constant-time verification of a presented token.
    #[must_use]
    pub fn verify(&self, presented: &str) -> bool {
        let presented_digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        bool::from(self.digest.ct_eq(&presented_digest))
    }
}

/// One configured token identity. Debug output never includes token material
/// or digests.
#[derive(Clone)]
pub struct TokenIdentity {
    id: String,
    token: BearerToken,
    rate_limit_per_min: Option<u32>,
}

impl std::fmt::Debug for TokenIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenIdentity")
            .field("id", &self.id)
            .field("token", &"<redacted>")
            .field("rate_limit_per_min", &self.rate_limit_per_min)
            .finish()
    }
}

impl TokenIdentity {
    /// Build a validated multi-token identity. Explicit id `default` is
    /// rejected because it is reserved for the legacy single-token mode.
    pub fn new(
        id: &str,
        token: BearerToken,
        rate_limit_per_min: Option<u32>,
    ) -> Result<Self, TokenError> {
        validate_token_id(id)?;
        if let Some(limit) = rate_limit_per_min
            && limit > MAX_RATE_LIMIT_PER_MIN
        {
            return Err(TokenError::RateLimitTooHigh);
        }
        Ok(Self {
            id: id.to_owned(),
            token,
            rate_limit_per_min,
        })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn rate_limit_per_min(&self) -> Option<u32> {
        self.rate_limit_per_min
    }
}

/// The configured token identities. The legacy single token is an implicit
/// identity with id `default`.
#[derive(Clone)]
pub struct TokenSet {
    identities: Vec<TokenIdentity>,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet")
            .field("identities", &self.identities)
            .finish()
    }
}

impl TokenSet {
    /// Wrap an existing single bearer token with implicit id `default`.
    #[must_use]
    pub fn single(token: BearerToken) -> Self {
        Self {
            identities: vec![TokenIdentity {
                id: DEFAULT_TOKEN_ID.to_owned(),
                token,
                rate_limit_per_min: None,
            }],
        }
    }

    /// Parse and validate a multi-token JSON array.
    pub fn parse_json(raw: &str) -> Result<Self, TokenError> {
        if raw.len() > MAX_TOKENS_CONFIG_BYTES {
            return Err(TokenError::ConfigTooLarge);
        }
        let entries: Vec<RawTokenEntry> = serde_json::from_str(raw)
            .map_err(|error| TokenError::InvalidJson(error.to_string()))?;
        Self::from_entries(entries)
    }

    /// Read, parse, and validate a multi-token JSON file of bounded size.
    pub fn parse_file(path: &Path) -> Result<Self, TokenError> {
        let raw = read_bounded_file(path, MAX_TOKENS_CONFIG_BYTES, || TokenError::ConfigTooLarge)?;
        Self::parse_json(&raw)
    }

    fn from_entries(entries: Vec<RawTokenEntry>) -> Result<Self, TokenError> {
        if entries.is_empty() {
            return Err(TokenError::EmptyTokenList);
        }
        if entries.len() > MAX_TOKENS {
            return Err(TokenError::TooManyTokens(entries.len()));
        }
        let mut seen = HashSet::with_capacity(entries.len());
        let mut identities = Vec::with_capacity(entries.len());
        for entry in entries {
            if !seen.insert(entry.id.clone()) {
                return Err(TokenError::DuplicateTokenId(entry.id));
            }
            let token = BearerToken::new(&entry.token)?;
            identities.push(TokenIdentity::new(
                &entry.id,
                token,
                entry.rate_limit_per_min,
            )?);
        }
        Ok(Self { identities })
    }

    /// Resolve the configured token identities from exactly one of the legacy
    /// single-token or multi-token sources.
    pub fn resolve(
        single_env_value: Option<&str>,
        single_file: Option<&Path>,
        multi_inline: Option<&str>,
        multi_file: Option<&Path>,
    ) -> Result<Self, TokenError> {
        let legacy_active = single_env_value.is_some() || single_file.is_some();
        let multi_active = multi_inline.is_some() || multi_file.is_some();
        if legacy_active && multi_active {
            return Err(TokenError::AmbiguousTokenModes);
        }
        if single_env_value.is_some() && single_file.is_some() {
            return Err(TokenError::Ambiguous);
        }
        if multi_inline.is_some() && multi_file.is_some() {
            return Err(TokenError::AmbiguousTokens);
        }
        if let Some(path) = single_file {
            let raw = read_token_file(path)?;
            return Ok(Self::single(BearerToken::new(&raw)?));
        }
        if let Some(raw) = single_env_value {
            return Ok(Self::single(BearerToken::new(raw)?));
        }
        if let Some(path) = multi_file {
            return Self::parse_file(path);
        }
        if let Some(raw) = multi_inline {
            return Self::parse_json(raw);
        }
        Err(TokenError::Missing)
    }

    /// Constant-time lookup across every configured token. Comparisons never
    /// short-circuit on a match; on success the matching identity index and
    /// reference are returned.
    #[must_use]
    pub fn authenticate(&self, presented: &str) -> Option<(usize, &TokenIdentity)> {
        let presented_digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        let mut matched = None;
        for (index, identity) in self.identities.iter().enumerate() {
            if bool::from(identity.token.digest.ct_eq(&presented_digest)) {
                matched = Some(index);
            }
        }
        matched.map(|index| (index, &self.identities[index]))
    }

    /// Effective per-minute limit for each identity in lookup order. A
    /// per-token value overrides the global default; `0` disables limiting.
    #[must_use]
    pub fn effective_limits(&self, default_limit_per_min: u32) -> Vec<u32> {
        self.identities
            .iter()
            .map(|identity| identity.rate_limit_per_min.unwrap_or(default_limit_per_min))
            .collect()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.identities.len()
    }

    #[must_use]
    pub fn identities(&self) -> &[TokenIdentity] {
        &self.identities
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTokenEntry {
    id: String,
    token: String,
    #[serde(default)]
    rate_limit_per_min: Option<u32>,
}

fn validate_token_id(id: &str) -> Result<(), TokenError> {
    if id == DEFAULT_TOKEN_ID {
        return Err(TokenError::ReservedTokenId(id.to_owned()));
    }
    if id.is_empty() || id.len() > 32 {
        return Err(TokenError::InvalidTokenId);
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return Err(TokenError::InvalidTokenId);
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(TokenError::InvalidTokenId);
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err(TokenError::InvalidTokenId);
    }
    Ok(())
}

/// Resolve the token from exactly one of the environment variable or file.
///
/// `token_env` names the environment variable to read (default
/// `SANDBOX_MCP_TOKEN`). If `token_file` is provided, the environment variable
/// must be unset to avoid ambiguity.
pub fn load_token(token_env: &str, token_file: Option<&Path>) -> Result<BearerToken, TokenError> {
    if let Some(path) = token_file {
        if std::env::var_os(token_env).is_some() {
            return Err(TokenError::Ambiguous);
        }
        let raw = read_token_file(path)?;
        return BearerToken::new(&raw);
    }
    let raw = std::env::var(token_env).map_err(|_| TokenError::Missing)?;
    BearerToken::new(&raw)
}

/// Read a token file, trimming a single trailing newline (`\n` or `\r\n`).
/// Secret mounts are symlinks, so symlinks are followed; the resolved target
/// must be a regular file of bounded size.
pub fn read_token_file(path: &Path) -> Result<String, TokenError> {
    let raw = read_bounded_file(path, MAX_TOKEN_LEN + 2, || TokenError::Length)?;
    Ok(trim_single_newline(&raw).to_owned())
}

/// Open a file without following a FIFO open that could block forever, then
/// check the opened handle's metadata (not a pre-open `stat`, avoiding a
/// TOCTOU race), and read at most `max_bytes + 1` bytes through `Read::take`
/// so an oversized file can never cause unbounded allocation.
///
/// Symlinks are followed (mounted Secret files are symlinks to regular files).
/// The opened handle is checked with `O_NONBLOCK` on Unix so a FIFO or device
/// opens immediately and is then rejected as a non-regular file.
fn open_bounded(path: &Path) -> Result<std::fs::File, TokenError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options
        .open(path)
        .map_err(|e| TokenError::ReadFile(format!("{}: {e}", path.display())))
}

fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
    too_large: fn() -> TokenError,
) -> Result<String, TokenError> {
    let file = open_bounded(path)?;
    let metadata = file
        .metadata()
        .map_err(|e| TokenError::ReadFile(format!("{}: {e}", path.display())))?;
    if !metadata.is_file() {
        return Err(TokenError::NotRegularFile);
    }
    let take = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(take)
        .read_to_end(&mut bytes)
        .map_err(|e| TokenError::ReadFile(format!("{}: {e}", path.display())))?;
    if bytes.len() > max_bytes {
        return Err(too_large());
    }
    String::from_utf8(bytes).map_err(|_| {
        TokenError::ReadFile(format!(
            "{}: stream did not contain valid UTF-8",
            path.display()
        ))
    })
}

fn trim_single_newline(raw: &str) -> &str {
    if let Some(stripped) = raw.strip_suffix("\r\n") {
        stripped
    } else if let Some(stripped) = raw.strip_suffix('\n') {
        stripped
    } else {
        raw
    }
}

/// Shared authentication and rate-limiting middleware state.
#[derive(Clone)]
pub struct AuthState {
    pub tokens: Arc<TokenSet>,
    pub rate_limiter: Arc<RateLimiter>,
    pub metrics: Arc<Metrics>,
}

/// Request extension carrying the authenticated token id for downstream
/// handlers and audit context. Never contains token material.
#[derive(Debug, Clone)]
pub struct RequestTokenId(pub String);

/// Axum middleware enforcing `Authorization: Bearer <token>` in constant time
/// and applying the per-token rate limit after successful authentication.
pub async fn require_bearer(
    State(state): State<AuthState>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer);
    let authenticated = presented.and_then(|value| state.tokens.authenticate(value));

    let Some((index, identity)) = authenticated else {
        // Unauthenticated failures are throttled by a dedicated process-local
        // bucket that is not tied to any token identity. Authenticate first so
        // valid tokens are never affected by an invalid-token flood, then rate
        // limit the failure. Over-limit failures return the same structured 429
        // as authenticated rate limits and skip the per-request `auth_failed`
        // warning so bad-token floods cannot flood the logs. The failure metric
        // is incremented deterministically for every failed authentication and
        // throttled failures also increment `rate_limited_total` with
        // `token_id="unknown"`.
        state
            .metrics
            .record_auth_request(UNKNOWN_TOKEN_ID, "failure");
        if let RateLimitDecision::Limited { retry_after_secs } =
            state.rate_limiter.check_auth_failure()
        {
            let retry_after_secs = retry_after_secs.max(1);
            state.metrics.record_rate_limited(UNKNOWN_TOKEN_ID);
            return rate_limited_response(retry_after_secs);
        }
        warn!(event = "auth_failed", path = %path, "rejected unauthenticated MCP request");
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"sandbox-mcp\"")],
            Body::empty(),
        )
            .into_response();
    };

    let token_id = identity.id.clone();
    state.metrics.record_auth_request(&token_id, "success");
    info!(
        event = "auth_success",
        token_id = %token_id,
        method = %method,
        path = %path,
        "authenticated MCP request"
    );

    if let RateLimitDecision::Limited { retry_after_secs } = state.rate_limiter.check(index) {
        let retry_after_secs = retry_after_secs.max(1);
        state.metrics.record_rate_limited(&token_id);
        warn!(
            event = "rate_limited",
            token_id = %token_id,
            method = %method,
            path = %path,
            retry_after_secs,
            "rejected rate-limited MCP request"
        );
        return rate_limited_response(retry_after_secs);
    }

    request
        .extensions_mut()
        .insert(RequestTokenId(token_id.clone()));
    let response = next.run(request).await;
    info!(
        event = "mcp_request",
        token_id = %token_id,
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        "handled authenticated MCP request"
    );
    response
}

fn rate_limited_response(retry_after_secs: u64) -> Response {
    let retry_after_secs = retry_after_secs.max(1);
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "error": {
                "code": "RATE_LIMITED",
                "message": "rate limit exceeded; retry after the indicated number of seconds"
            }
        })),
    )
        .into_response();
    let retry_after = HeaderValue::from_str(&retry_after_secs.to_string())
        .unwrap_or_else(|_| HeaderValue::from_static("1"));
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, retry_after);
    response
}

/// Parse `Authorization: Bearer <token>`. The token is trimmed of surrounding
/// optional whitespace (OWS) accepted around HTTP auth credentials; this is
/// intentional and covered by the HTTP compatibility tests.
fn parse_bearer(header_value: &str) -> Option<&str> {
    let (scheme, token) = header_value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() { None } else { Some(token) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, token: &str) -> String {
        serde_json::json!({"id": id, "token": token}).to_string()
    }

    #[test]
    fn verify_accepts_exact_token_and_rejects_others() {
        let token = BearerToken::new("0123456789abcdef-token").unwrap();
        assert!(token.verify("0123456789abcdef-token"));
        assert!(!token.verify("0123456789abcdef-tokeN"));
        assert!(!token.verify("0123456789abcdef-token "));
        assert!(!token.verify(""));
        assert!(!token.verify("short"));
    }

    #[test]
    fn rejects_short_or_invalid_tokens() {
        assert_eq!(BearerToken::new("short").unwrap_err(), TokenError::Length);
        assert_eq!(
            BearerToken::new("0123456789abcdef bad").unwrap_err(),
            TokenError::InvalidCharacters
        );
        assert_eq!(
            BearerToken::new("0123456789abcdef\nbad").unwrap_err(),
            TokenError::InvalidCharacters
        );
        assert_eq!(
            BearerToken::new(&"a".repeat(MAX_TOKEN_LEN + 1)).unwrap_err(),
            TokenError::Length
        );
    }

    #[test]
    fn parses_bearer_scheme_case_insensitively() {
        assert_eq!(parse_bearer("Bearer abc"), Some("abc"));
        assert_eq!(parse_bearer("bearer abc"), Some("abc"));
        assert_eq!(parse_bearer("Basic abc"), None);
        assert_eq!(parse_bearer("Bearer "), None);
        assert_eq!(parse_bearer("abc"), None);
        // Surrounding optional whitespace is trimmed.
        assert_eq!(parse_bearer("Bearer  abc  "), Some("abc"));
    }

    #[test]
    fn reads_token_file_and_trims_one_newline() {
        let dir = std::env::temp_dir().join(format!("sandbox-mcp-auth-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, "0123456789abcdef-token\n").unwrap();
        let token = read_token_file(&file).unwrap();
        assert_eq!(token, "0123456789abcdef-token");

        std::fs::write(&file, "0123456789abcdef-token\r\n").unwrap();
        assert_eq!(read_token_file(&file).unwrap(), "0123456789abcdef-token");

        std::fs::write(&file, "0123456789abcdef-token\n\n").unwrap();
        assert!(BearerToken::new(&read_token_file(&file).unwrap()).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn token_file_errors_are_typed() {
        let missing = std::env::temp_dir().join("sandbox-mcp-does-not-exist-token");
        assert!(matches!(
            read_token_file(&missing),
            Err(TokenError::ReadFile(_))
        ));
        let dir = std::env::temp_dir();
        assert_eq!(
            read_token_file(&dir).unwrap_err(),
            TokenError::NotRegularFile
        );
    }

    #[test]
    fn bounded_file_read_accepts_exact_max_and_rejects_larger() {
        let dir =
            std::env::temp_dir().join(format!("sandbox-mcp-bounded-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data");
        std::fs::write(&file, "0123456789").unwrap();

        assert_eq!(
            read_bounded_file(&file, 10, || TokenError::Length).unwrap(),
            "0123456789"
        );
        assert_eq!(
            read_bounded_file(&file, 9, || TokenError::Length).unwrap_err(),
            TokenError::Length
        );
        assert_eq!(
            read_bounded_file(&file, 9, || TokenError::ConfigTooLarge).unwrap_err(),
            TokenError::ConfigTooLarge
        );
        let oversized = dir.join("oversized");
        std::fs::write(&oversized, "x".repeat(1024)).unwrap();
        assert_eq!(
            read_bounded_file(&oversized, 10, || TokenError::ConfigTooLarge).unwrap_err(),
            TokenError::ConfigTooLarge
        );
        assert_eq!(
            read_bounded_file(&dir, 10, || TokenError::Length).unwrap_err(),
            TokenError::NotRegularFile
        );
        assert!(matches!(
            read_bounded_file(&dir.join("missing"), 10, || TokenError::Length),
            Err(TokenError::ReadFile(_))
        ));

        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(
                read_bounded_file(&link, 10, || TokenError::Length).unwrap(),
                "0123456789"
            );

            let fifo = dir.join("fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            assert_eq!(
                read_bounded_file(&fifo, 10, || TokenError::Length).unwrap_err(),
                TokenError::NotRegularFile
            );
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn token_file_enforces_max_plus_newline_bound() {
        let dir =
            std::env::temp_dir().join(format!("sandbox-mcp-tokenlen-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        // Token plus one trailing newline fits MAX_TOKEN_LEN + 2; the token
        // itself is still validated by BearerToken::new.
        std::fs::write(&file, format!("{}\n", "a".repeat(MAX_TOKEN_LEN))).unwrap();
        assert_eq!(read_token_file(&file).unwrap(), "a".repeat(MAX_TOKEN_LEN));
        // Exactly the reader's max size is accepted; one more byte is rejected.
        std::fs::write(&file, "a".repeat(MAX_TOKEN_LEN + 2)).unwrap();
        assert_eq!(read_token_file(&file).unwrap().len(), MAX_TOKEN_LEN + 2);
        assert_eq!(
            BearerToken::new(&read_token_file(&file).unwrap()).unwrap_err(),
            TokenError::Length
        );
        std::fs::write(&file, "a".repeat(MAX_TOKEN_LEN + 3)).unwrap();
        assert_eq!(read_token_file(&file).unwrap_err(), TokenError::Length);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn debug_never_prints_token_digest_or_value() {
        let token = BearerToken::new("super-secret-token-value").unwrap();
        let debug = format!("{token:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("redacted"));

        let identity = TokenIdentity::new("worker", token.clone(), Some(60)).unwrap();
        let debug = format!("{identity:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("worker"));

        let set = TokenSet::single(token);
        let debug = format!("{set:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("default"));
    }

    #[tokio::test]
    async fn rate_limited_response_has_json_body_and_retry_after() {
        use http_body_util::BodyExt as _;

        let response = rate_limited_response(7);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("7")
        );
        assert!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/json"))
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["error"]["code"], "RATE_LIMITED");
        assert!(
            payload["error"]["message"]
                .as_str()
                .is_some_and(|message| !message.is_empty())
        );

        // A zero wait is clamped to the required minimum of one second.
        let response = rate_limited_response(0);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
    }

    #[test]
    fn single_token_is_implicit_default_identity() {
        let token = BearerToken::new("0123456789abcdef-token").unwrap();
        let set = TokenSet::single(token);
        assert_eq!(set.count(), 1);
        assert_eq!(set.identities()[0].id(), DEFAULT_TOKEN_ID);
        assert_eq!(set.identities()[0].rate_limit_per_min(), None);
        assert_eq!(set.effective_limits(60), vec![60]);
        let (index, identity) = set.authenticate("0123456789abcdef-token").unwrap();
        assert_eq!(index, 0);
        assert_eq!(identity.id(), "default");
        assert!(set.authenticate("0123456789abcdef-tokeN").is_none());
    }

    #[test]
    fn parses_valid_multi_token_json_and_overrides() {
        let raw = serde_json::json!([
            {"id": "zeroclaw", "token": "token-zeroclaw-0123456789", "rate_limit_per_min": 60},
            {"id": "agent_2", "token": "token-agent-2-0123456789", "rate_limit_per_min": 0},
            {"id": "unlimited", "token": "token-unlimited-0123456789"}
        ])
        .to_string();
        let set = TokenSet::parse_json(&raw).unwrap();
        assert_eq!(set.count(), 3);
        assert_eq!(set.identities()[0].rate_limit_per_min(), Some(60));
        assert_eq!(set.identities()[1].rate_limit_per_min(), Some(0));
        assert_eq!(set.identities()[2].rate_limit_per_min(), None);
        assert_eq!(set.effective_limits(30), vec![60, 0, 30]);

        let (index, identity) = set.authenticate("token-agent-2-0123456789").unwrap();
        assert_eq!(index, 1);
        assert_eq!(identity.id(), "agent_2");
        let (index, identity) = set.authenticate("token-zeroclaw-0123456789").unwrap();
        assert_eq!(index, 0);
        assert_eq!(identity.id(), "zeroclaw");
        assert!(set.authenticate("token-unlimited-0123456788").is_none());
        assert!(set.authenticate("").is_none());
    }

    #[test]
    fn rejects_invalid_multi_token_configs() {
        // Empty list / too many tokens.
        assert_eq!(
            TokenSet::parse_json("[]").unwrap_err(),
            TokenError::EmptyTokenList
        );
        let many: Vec<_> = (0..=MAX_TOKENS)
            .map(|i| {
                serde_json::json!({
                    "id": format!("id{i}"),
                    "token": format!("token-{i:04}-0123456789")
                })
            })
            .collect();
        assert!(matches!(
            TokenSet::parse_json(&serde_json::Value::Array(many).to_string()).unwrap_err(),
            TokenError::TooManyTokens(_)
        ));

        // Invalid JSON and unknown fields.
        assert!(matches!(
            TokenSet::parse_json("{not json").unwrap_err(),
            TokenError::InvalidJson(_)
        ));
        let unknown = r#"[{"id":"a","token":"token-a-0123456789","extra":1}]"#;
        assert!(matches!(
            TokenSet::parse_json(unknown).unwrap_err(),
            TokenError::InvalidJson(_)
        ));

        // Reserved, duplicate, and malformed ids.
        assert_eq!(
            TokenSet::parse_json(&format!(
                "[{}]",
                entry("default", "token-default-0123456789")
            ))
            .unwrap_err(),
            TokenError::ReservedTokenId("default".into())
        );
        assert_eq!(
            TokenSet::parse_json(&format!(
                "[{},{}]",
                entry("dup", "token-one-0123456789"),
                entry("dup", "token-two-0123456789")
            ))
            .unwrap_err(),
            TokenError::DuplicateTokenId("dup".into())
        );
        for bad_id in [
            "",
            "Upper",
            "-leading",
            "_leading",
            "has space",
            "a.b",
            &"a".repeat(33),
        ] {
            let raw = serde_json::json!([{
                "id": bad_id,
                "token": "token-valid-0123456789"
            }])
            .to_string();
            assert_eq!(
                TokenSet::parse_json(&raw).unwrap_err(),
                TokenError::InvalidTokenId,
                "{bad_id:?}"
            );
        }

        // Invalid tokens.
        assert_eq!(
            TokenSet::parse_json(&format!("[{}]", entry("a", "short"))).unwrap_err(),
            TokenError::Length
        );
        assert_eq!(
            TokenSet::parse_json(&format!("[{}]", entry("a", "has whitespace 0123456789")))
                .unwrap_err(),
            TokenError::InvalidCharacters
        );

        // Invalid rate limits.
        let too_high = serde_json::json!([{
            "id": "a",
            "token": "token-valid-0123456789",
            "rate_limit_per_min": MAX_RATE_LIMIT_PER_MIN + 1
        }])
        .to_string();
        assert_eq!(
            TokenSet::parse_json(&too_high).unwrap_err(),
            TokenError::RateLimitTooHigh
        );
        let negative = r#"[{"id":"a","token":"token-valid-0123456789","rate_limit_per_min":-1}]"#;
        assert!(matches!(
            TokenSet::parse_json(negative).unwrap_err(),
            TokenError::InvalidJson(_)
        ));

        // Bounded config size.
        let huge = "x".repeat(MAX_TOKENS_CONFIG_BYTES + 1);
        assert_eq!(
            TokenSet::parse_json(&huge).unwrap_err(),
            TokenError::ConfigTooLarge
        );
    }

    #[test]
    fn parse_errors_never_contain_token_values() {
        let secret = "super-secret-token-value-1234567890";
        let raw = serde_json::json!([{"id": "Bad", "token": secret}]).to_string();
        let message = TokenSet::parse_json(&raw).unwrap_err().to_string();
        assert!(!message.contains(secret), "{message}");
        let raw = serde_json::json!([{"id": "ok", "token": "short-secret"}]).to_string();
        let message = TokenSet::parse_json(&raw).unwrap_err().to_string();
        assert!(!message.contains("short-secret"), "{message}");
    }

    #[test]
    fn resolves_single_and_multi_sources_with_mutual_exclusivity() {
        // Legacy single env unchanged.
        let single = TokenSet::resolve(Some("single-token-0123456789"), None, None, None).unwrap();
        assert_eq!(single.count(), 1);
        assert_eq!(single.identities()[0].id(), DEFAULT_TOKEN_ID);
        assert!(single.authenticate("single-token-0123456789").is_some());

        // Multi inline.
        let multi_raw = format!("[{}]", entry("zeroclaw", "multi-token-0123456789"));
        let multi = TokenSet::resolve(None, None, Some(&multi_raw), None).unwrap();
        assert_eq!(multi.count(), 1);
        assert_eq!(multi.identities()[0].id(), "zeroclaw");

        let dir =
            std::env::temp_dir().join(format!("sandbox-mcp-tokens-auth-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let single_file = dir.join("single");
        let tokens_file = dir.join("tokens.json");
        std::fs::write(&single_file, "single-token-0123456789\n").unwrap();
        std::fs::write(&tokens_file, format!("{multi_raw}\n")).unwrap();

        let from_single_file = TokenSet::resolve(None, Some(&single_file), None, None).unwrap();
        assert_eq!(from_single_file.identities()[0].id(), DEFAULT_TOKEN_ID);
        let from_multi_file = TokenSet::resolve(None, None, None, Some(&tokens_file)).unwrap();
        assert_eq!(from_multi_file.identities()[0].id(), "zeroclaw");

        // Non-exclusive combinations fail closed.
        assert_eq!(
            TokenSet::resolve(None, None, None, None).unwrap_err(),
            TokenError::Missing
        );
        assert_eq!(
            TokenSet::resolve(
                Some("single-token-0123456789"),
                Some(&single_file),
                None,
                None
            )
            .unwrap_err(),
            TokenError::Ambiguous
        );
        assert_eq!(
            TokenSet::resolve(None, None, Some(&multi_raw), Some(&tokens_file)).unwrap_err(),
            TokenError::AmbiguousTokens
        );
        assert_eq!(
            TokenSet::resolve(
                Some("single-token-0123456789"),
                None,
                Some(&multi_raw),
                None
            )
            .unwrap_err(),
            TokenError::AmbiguousTokenModes
        );
        assert_eq!(
            TokenSet::resolve(None, Some(&single_file), None, Some(&tokens_file)).unwrap_err(),
            TokenError::AmbiguousTokenModes
        );
        assert_eq!(
            TokenSet::resolve(
                Some("single-token-0123456789"),
                None,
                None,
                Some(&tokens_file)
            )
            .unwrap_err(),
            TokenError::AmbiguousTokenModes
        );

        // Multi files also enforce bounds and regular files.
        let huge_file = dir.join("huge.json");
        std::fs::write(&huge_file, "x".repeat(MAX_TOKENS_CONFIG_BYTES + 1)).unwrap();
        assert_eq!(
            TokenSet::parse_file(&huge_file).unwrap_err(),
            TokenError::ConfigTooLarge
        );
        assert_eq!(
            TokenSet::parse_file(&dir).unwrap_err(),
            TokenError::NotRegularFile
        );
        assert!(matches!(
            TokenSet::parse_file(dir.join("missing").as_path()).unwrap_err(),
            TokenError::ReadFile(_)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
