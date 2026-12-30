//! Bearer-token loading and constant-time verification.
//!
//! Token values are never logged. Verification hashes both sides with SHA-256
//! and compares the digests with `subtle::ConstantTimeEq`, so neither content
//! nor length leaks through comparison timing.

use std::path::Path;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tracing::warn;

/// Minimum accepted token length in bytes.
pub const MIN_TOKEN_LEN: usize = 16;
/// Maximum accepted token length in bytes.
pub const MAX_TOKEN_LEN: usize = 4096;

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

/// Token loading error. Messages never contain token material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("bearer token is not configured: set the token environment variable or --token-file")]
    Missing,
    #[error("both token environment variable and token file are set; configure exactly one")]
    Ambiguous,
    #[error("token file could not be read: {0}")]
    ReadFile(String),
    #[error("token file is not a regular file")]
    NotRegularFile,
    #[error("bearer token must be at least {MIN_TOKEN_LEN} and at most {MAX_TOKEN_LEN} bytes")]
    Length,
    #[error("bearer token must not contain whitespace or control characters")]
    InvalidCharacters,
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
    let metadata = std::fs::metadata(path)
        .map_err(|e| TokenError::ReadFile(format!("{}: {e}", path.display())))?;
    if !metadata.is_file() {
        return Err(TokenError::NotRegularFile);
    }
    if metadata.len() > (MAX_TOKEN_LEN + 2) as u64 {
        return Err(TokenError::Length);
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| TokenError::ReadFile(format!("{}: {e}", path.display())))?;
    Ok(trim_single_newline(&raw).to_owned())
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

/// Axum middleware enforcing `Authorization: Bearer <token>` in constant time.
pub async fn require_bearer(
    State(token): State<BearerToken>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer)
        .is_some_and(|presented| token.verify(presented));

    if !authorized {
        warn!(event = "auth_failed", path = %path, "rejected unauthenticated MCP request");
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"sandbox-mcp\"")],
            Body::empty(),
        )
            .into_response();
    }

    next.run(request).await
}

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
    fn debug_never_prints_token_digest_or_value() {
        let token = BearerToken::new("super-secret-token-value").unwrap();
        let debug = format!("{token:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("redacted"));
    }
}
