//! Path and label validation for sandbox file transfer and exec working
//! directories.
//!
//! File paths are workspace-relative POSIX paths. Absolute paths, `.`/`..`
//! components, empty components, backslashes, and control characters are
//! rejected. The Kubernetes backend additionally enforces no-symlink traversal
//! inside the sandbox with `O_NOFOLLOW` directory walks.

use thiserror::Error;

/// Maximum length of a workspace-relative path.
pub const MAX_PATH_LEN: usize = 1024;
/// Maximum length of a single path component.
pub const MAX_COMPONENT_LEN: usize = 255;
/// Maximum length of a user-supplied sandbox label.
pub const MAX_LABEL_LEN: usize = 256;
/// Workspace root inside sandbox containers.
pub const WORKSPACE_ROOT: &str = "/workspace";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path must not be empty")]
    Empty,
    #[error("path must be relative to /workspace (absolute paths are not allowed)")]
    Absolute,
    #[error("path must not contain '.' or '..' components")]
    DotComponent,
    #[error("path must not contain empty components or trailing slashes")]
    EmptyComponent,
    #[error("path must not exceed {MAX_PATH_LEN} characters")]
    TooLong,
    #[error("path components must not exceed {MAX_COMPONENT_LEN} characters")]
    ComponentTooLong,
    #[error("path must not contain control characters, NUL, or backslashes")]
    InvalidCharacter,
    #[error("label must not exceed {MAX_LABEL_LEN} characters")]
    LabelTooLong,
    #[error("label must not contain control characters")]
    LabelInvalid,
}

/// Validate a workspace-relative file path. Returns it unchanged so callers
/// keep the exact user-visible path.
pub fn validate_relative_path(path: &str) -> Result<String, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.len() > MAX_PATH_LEN {
        return Err(PathError::TooLong);
    }
    if path.starts_with('/') {
        return Err(PathError::Absolute);
    }
    if path
        .chars()
        .any(|c| c.is_control() || c == '\\' || c == '\0')
    {
        return Err(PathError::InvalidCharacter);
    }
    if path.ends_with('/') {
        return Err(PathError::EmptyComponent);
    }
    for component in path.split('/') {
        if component.is_empty() {
            return Err(PathError::EmptyComponent);
        }
        if component == "." || component == ".." {
            return Err(PathError::DotComponent);
        }
        if component.len() > MAX_COMPONENT_LEN {
            return Err(PathError::ComponentTooLong);
        }
    }
    Ok(path.to_owned())
}

/// Validate and normalize an optional exec working directory to an absolute
/// path under `/workspace`.
///
/// Relative paths are resolved under `/workspace`. Absolute paths are accepted
/// only if they are `/workspace` itself or below it. Dot segments are rejected
/// rather than normalized so typos surface as errors.
pub fn validate_cwd(cwd: Option<&str>) -> Result<String, PathError> {
    resolve_cwd(WORKSPACE_ROOT, cwd)
}

/// Resolve an optional exec working directory against a remembered base cwd.
///
/// Omitted `cwd` returns `base`; relative paths resolve under `base`; absolute
/// paths must be `/workspace` or below it. Dot segments are rejected.
pub fn resolve_cwd(base: &str, cwd: Option<&str>) -> Result<String, PathError> {
    let base = base.trim_end_matches('/');
    let base = if base.is_empty() {
        WORKSPACE_ROOT
    } else {
        base
    };
    if base != WORKSPACE_ROOT && !base.starts_with("/workspace/") {
        return Err(PathError::Absolute);
    }
    let Some(cwd) = cwd else {
        return Ok(base.to_owned());
    };
    if cwd.is_empty() {
        return Err(PathError::Empty);
    }
    if cwd.len() > MAX_PATH_LEN {
        return Err(PathError::TooLong);
    }
    if cwd
        .chars()
        .any(|c| c.is_control() || c == '\\' || c == '\0')
    {
        return Err(PathError::InvalidCharacter);
    }
    let trimmed = cwd.trim_end_matches('/');
    if trimmed == WORKSPACE_ROOT {
        return Ok(WORKSPACE_ROOT.to_owned());
    }
    if trimmed.is_empty() || trimmed == "/" {
        return Err(PathError::Absolute);
    }
    if let Some(rest) = trimmed.strip_prefix("/workspace/") {
        validate_relative_path(rest)?;
        return Ok(format!("{WORKSPACE_ROOT}/{rest}"));
    }
    if trimmed.starts_with('/') {
        return Err(PathError::Absolute);
    }
    validate_relative_path(trimmed)?;
    if base == WORKSPACE_ROOT {
        Ok(format!("{WORKSPACE_ROOT}/{trimmed}"))
    } else {
        Ok(format!("{base}/{trimmed}"))
    }
}

/// Validate an optional `sandbox_ls` path: absent or empty means the workspace
/// root; otherwise it must be a safe workspace-relative path.
pub fn validate_ls_path(path: Option<&str>) -> Result<Option<String>, PathError> {
    match path {
        None | Some("") => Ok(None),
        Some(path) => validate_relative_path(path).map(Some),
    }
}

/// Validate an optional user label (stored as a pod annotation, not a label).
pub fn validate_label(label: Option<&str>) -> Result<Option<String>, PathError> {
    let Some(label) = label else {
        return Ok(None);
    };
    let trimmed = label.trim();
    if trimmed.len() > MAX_LABEL_LEN {
        return Err(PathError::LabelTooLong);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(PathError::LabelInvalid);
    }
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_relative_paths() {
        for path in ["a", "dir/file.txt", "a/b/c.tar.gz", "dot.name", "..hidden"] {
            assert_eq!(validate_relative_path(path).unwrap(), path);
        }
    }

    #[test]
    fn rejects_unsafe_relative_paths() {
        assert_eq!(validate_relative_path("").unwrap_err(), PathError::Empty);
        assert_eq!(
            validate_relative_path("/etc/passwd").unwrap_err(),
            PathError::Absolute
        );
        assert_eq!(
            validate_relative_path("/workspace/a").unwrap_err(),
            PathError::Absolute
        );
        assert_eq!(
            validate_relative_path("../escape").unwrap_err(),
            PathError::DotComponent
        );
        assert_eq!(
            validate_relative_path("a/../b").unwrap_err(),
            PathError::DotComponent
        );
        assert_eq!(
            validate_relative_path("./a").unwrap_err(),
            PathError::DotComponent
        );
        assert_eq!(
            validate_relative_path("a/").unwrap_err(),
            PathError::EmptyComponent
        );
        assert_eq!(
            validate_relative_path("a//b").unwrap_err(),
            PathError::EmptyComponent
        );
        assert_eq!(
            validate_relative_path("a\\b").unwrap_err(),
            PathError::InvalidCharacter
        );
        assert_eq!(
            validate_relative_path("a\0b").unwrap_err(),
            PathError::InvalidCharacter
        );
        assert_eq!(
            validate_relative_path("a\nb").unwrap_err(),
            PathError::InvalidCharacter
        );
        assert_eq!(
            validate_relative_path(&"a".repeat(MAX_PATH_LEN + 1)).unwrap_err(),
            PathError::TooLong
        );
        assert_eq!(
            validate_relative_path(&"a".repeat(MAX_COMPONENT_LEN + 1)).unwrap_err(),
            PathError::ComponentTooLong
        );
    }

    #[test]
    fn validates_cwd_under_workspace() {
        assert_eq!(validate_cwd(None).unwrap(), "/workspace");
        assert_eq!(validate_cwd(Some("/workspace")).unwrap(), "/workspace");
        assert_eq!(validate_cwd(Some("/workspace/")).unwrap(), "/workspace");
        assert_eq!(
            validate_cwd(Some("/workspace/project")).unwrap(),
            "/workspace/project"
        );
        assert_eq!(
            validate_cwd(Some("project/sub")).unwrap(),
            "/workspace/project/sub"
        );
        assert!(validate_cwd(Some("/etc")).is_err());
        assert!(validate_cwd(Some("/workspace/../etc")).is_err());
        assert!(validate_cwd(Some("../etc")).is_err());
        assert!(validate_cwd(Some("/workspace2")).is_err());
        assert!(validate_cwd(Some("")).is_err());
        assert!(validate_cwd(Some("/")).is_err());
    }

    #[test]
    fn resolves_relative_cwd_against_base() {
        assert_eq!(resolve_cwd("/workspace", None).unwrap(), "/workspace");
        assert_eq!(
            resolve_cwd("/workspace/sub", None).unwrap(),
            "/workspace/sub"
        );
        assert_eq!(
            resolve_cwd("/workspace/sub", Some("nested")).unwrap(),
            "/workspace/sub/nested"
        );
        assert_eq!(
            resolve_cwd("/workspace/sub", Some("/workspace/other")).unwrap(),
            "/workspace/other"
        );
        assert!(resolve_cwd("/workspace/sub", Some("../x")).is_err());
        assert!(resolve_cwd("/etc", Some("x")).is_err());
    }

    #[test]
    fn ls_path_treats_missing_and_empty_as_root() {
        assert_eq!(validate_ls_path(None).unwrap(), None);
        assert_eq!(validate_ls_path(Some("")).unwrap(), None);
        assert_eq!(
            validate_ls_path(Some("dir")).unwrap(),
            Some("dir".to_owned())
        );
        assert!(validate_ls_path(Some("/workspace")).is_err());
        assert!(validate_ls_path(Some("../x")).is_err());
    }

    #[test]
    fn labels_are_trimmed_and_bounded() {
        assert_eq!(validate_label(None).unwrap(), None);
        assert_eq!(validate_label(Some("  ")).unwrap(), None);
        assert_eq!(
            validate_label(Some(" feature work ")).unwrap(),
            Some("feature work".to_owned())
        );
        assert!(validate_label(Some(&"x".repeat(MAX_LABEL_LEN + 1))).is_err());
        assert!(validate_label(Some("bad\nlabel")).is_err());
    }
}
