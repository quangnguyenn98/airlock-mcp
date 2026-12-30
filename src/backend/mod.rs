//! Backend abstraction for sandbox lifecycles.
//!
//! The MCP tool contract only depends on [`SandboxBackend`]. The v1
//! implementation is [`kubernetes::KubernetesGvisorBackend`]; [`fake::FakeBackend`]
//! backs unit tests without a cluster.
//!
//! A future off-host backend (for example a Cloud Hypervisor/KVM daemon) can
//! implement the same trait without changing any tool schema or manager logic.

pub mod fake;
pub mod kubernetes;

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Label key selecting all pods managed by this server.
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Label value for [`LABEL_MANAGED_BY`].
pub const MANAGED_BY_VALUE: &str = "sandbox-mcp";
/// Label key identifying the workload kind of sandbox pods.
pub const LABEL_NAME: &str = "app.kubernetes.io/name";
/// Label value for sandbox pods.
pub const SANDBOX_NAME_VALUE: &str = "sandbox-mcp-sandbox";
/// Label key carrying the opaque sandbox id.
pub const LABEL_SANDBOX_ID: &str = "sandbox-mcp.io/sandbox-id";
/// Annotation key carrying the optional human-supplied label.
pub const ANNOTATION_USER_LABEL: &str = "sandbox-mcp.io/user-label";

/// Name of the single container inside a sandbox pod.
pub const CONTAINER_NAME: &str = "sandbox";

/// The runtime class every sandbox pod must request. `runc` is never accepted.
pub const RUNTIME_CLASS: &str = "gvisor";

/// Capabilities added on top of `drop: [ALL]` for package managers to work.
///
/// This intentionally excludes `NET_RAW`, `SYS_CHROOT`, `MKNOD`,
/// `NET_BIND_SERVICE`, `SYS_ADMIN`, and every other capability that could
/// broaden the attack surface. The admission policy in `deploy/kustomize`
/// enforces this exact allowlist.
pub const SANDBOX_CAPABILITIES: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETPCAP",
    "SETUID",
];

/// Resource limits embedded in the sandbox pod spec and reported by the tool
/// surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub cpu_request: String,
    pub cpu_limit: String,
    pub memory_request: String,
    pub memory_limit: String,
    pub workspace_size_limit: String,
    pub tmp_size_limit: String,
    pub ephemeral_storage_request: String,
    pub ephemeral_storage_limit: String,
    pub active_deadline_seconds: u32,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_request: "100m".into(),
            cpu_limit: "2".into(),
            memory_request: "128Mi".into(),
            memory_limit: "2Gi".into(),
            workspace_size_limit: "4Gi".into(),
            tmp_size_limit: "1Gi".into(),
            ephemeral_storage_request: "6Gi".into(),
            ephemeral_storage_limit: "6Gi".into(),
            active_deadline_seconds: 14_400,
        }
    }
}

/// Request passed to [`SandboxBackend::create`].
#[derive(Debug, Clone)]
pub struct CreateRequest {
    pub sandbox_id: String,
    pub label: Option<String>,
}

/// Result of [`SandboxBackend::create`].
#[derive(Debug, Clone)]
pub struct CreateResult {
    pub sandbox_id: String,
    pub pod_name: String,
    pub created_at: DateTime<Utc>,
}

/// Backend-observed pod status.
#[derive(Debug, Clone)]
pub struct BackendStatus {
    pub exists: bool,
    pub phase: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub message: Option<String>,
}

/// Request passed to [`SandboxBackend::exec`].
#[derive(Debug, Clone)]
pub struct ExecRequest {
    /// Shell command text executed as `bash -lc <command>` in a fresh shell.
    pub command: String,
    /// Absolute working directory, already validated to be under `/workspace`.
    pub cwd: String,
    pub timeout_secs: u64,
    /// Per-stream capture limit. The manager applies the combined tool output
    /// limit afterwards.
    pub capture_limit_bytes: usize,
}

/// Raw result of an exec call before manager-level output trimming.
#[derive(Debug, Clone, Default)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub duration: Duration,
}

/// Errors returned by a backend. Messages are safe to log; the manager maps
/// them to sanitized tool errors.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("sandbox not found")]
    NotFound,
    #[error("sandbox is not running (phase: {0})")]
    NotRunning(String),
    #[error("file not found")]
    FileNotFound,
    #[error("path escapes the workspace or is a symlink")]
    PathEscape,
    #[error("file too large")]
    FileTooLarge,
    #[error("operation timed out")]
    Timeout,
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("kubernetes API error: {0}")]
    Kubernetes(String),
    #[error("backend error: {0}")]
    Internal(String),
}

/// Lifecycle and I/O interface implemented by sandbox backends.
#[async_trait]
pub trait SandboxBackend: Send + Sync {
    /// Create a sandbox and wait until it is ready to exec. Implementations
    /// must clean up partially created resources on failure.
    async fn create(&self, request: CreateRequest) -> Result<CreateResult, BackendError>;

    /// Report whether a sandbox exists and its current phase.
    async fn status(&self, sandbox_id: &str) -> Result<BackendStatus, BackendError>;

    /// Run a command in the sandbox.
    async fn exec(
        &self,
        sandbox_id: &str,
        request: ExecRequest,
    ) -> Result<ExecResult, BackendError>;

    /// Write `data` to `path` (relative to `/workspace`) with symlink/traversal
    /// protection. Fails with [`BackendError::FileTooLarge`] when `data` exceeds
    /// `max_bytes`.
    async fn upload(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        max_bytes: usize,
    ) -> Result<(), BackendError>;

    /// Read `path` (relative to `/workspace`) with symlink/traversal protection.
    /// Fails with [`BackendError::FileTooLarge`] when the file exceeds `max_bytes`.
    async fn download(
        &self,
        sandbox_id: &str,
        path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BackendError>;

    /// Delete the sandbox and its processes immediately. Idempotent: deleting a
    /// missing sandbox succeeds. Returns `true` if a sandbox was deleted.
    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError>;

    /// Delete all managed sandboxes except `active_sandbox_id` (crash recovery).
    /// Returns the ids that were deleted.
    async fn cleanup_orphans(
        &self,
        active_sandbox_id: Option<&str>,
    ) -> Result<Vec<String>, BackendError>;
}
