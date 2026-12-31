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

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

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
/// Label key carrying the sandbox network mode (`public` or `none`).
pub const LABEL_NETWORK: &str = "sandbox-mcp.io/network";
/// Namespace label that opts a namespace into the fail-closed admission policy
/// and the server's startup admission-policy guard.
pub const LABEL_ADMISSION_POLICY: &str = "sandbox-mcp.io/admission-policy";
/// Required value for [`LABEL_ADMISSION_POLICY`].
pub const ADMISSION_POLICY_ENFORCED: &str = "enforced";
/// Maximum number of retained truncated exec logs (`/workspace/.airlock/exec/*.log`).
pub const MAX_EXEC_LOG_FILES: usize = 20;
/// Maximum total bytes of retained truncated exec logs (32 MiB).
pub const MAX_EXEC_LOG_BYTES: u64 = 32 * 1024 * 1024;

/// Per-sandbox network mode. `Public` allows DNS and public internet egress
/// (private/metadata ranges stay excluded); `None` blocks all egress,
/// including DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// DNS plus public internet egress (default for new sandboxes).
    #[default]
    Public,
    /// No egress at all, including DNS.
    None,
}

impl NetworkMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::None => "none",
        }
    }

    /// Parse a pod label value. Missing or invalid values default to `public`
    /// so legacy pods remain usable after a server upgrade.
    #[must_use]
    pub fn from_label(value: Option<&str>) -> Self {
        match value {
            Some("none") => Self::None,
            _ => Self::Public,
        }
    }
}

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
    "SETFCAP",
    "SETGID",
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
    pub network: NetworkMode,
}

/// One existing managed pod discovered during startup re-adoption.
#[derive(Debug, Clone)]
pub struct ExistingSandbox {
    pub pod_name: String,
    /// `None` when the pod is missing a usable sandbox-id label (malformed).
    pub sandbox_id: Option<String>,
    pub label: Option<String>,
    pub network: NetworkMode,
    /// Pod creation timestamp; `None` is treated as malformed.
    pub created_at: Option<OffsetDateTime>,
    pub phase: Option<String>,
    pub terminating: bool,
}

/// Result of [`SandboxBackend::create`].
#[derive(Debug, Clone)]
pub struct CreateResult {
    pub sandbox_id: String,
    pub pod_name: String,
    pub created_at: OffsetDateTime,
}

/// Backend-observed pod status.
#[derive(Debug, Clone)]
pub struct BackendStatus {
    pub exists: bool,
    pub phase: Option<String>,
    pub created_at: Option<OffsetDateTime>,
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
    /// Additional environment variables for this command only (validated by
    /// the manager; reserved names are rejected before reaching the backend).
    pub env: BTreeMap<String, String>,
    /// Optional workspace-relative path where the backend should retain the
    /// complete combined stdout+stderr stream only when the output exceeds the
    /// capture limit. Backends delete the log when output fits within the
    /// limit and apply bounded retention to retained logs. The manager only
    /// returns this path to the caller when the bounded output was truncated.
    pub full_log_path: Option<String>,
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

/// Result of a bounded read used by [`SandboxBackend::download_range`].
#[derive(Debug, Clone, Default)]
pub struct DownloadRange {
    pub data: Vec<u8>,
    pub total_bytes: u64,
}

/// Request passed to [`SandboxBackend::start_job`].
#[derive(Debug, Clone)]
pub struct BackgroundRequest {
    pub job_id: String,
    pub command: String,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// `None` means run until the sandbox is destroyed (no short timeout).
    pub timeout_secs: Option<u64>,
    pub log_path: String,
    pub command_preview: String,
    pub started_at: OffsetDateTime,
}

/// Result of starting a background job.
#[derive(Debug, Clone)]
pub struct BackgroundStart {
    pub pid: u32,
}

/// Persisted metadata and current derived status for a background job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobInfo {
    pub job_id: String,
    pub pid: u32,
    /// `running` or `exited`.
    pub status: String,
    pub exit_code: Option<i32>,
    pub log_path: String,
    pub command_preview: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub timeout_seconds: Option<u64>,
}

/// Result of terminating a tracked background job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillJobResult {
    pub job_id: String,
    /// `killed` or `already_exited`.
    pub status: String,
    pub killed: bool,
    pub exit_code: Option<i32>,
}

/// One directory entry returned by `sandbox_ls`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtime: Option<String>,
}

/// Bounded directory listing returned by [`SandboxBackend::list_dir`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectoryListing {
    pub entries: Vec<DirectoryEntry>,
    pub truncated: bool,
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
    #[error("job not found")]
    JobNotFound,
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

    /// Read up to `length` bytes (capped by `max_bytes`) starting at `offset`
    /// from `path`, returning the returned slice and the total file size.
    /// Slices are allowed even when the total file is larger than `max_bytes`.
    async fn download_range(
        &self,
        sandbox_id: &str,
        path: &str,
        offset: u64,
        length: Option<u64>,
        max_bytes: usize,
    ) -> Result<DownloadRange, BackendError> {
        let data = self.download(sandbox_id, path, max_bytes).await?;
        let total_bytes = data.len() as u64;
        let start = usize::try_from(offset.min(total_bytes)).unwrap_or(data.len());
        let want = length.map_or(max_bytes as u64, |value| value.min(max_bytes as u64));
        let want = usize::try_from(want).unwrap_or(max_bytes);
        let end = start.saturating_add(want).min(data.len());
        Ok(DownloadRange {
            data: data[start..end].to_vec(),
            total_bytes,
        })
    }

    /// Start a detached background job and persist its metadata under
    /// `/workspace/.airlock/jobs/`.
    async fn start_job(
        &self,
        _sandbox_id: &str,
        _request: BackgroundRequest,
    ) -> Result<BackgroundStart, BackendError> {
        Err(BackendError::Invalid(
            "background jobs are not supported by this backend".into(),
        ))
    }

    /// List persisted background jobs with derived running/exited status.
    async fn list_jobs(&self, _sandbox_id: &str) -> Result<Vec<JobInfo>, BackendError> {
        Err(BackendError::Invalid(
            "background jobs are not supported by this backend".into(),
        ))
    }

    /// Terminate a background job's process group (TERM then KILL).
    async fn kill_job(
        &self,
        _sandbox_id: &str,
        _job_id: &str,
    ) -> Result<KillJobResult, BackendError> {
        Err(BackendError::JobNotFound)
    }

    /// List a directory under `/workspace` without following symlinks.
    async fn list_dir(
        &self,
        _sandbox_id: &str,
        _path: Option<&str>,
        _long: bool,
    ) -> Result<DirectoryListing, BackendError> {
        Err(BackendError::Invalid(
            "directory listing is not supported by this backend".into(),
        ))
    }

    /// Delete the sandbox and its processes immediately. Idempotent: deleting a
    /// missing sandbox succeeds. Returns `true` if a sandbox was deleted.
    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError>;

    /// List managed sandbox pods currently present, for startup re-adoption.
    /// Backends without persistent resources may return an empty list.
    async fn list_existing(&self) -> Result<Vec<ExistingSandbox>, BackendError> {
        Ok(Vec::new())
    }

    /// Delete an existing managed pod by its backend identity (used for
    /// malformed pods that have no usable sandbox id). Returns whether a pod
    /// was deleted.
    async fn delete_existing(&self, sandbox: &ExistingSandbox) -> Result<bool, BackendError> {
        match sandbox.sandbox_id.as_deref() {
            Some(id) if !id.is_empty() => self.destroy(id).await,
            _ => Err(BackendError::Invalid(format!(
                "malformed sandbox pod {} has no sandbox id",
                sandbox.pod_name
            ))),
        }
    }

    /// Delete all managed sandboxes except those in `active_sandbox_ids`
    /// (crash recovery). Returns the ids that were deleted.
    async fn cleanup_orphans(
        &self,
        active_sandbox_ids: &[String],
    ) -> Result<Vec<String>, BackendError>;
}
