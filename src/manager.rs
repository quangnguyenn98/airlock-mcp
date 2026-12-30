//! Single-slot sandbox lifecycle manager.
//!
//! The manager owns the one active sandbox slot, enforces idle and maximum
//! lifetimes, limits exec output and file transfers, serializes concurrent
//! state transitions, and records audit logs and Prometheus metrics.
//!
//! All lifecycle timing uses `tokio::time::Instant` so tests can pause time.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;
use thiserror::Error;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::backend::{
    BackendError, CreateRequest, ExecRequest, ExecResult, ResourceLimits, SandboxBackend,
};
use crate::config::Config;
use crate::metrics::Metrics;
use crate::paths::{validate_cwd, validate_label, validate_relative_path};

const MAX_COMMAND_BYTES: usize = 64 * 1024;
const COMMAND_PREVIEW_CHARS: usize = 200;
const COMMAND_PREVIEW_MAX_CHARS: usize = 120;

/// Upload/download content encoding accepted by [`SandboxManager::upload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferEncoding {
    Text,
    Base64,
}

impl TransferEncoding {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Base64 => "base64",
        }
    }
}

/// Manager settings derived from [`Config`].
#[derive(Debug, Clone)]
pub struct ManagerConfig {
    pub idle_ttl: Duration,
    pub max_lifetime: Duration,
    pub cleanup_interval: Duration,
    pub exec_default_timeout: Duration,
    pub exec_max_timeout: Duration,
    pub max_output_bytes: usize,
    pub max_file_bytes: usize,
    pub limits: ResourceLimits,
}

impl From<&Config> for ManagerConfig {
    fn from(config: &Config) -> Self {
        Self {
            idle_ttl: config.idle_ttl(),
            max_lifetime: config.max_lifetime(),
            cleanup_interval: config.cleanup_interval(),
            exec_default_timeout: config.exec_default_timeout(),
            exec_max_timeout: config.exec_max_timeout(),
            max_output_bytes: config.max_output_bytes,
            max_file_bytes: config.max_file_bytes,
            limits: config.resource_limits(),
        }
    }
}

/// Errors surfaced by manager operations. `code()` maps to stable, structured
/// tool error codes.
#[derive(Debug, Error)]
pub enum ManagerError {
    #[error("no active sandbox; call sandbox_create first")]
    NoActiveSandbox,
    #[error("sandbox not found or no longer active")]
    SandboxNotFound,
    #[error("sandbox expired and was destroyed")]
    SandboxExpired,
    #[error("sandbox was destroyed while the operation was running")]
    SandboxDestroyed,
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    FileTooLarge(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("file not found")]
    FileNotFound,
    #[error("sandbox is not running: {0}")]
    NotRunning(String),
    #[error("sandbox backend timed out")]
    BackendTimeout,
    #[error("sandbox backend error")]
    Backend(String),
}

impl ManagerError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoActiveSandbox => "NO_ACTIVE_SANDBOX",
            Self::SandboxNotFound => "SANDBOX_NOT_FOUND",
            Self::SandboxExpired => "SANDBOX_EXPIRED",
            Self::SandboxDestroyed => "SANDBOX_DESTROYED",
            Self::InvalidArgument(_) => "INVALID_ARGUMENTS",
            Self::FileTooLarge(_) => "FILE_TOO_LARGE",
            Self::InvalidPath(_) => "INVALID_PATH",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::NotRunning(_) => "SANDBOX_NOT_RUNNING",
            Self::BackendTimeout => "BACKEND_TIMEOUT",
            Self::Backend(_) => "BACKEND_ERROR",
        }
    }

    /// Sanitized message safe to return to the model.
    #[must_use]
    pub fn public_message(&self) -> String {
        match self {
            Self::Backend(detail) => {
                let preview = crate::backend::kubernetes::bounded_preview(detail, 300);
                if preview.is_empty() {
                    "sandbox backend request failed".to_owned()
                } else {
                    format!("sandbox backend request failed: {preview}")
                }
            }
            other => other.to_string(),
        }
    }
}

/// Result of `sandbox_create`.
#[derive(Debug, Clone, Serialize)]
pub struct CreateOutput {
    pub sandbox_id: String,
    pub created: bool,
    pub label: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub idle_ttl_seconds: u64,
    pub max_lifetime_seconds: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub idle_expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub max_lifetime_expires_at: OffsetDateTime,
    pub limits: ResourceLimits,
}

/// Result of `sandbox_exec`.
#[derive(Debug, Clone, Serialize)]
pub struct ExecOutput {
    pub sandbox_id: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
}

/// Result of `sandbox_upload`.
#[derive(Debug, Clone, Serialize)]
pub struct UploadOutput {
    pub sandbox_id: String,
    pub path: String,
    pub size_bytes: usize,
    pub encoding: String,
}

/// Result of `sandbox_download`.
#[derive(Debug, Clone, Serialize)]
pub struct DownloadOutput {
    pub sandbox_id: String,
    pub path: String,
    pub size_bytes: usize,
    pub encoding: String,
    pub content: String,
}

/// Summary of the most recent exec call for `sandbox_status`.
#[derive(Debug, Clone, Serialize)]
pub struct LastExecInfo {
    pub command_preview: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
    pub outcome: String,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
}

/// Result of `sandbox_status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusOutput {
    pub sandbox_id: Option<String>,
    pub exists: bool,
    pub phase: Option<String>,
    pub message: Option<String>,
    pub label: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    pub idle_seconds: Option<u64>,
    pub idle_ttl_seconds: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub idle_expires_at: Option<OffsetDateTime>,
    pub max_lifetime_seconds: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub max_lifetime_expires_at: Option<OffsetDateTime>,
    pub limits: ResourceLimits,
    pub last_exec: Option<LastExecInfo>,
}

/// Result of `sandbox_destroy`.
#[derive(Debug, Clone, Serialize)]
pub struct DestroyOutput {
    pub sandbox_id: Option<String>,
    pub existed: bool,
    pub destroyed: bool,
}

struct Activity {
    last_activity: Instant,
    last_exec: Option<LastExecInfo>,
}

struct ActiveSandbox {
    id: String,
    label: Option<String>,
    created_at_wall: OffsetDateTime,
    created_at: Instant,
    activity: StdMutex<Activity>,
    in_flight: AtomicUsize,
    destroyed: AtomicBool,
    cancel: CancellationToken,
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ActiveSandbox {
    fn new(id: String, label: Option<String>, created_at_wall: OffsetDateTime) -> Self {
        let now = Instant::now();
        Self {
            id,
            label,
            created_at_wall,
            created_at: now,
            activity: StdMutex::new(Activity {
                last_activity: now,
                last_exec: None,
            }),
            in_flight: AtomicUsize::new(0),
            destroyed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
        }
    }

    fn begin_op(&self) -> InFlightGuard<'_> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightGuard(&self.in_flight)
    }

    fn touch(&self) {
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        activity.last_activity = Instant::now();
    }

    fn last_activity(&self) -> Instant {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_activity
    }

    fn last_exec(&self) -> Option<LastExecInfo> {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_exec
            .clone()
    }

    fn set_last_exec(&self, info: LastExecInfo) {
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        activity.last_activity = Instant::now();
        activity.last_exec = Some(info);
    }

    fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    fn mark_destroyed(&self) {
        self.destroyed.store(true, Ordering::SeqCst);
        self.cancel.cancel();
    }

    fn is_destroyed(&self) -> bool {
        self.destroyed.load(Ordering::SeqCst)
    }

    fn expired_reason(
        &self,
        now: Instant,
        idle_ttl: Duration,
        max_lifetime: Duration,
    ) -> Option<&'static str> {
        if now.saturating_duration_since(self.created_at) >= max_lifetime {
            return Some("max_lifetime");
        }
        if self.in_flight() == 0 && now.saturating_duration_since(self.last_activity()) >= idle_ttl
        {
            return Some("idle_ttl");
        }
        None
    }
}

struct SlotState {
    active: Option<Arc<ActiveSandbox>>,
}

/// Manages the single active sandbox slot and all tool operations.
pub struct SandboxManager {
    backend: Arc<dyn SandboxBackend>,
    config: ManagerConfig,
    metrics: Arc<Metrics>,
    state: Mutex<SlotState>,
}

impl SandboxManager {
    #[must_use]
    pub fn new(
        backend: Arc<dyn SandboxBackend>,
        config: ManagerConfig,
        metrics: Arc<Metrics>,
    ) -> Arc<Self> {
        metrics.set_active_sandboxes(0);
        Arc::new(Self {
            backend,
            config,
            metrics,
            state: Mutex::new(SlotState { active: None }),
        })
    }

    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    #[must_use]
    pub fn config(&self) -> &ManagerConfig {
        &self.config
    }

    fn new_sandbox_id() -> String {
        let simple = Uuid::new_v4().simple().to_string();
        format!("sbx-{}", &simple[..12])
    }

    fn set_gauge_from_state(&self, state: &SlotState) {
        self.metrics
            .set_active_sandboxes(i64::from(state.active.is_some()));
    }

    fn create_output(&self, active: &ActiveSandbox, created: bool) -> CreateOutput {
        let now_wall = OffsetDateTime::now_utc();
        let now = Instant::now();
        let idle_elapsed = now.saturating_duration_since(active.last_activity());
        let idle_remaining = self.config.idle_ttl.saturating_sub(idle_elapsed);
        let max_remaining = self
            .config
            .max_lifetime
            .saturating_sub(now.saturating_duration_since(active.created_at));
        CreateOutput {
            sandbox_id: active.id.clone(),
            created,
            label: active.label.clone(),
            created_at: active.created_at_wall,
            idle_ttl_seconds: self.config.idle_ttl.as_secs(),
            max_lifetime_seconds: self.config.max_lifetime.as_secs(),
            idle_expires_at: now_wall + time_duration(idle_remaining),
            max_lifetime_expires_at: now_wall + time_duration(max_remaining),
            limits: self.config.limits.clone(),
        }
    }

    /// `sandbox_create`: create a sandbox, or return the active one.
    pub async fn create(&self, label: Option<String>) -> Result<CreateOutput, ManagerError> {
        let label = validate_label(label.as_deref())
            .map_err(|e| ManagerError::InvalidArgument(e.to_string()))?;

        loop {
            let mut state = self.state.lock().await;
            if let Some(active) = state.active.clone() {
                let now = Instant::now();
                if let Some(reason) =
                    active.expired_reason(now, self.config.idle_ttl, self.config.max_lifetime)
                {
                    state.active = None;
                    self.set_gauge_from_state(&state);
                    drop(state);
                    self.destroy_slot(active, reason).await;
                    continue;
                }

                match self.backend.status(&active.id).await {
                    Ok(status) if !status.exists => {
                        state.active = None;
                        self.set_gauge_from_state(&state);
                        active.mark_destroyed();
                        self.metrics.record_destroy("absent");
                        info!(
                            event = "sandbox_reaped_externally",
                            sandbox_id = %active.id,
                            "active sandbox pod no longer exists; creating a new one"
                        );
                    }
                    Ok(status) => {
                        self.metrics.record_create("existing");
                        info!(
                            event = "sandbox_existing",
                            sandbox_id = %active.id,
                            phase = ?status.phase,
                            "sandbox_create returned the active sandbox"
                        );
                        return Ok(self.create_output(&active, false));
                    }
                    Err(error) => {
                        warn!(
                            event = "sandbox_status_check_failed",
                            sandbox_id = %active.id,
                            error = %error,
                            "could not verify active sandbox; returning it"
                        );
                        self.metrics.record_create("existing");
                        return Ok(self.create_output(&active, false));
                    }
                }
            }

            let sandbox_id = Self::new_sandbox_id();
            let request = CreateRequest {
                sandbox_id: sandbox_id.clone(),
                label: label.clone(),
            };
            match self.backend.create(request).await {
                Ok(created) => {
                    let active = Arc::new(ActiveSandbox::new(
                        created.sandbox_id.clone(),
                        label.clone(),
                        created.created_at,
                    ));
                    state.active = Some(Arc::clone(&active));
                    self.set_gauge_from_state(&state);
                    self.metrics.record_create("created");
                    info!(
                        event = "sandbox_created",
                        sandbox_id = %created.sandbox_id,
                        pod_name = %created.pod_name,
                        label = ?label,
                        idle_ttl_seconds = self.config.idle_ttl.as_secs(),
                        max_lifetime_seconds = self.config.max_lifetime.as_secs(),
                        "sandbox created"
                    );
                    return Ok(self.create_output(&active, true));
                }
                Err(error) => {
                    self.metrics.record_create("failed");
                    error!(event = "sandbox_create_failed", error = %error, "sandbox create failed");
                    return Err(map_backend_error(error));
                }
            }
        }
    }

    async fn resolves_active(
        &self,
        sandbox_id: Option<&str>,
    ) -> Result<Arc<ActiveSandbox>, ManagerError> {
        let expired = {
            let mut state = self.state.lock().await;
            let Some(active) = state.active.clone() else {
                return Err(ManagerError::NoActiveSandbox);
            };
            if let Some(requested) = sandbox_id
                && requested != active.id
            {
                return Err(ManagerError::SandboxNotFound);
            }
            if active.is_destroyed() {
                state.active = None;
                self.set_gauge_from_state(&state);
                return Err(ManagerError::SandboxDestroyed);
            }
            let now = Instant::now();
            if let Some(reason) =
                active.expired_reason(now, self.config.idle_ttl, self.config.max_lifetime)
            {
                state.active = None;
                self.set_gauge_from_state(&state);
                Some((active, reason))
            } else {
                return Ok(active);
            }
        };

        let Some((active, reason)) = expired else {
            return Err(ManagerError::NoActiveSandbox);
        };
        let id = active.id.clone();
        self.destroy_slot(active, reason).await;
        info!(event = "sandbox_expired", sandbox_id = %id, reason, "sandbox expired before operation");
        Err(ManagerError::SandboxExpired)
    }

    async fn clear_slot_if_active(&self, entry: &Arc<ActiveSandbox>) -> bool {
        let mut state = self.state.lock().await;
        let matches = state
            .active
            .as_ref()
            .is_some_and(|active| active.id == entry.id);
        if matches {
            state.active = None;
            self.set_gauge_from_state(&state);
            entry.mark_destroyed();
        }
        matches
    }

    async fn destroy_slot(&self, active: Arc<ActiveSandbox>, reason: &'static str) {
        active.mark_destroyed();
        match self.backend.destroy(&active.id).await {
            Ok(deleted) => {
                self.metrics
                    .record_destroy(if deleted { "destroyed" } else { "absent" });
                info!(
                    event = "sandbox_destroyed",
                    sandbox_id = %active.id,
                    reason,
                    "sandbox destroyed"
                );
            }
            Err(error) => {
                self.metrics.record_destroy("failed");
                self.metrics.record_cleanup_failure(reason);
                warn!(
                    event = "sandbox_destroy_failed",
                    sandbox_id = %active.id,
                    reason,
                    error = %error,
                    "failed to destroy sandbox; orphan cleanup will retry"
                );
            }
        }
    }

    async fn handle_operation_backend_error(
        &self,
        entry: &Arc<ActiveSandbox>,
        error: BackendError,
    ) -> ManagerError {
        if let BackendError::NotFound | BackendError::NotRunning(_) = &error
            && self.clear_slot_if_active(entry).await
        {
            warn!(
                event = "sandbox_gone",
                sandbox_id = %entry.id,
                error = %error,
                "sandbox backend reports sandbox gone; cleared active slot"
            );
        }
        map_backend_error(error)
    }

    /// `sandbox_exec`: run a command in a fresh `bash -lc` shell.
    pub async fn exec(
        &self,
        sandbox_id: Option<&str>,
        command: String,
        cwd: Option<&str>,
        timeout_secs: Option<u64>,
    ) -> Result<ExecOutput, ManagerError> {
        if command.trim().is_empty() {
            return Err(ManagerError::InvalidArgument(
                "command must not be empty".into(),
            ));
        }
        if command.len() > MAX_COMMAND_BYTES {
            return Err(ManagerError::InvalidArgument(format!(
                "command must not exceed {MAX_COMMAND_BYTES} bytes"
            )));
        }
        if command.contains('\0') {
            return Err(ManagerError::InvalidArgument(
                "command must not contain NUL bytes".into(),
            ));
        }
        let cwd = validate_cwd(cwd).map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let timeout_secs = match timeout_secs {
            Some(0) => {
                return Err(ManagerError::InvalidArgument(
                    "timeout must be at least 1 second".into(),
                ));
            }
            Some(value) if Duration::from_secs(value) > self.config.exec_max_timeout => {
                return Err(ManagerError::InvalidArgument(format!(
                    "timeout must not exceed {} seconds",
                    self.config.exec_max_timeout.as_secs()
                )));
            }
            Some(value) => value,
            None => self.config.exec_default_timeout.as_secs(),
        };

        let entry = self.resolves_active(sandbox_id).await?;
        let guard = entry.begin_op();
        entry.touch();
        let command_preview = preview_command(&command);
        let started = Instant::now();
        let request = ExecRequest {
            command,
            cwd,
            timeout_secs,
            capture_limit_bytes: self.config.max_output_bytes,
        };
        self.exec_inner(
            &entry,
            request,
            &command_preview,
            timeout_secs,
            started,
            guard,
        )
        .await
    }

    /// Run a command, mapping backend errors and clearing a dead slot.
    async fn exec_inner(
        &self,
        entry: &Arc<ActiveSandbox>,
        request: ExecRequest,
        command_preview: &str,
        timeout_secs: u64,
        started: Instant,
        _guard: InFlightGuard<'_>,
    ) -> Result<ExecOutput, ManagerError> {
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => return Err(ManagerError::SandboxDestroyed),
            result = self.backend.exec(&entry.id, request) => result,
        };
        let elapsed = started.elapsed();
        entry.touch();
        match result {
            Ok(raw) => {
                let output = format_exec_output(&raw, self.config.max_output_bytes, timeout_secs);
                let output = ExecOutput {
                    sandbox_id: entry.id.clone(),
                    ..output
                };
                let outcome = if output.timed_out {
                    "timeout"
                } else {
                    "success"
                };
                self.metrics.record_exec(outcome, elapsed.as_secs_f64());
                entry.set_last_exec(LastExecInfo {
                    command_preview: status_command_preview(command_preview),
                    exit_code: output.exit_code,
                    timed_out: output.timed_out,
                    truncated: output.truncated,
                    duration_ms: output.duration_ms,
                    outcome: outcome.to_owned(),
                    finished_at: OffsetDateTime::now_utc(),
                });
                info!(
                    event = "sandbox_exec",
                    sandbox_id = %entry.id,
                    command_preview = %command_preview,
                    exit_code = ?output.exit_code,
                    duration_ms = output.duration_ms,
                    timeout_seconds = timeout_secs,
                    timed_out = output.timed_out,
                    truncated = output.truncated,
                    stdout_bytes = output.stdout_bytes,
                    stderr_bytes = output.stderr_bytes,
                    "sandbox command completed"
                );
                Ok(output)
            }
            Err(error) => {
                let mapped = self.handle_operation_backend_error(entry, error).await;
                let outcome = if matches!(mapped, ManagerError::BackendTimeout) {
                    "timeout"
                } else {
                    "error"
                };
                self.metrics.record_exec(outcome, elapsed.as_secs_f64());
                let duration_ms = elapsed.as_millis().try_into().unwrap_or(u64::MAX);
                if !matches!(mapped, ManagerError::SandboxDestroyed) {
                    entry.set_last_exec(LastExecInfo {
                        command_preview: status_command_preview(command_preview),
                        exit_code: None,
                        timed_out: matches!(mapped, ManagerError::BackendTimeout),
                        truncated: false,
                        duration_ms,
                        outcome: outcome.to_owned(),
                        finished_at: OffsetDateTime::now_utc(),
                    });
                    warn!(
                        event = "sandbox_exec_error",
                        sandbox_id = %entry.id,
                        command_preview = %command_preview,
                        code = mapped.code(),
                        duration_ms,
                        error = %mapped.public_message(),
                        "sandbox command failed"
                    );
                }
                Err(mapped)
            }
        }
    }

    /// `sandbox_upload`: write a bounded file under `/workspace`.
    pub async fn upload(
        &self,
        sandbox_id: Option<&str>,
        path: &str,
        content: &str,
        encoding: TransferEncoding,
    ) -> Result<UploadOutput, ManagerError> {
        let path =
            validate_relative_path(path).map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let max = self.config.max_file_bytes;
        let data = match encoding {
            TransferEncoding::Text => {
                if content.len() > max {
                    self.metrics.record_file_transfer("upload", "too_large", 0);
                    return Err(ManagerError::FileTooLarge(format!(
                        "file is {} bytes; limit is {max} bytes",
                        content.len()
                    )));
                }
                content.as_bytes().to_vec()
            }
            TransferEncoding::Base64 => {
                let max_encoded = max.div_ceil(3) * 4 + 4;
                if content.len() > max_encoded {
                    self.metrics.record_file_transfer("upload", "too_large", 0);
                    return Err(ManagerError::FileTooLarge(format!(
                        "base64 content is too large for the {max}-byte file limit"
                    )));
                }
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(content.as_bytes())
                    .map_err(|_| {
                        ManagerError::InvalidArgument("content is not valid base64".into())
                    })?;
                if decoded.len() > max {
                    self.metrics.record_file_transfer("upload", "too_large", 0);
                    return Err(ManagerError::FileTooLarge(format!(
                        "file is {} bytes; limit is {max} bytes",
                        decoded.len()
                    )));
                }
                decoded
            }
        };

        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        entry.touch();
        let size = data.len();
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => Err(ManagerError::SandboxDestroyed),
            result = self.backend.upload(&entry.id, &path, &data, max) => match result {
                Ok(()) => Ok(()),
                Err(error) => Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        entry.touch();
        match result {
            Ok(()) => {
                self.metrics.record_file_transfer("upload", "success", size);
                info!(
                    event = "sandbox_upload",
                    sandbox_id = %entry.id,
                    path = %path,
                    size_bytes = size,
                    encoding = encoding.as_str(),
                    "file uploaded to sandbox"
                );
                Ok(UploadOutput {
                    sandbox_id: entry.id.clone(),
                    path,
                    size_bytes: size,
                    encoding: encoding.as_str().to_owned(),
                })
            }
            Err(error) => {
                let outcome = if matches!(error, ManagerError::FileTooLarge(_)) {
                    "too_large"
                } else {
                    "error"
                };
                self.metrics.record_file_transfer("upload", outcome, 0);
                if !matches!(error, ManagerError::SandboxDestroyed) {
                    warn!(
                        event = "sandbox_upload_error",
                        sandbox_id = %entry.id,
                        path = %path,
                        size_bytes = size,
                        encoding = encoding.as_str(),
                        code = error.code(),
                        error = %error.public_message(),
                        "sandbox upload failed"
                    );
                }
                Err(error)
            }
        }
    }

    /// `sandbox_download`: read a bounded file from `/workspace`.
    pub async fn download(
        &self,
        sandbox_id: Option<&str>,
        path: &str,
    ) -> Result<DownloadOutput, ManagerError> {
        let path =
            validate_relative_path(path).map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        entry.touch();
        let max = self.config.max_file_bytes;
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => Err(ManagerError::SandboxDestroyed),
            result = self.backend.download(&entry.id, &path, max) => match result {
                Ok(data) => Ok(data),
                Err(error) => Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        entry.touch();
        match result {
            Ok(data) => {
                let size = data.len();
                let (encoding, content) = match text_download(&data) {
                    Some(text) => ("text", text),
                    None => (
                        "base64",
                        base64::engine::general_purpose::STANDARD.encode(&data),
                    ),
                };
                self.metrics
                    .record_file_transfer("download", "success", size);
                info!(
                    event = "sandbox_download",
                    sandbox_id = %entry.id,
                    path = %path,
                    size_bytes = size,
                    encoding,
                    "file downloaded from sandbox"
                );
                Ok(DownloadOutput {
                    sandbox_id: entry.id.clone(),
                    path,
                    size_bytes: size,
                    encoding: encoding.to_owned(),
                    content,
                })
            }
            Err(error) => {
                let outcome = if matches!(error, ManagerError::FileTooLarge(_)) {
                    "too_large"
                } else {
                    "error"
                };
                self.metrics.record_file_transfer("download", outcome, 0);
                if !matches!(error, ManagerError::SandboxDestroyed) {
                    warn!(
                        event = "sandbox_download_error",
                        sandbox_id = %entry.id,
                        path = %path,
                        code = error.code(),
                        error = %error.public_message(),
                        "sandbox download failed"
                    );
                }
                Err(error)
            }
        }
    }

    /// `sandbox_status`: report existence, timings, limits, and last exec.
    pub async fn status(&self, sandbox_id: Option<&str>) -> Result<StatusOutput, ManagerError> {
        let active = {
            let state = self.state.lock().await;
            state.active.clone()
        };
        let Some(active) = active else {
            return Ok(self.missing_status(sandbox_id.map(str::to_owned)));
        };
        if let Some(requested) = sandbox_id
            && requested != active.id
        {
            return Ok(self.missing_status(Some(requested.to_owned())));
        }

        let backend_status = match self.backend.status(&active.id).await {
            Ok(status) => status,
            Err(error) => {
                let mapped = map_backend_error(error);
                warn!(
                    event = "sandbox_status_error",
                    sandbox_id = %active.id,
                    code = mapped.code(),
                    error = %mapped.public_message(),
                    "sandbox status query failed"
                );
                return Err(mapped);
            }
        };

        if !backend_status.exists {
            let cleared = self.clear_slot_if_active(&active).await;
            if cleared {
                self.metrics.record_destroy("absent");
                info!(
                    event = "sandbox_status_missing",
                    sandbox_id = %active.id,
                    "sandbox no longer exists; cleared active slot"
                );
            }
            return Ok(self.missing_status(Some(active.id.clone())));
        }

        let now = Instant::now();
        let last_activity = active.last_activity();
        let idle_elapsed = now.saturating_duration_since(last_activity);
        let idle_remaining = self.config.idle_ttl.saturating_sub(idle_elapsed);
        let max_remaining = self
            .config
            .max_lifetime
            .saturating_sub(now.saturating_duration_since(active.created_at));
        let now_wall = OffsetDateTime::now_utc();
        Ok(StatusOutput {
            sandbox_id: Some(active.id.clone()),
            exists: true,
            phase: backend_status.phase,
            message: backend_status.message,
            label: active.label.clone(),
            created_at: Some(active.created_at_wall),
            idle_seconds: Some(idle_elapsed.as_secs()),
            idle_ttl_seconds: self.config.idle_ttl.as_secs(),
            idle_expires_at: Some(now_wall + time_duration(idle_remaining)),
            max_lifetime_seconds: self.config.max_lifetime.as_secs(),
            max_lifetime_expires_at: Some(now_wall + time_duration(max_remaining)),
            limits: self.config.limits.clone(),
            last_exec: active.last_exec(),
        })
    }

    fn missing_status(&self, sandbox_id: Option<String>) -> StatusOutput {
        StatusOutput {
            sandbox_id,
            exists: false,
            phase: None,
            message: None,
            label: None,
            created_at: None,
            idle_seconds: None,
            idle_ttl_seconds: self.config.idle_ttl.as_secs(),
            idle_expires_at: None,
            max_lifetime_seconds: self.config.max_lifetime.as_secs(),
            max_lifetime_expires_at: None,
            limits: self.config.limits.clone(),
            last_exec: None,
        }
    }

    /// `sandbox_destroy`: delete the active sandbox immediately. Idempotent.
    pub async fn destroy(&self, sandbox_id: Option<&str>) -> Result<DestroyOutput, ManagerError> {
        let taken = {
            let mut state = self.state.lock().await;
            let Some(active) = state.active.clone() else {
                return Ok(DestroyOutput {
                    sandbox_id: sandbox_id.map(str::to_owned),
                    existed: false,
                    destroyed: false,
                });
            };
            if let Some(requested) = sandbox_id
                && requested != active.id
            {
                return Ok(DestroyOutput {
                    sandbox_id: Some(requested.to_owned()),
                    existed: false,
                    destroyed: false,
                });
            }
            state.active = None;
            self.set_gauge_from_state(&state);
            active
        };

        taken.mark_destroyed();
        match self.backend.destroy(&taken.id).await {
            Ok(deleted) => {
                self.metrics
                    .record_destroy(if deleted { "destroyed" } else { "absent" });
                info!(
                    event = "sandbox_destroyed",
                    sandbox_id = %taken.id,
                    reason = "explicit",
                    "sandbox destroyed"
                );
                Ok(DestroyOutput {
                    sandbox_id: Some(taken.id.clone()),
                    existed: true,
                    destroyed: true,
                })
            }
            Err(error) => {
                self.metrics.record_destroy("failed");
                self.metrics.record_cleanup_failure("destroy");
                warn!(
                    event = "sandbox_destroy_failed",
                    sandbox_id = %taken.id,
                    reason = "explicit",
                    error = %error,
                    "failed to destroy sandbox; orphan cleanup will retry"
                );
                Err(map_backend_error(error))
            }
        }
    }

    /// One cleanup pass: destroy the active sandbox if its TTL elapsed.
    pub async fn cleanup_expired(&self) -> Option<String> {
        let expired = {
            let mut state = self.state.lock().await;
            let active = state.active.clone()?;
            let reason = active.expired_reason(
                Instant::now(),
                self.config.idle_ttl,
                self.config.max_lifetime,
            )?;
            state.active = None;
            self.set_gauge_from_state(&state);
            (active, reason)
        };
        let (active, reason) = expired;
        let id = active.id.clone();
        self.destroy_slot(active, reason).await;
        Some(id)
    }

    /// One orphan cleanup pass: remove managed sandbox pods that do not match
    /// the active slot (for example leftovers from a previous process).
    pub async fn run_orphan_cleanup(&self) -> Option<usize> {
        // Hold the state lock across listing/deleting so a sandbox created
        // concurrently can never be mistaken for an orphan.
        let state = self.state.lock().await;
        let active_id = state.active.as_ref().map(|active| active.id.clone());
        match self.backend.cleanup_orphans(active_id.as_deref()).await {
            Ok(deleted) => {
                if !deleted.is_empty() {
                    info!(
                        event = "sandbox_orphans_cleaned",
                        count = deleted.len(),
                        sandbox_ids = ?deleted,
                        "deleted orphaned sandbox pods"
                    );
                }
                Some(deleted.len())
            }
            Err(error) => {
                self.metrics.record_cleanup_failure("orphan");
                warn!(event = "orphan_cleanup_failed", error = %error, "orphan cleanup failed");
                None
            }
        }
    }

    /// Spawn the periodic cleanup task. The task exits when `shutdown`
    /// cancels.
    #[must_use]
    pub fn spawn_cleanup_task(self: &Arc<Self>, shutdown: CancellationToken) -> JoinHandle<()> {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            manager.run_orphan_cleanup().await;
            let mut interval = tokio::time::interval(manager.config.cleanup_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    _ = interval.tick() => {
                        manager.cleanup_expired().await;
                        manager.run_orphan_cleanup().await;
                    }
                }
            }
        })
    }

    /// Best-effort cleanup of the active sandbox during graceful shutdown.
    pub async fn shutdown(&self) {
        let active = {
            let mut state = self.state.lock().await;
            let active = state.active.take();
            self.set_gauge_from_state(&state);
            active
        };
        let Some(active) = active else {
            return;
        };
        active.mark_destroyed();
        match tokio::time::timeout(Duration::from_secs(5), self.backend.destroy(&active.id)).await {
            Ok(Ok(deleted)) => {
                self.metrics
                    .record_destroy(if deleted { "destroyed" } else { "absent" });
                info!(
                    event = "sandbox_destroyed",
                    sandbox_id = %active.id,
                    reason = "shutdown",
                    "sandbox destroyed on shutdown"
                );
            }
            Ok(Err(error)) => {
                self.metrics.record_destroy("failed");
                self.metrics.record_cleanup_failure("shutdown");
                warn!(
                    event = "sandbox_destroy_failed",
                    sandbox_id = %active.id,
                    reason = "shutdown",
                    error = %error,
                    "failed to destroy sandbox on shutdown"
                );
            }
            Err(_) => {
                self.metrics.record_destroy("failed");
                self.metrics.record_cleanup_failure("shutdown");
                warn!(
                    event = "sandbox_destroy_failed",
                    sandbox_id = %active.id,
                    reason = "shutdown",
                    error = "timeout",
                    "sandbox destroy timed out on shutdown"
                );
            }
        }
    }
}

fn time_duration(duration: Duration) -> time::Duration {
    time::Duration::try_from(duration).unwrap_or(time::Duration::ZERO)
}

fn map_backend_error(error: BackendError) -> ManagerError {
    match error {
        BackendError::NotFound => ManagerError::SandboxNotFound,
        BackendError::NotRunning(phase) => ManagerError::NotRunning(phase),
        BackendError::FileNotFound => ManagerError::FileNotFound,
        BackendError::PathEscape => {
            ManagerError::InvalidPath("path escapes the workspace or is a symlink".into())
        }
        BackendError::FileTooLarge => {
            ManagerError::FileTooLarge("file exceeds the configured size limit".into())
        }
        BackendError::Timeout => ManagerError::BackendTimeout,
        BackendError::Invalid(message) => ManagerError::InvalidArgument(message),
        BackendError::Kubernetes(message) | BackendError::Internal(message) => {
            // Keep the sanitized detail internal but available through
            // `public_message()`; logs carry the full error separately.
            ManagerError::Backend(message)
        }
    }
}

/// Bound the command for logs and status: single line, max 200 chars.
pub fn preview_command(command: &str) -> String {
    crate::backend::kubernetes::bounded_preview(command, COMMAND_PREVIEW_CHARS)
}

/// Bound command preview stored in status (shorter than the log preview).
fn status_command_preview(command: &str) -> String {
    crate::backend::kubernetes::bounded_preview(command, COMMAND_PREVIEW_MAX_CHARS)
}

/// Decide whether downloaded bytes can be returned as text. Files with NUL or
/// unusual control characters, or whose JSON-escaped form would be large enough
/// to crowd the model context, are returned as an embedded resource blob
/// instead.
fn text_download(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    let escaped_len: usize = text
        .chars()
        .map(|c| match c {
            '"' | '\\' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum();
    if escaped_len > 3 * 1024 * 1024 {
        return None;
    }
    Some(text.to_owned())
}

fn format_exec_output(raw: &ExecResult, limit: usize, timeout_secs: u64) -> ExecOutput {
    let out_len = raw.stdout.len().min(limit);
    let mut cut_stdout = raw.stdout_truncated || out_len < raw.stdout.len();
    let remaining = limit - out_len;
    let err_len = raw.stderr.len().min(remaining);
    let mut cut_stderr = raw.stderr_truncated || err_len < raw.stderr.len();

    let mut stdout = String::from_utf8_lossy(&raw.stdout[..out_len]).into_owned();
    let mut stderr = String::from_utf8_lossy(&raw.stderr[..err_len]).into_owned();
    let truncated = cut_stdout || cut_stderr;
    if truncated {
        let marker = format!("\n[output truncated: combined limit {limit} bytes]");
        if cut_stdout {
            stdout.push_str(&marker);
            cut_stdout = true;
        } else {
            stderr.push_str(&marker);
            cut_stderr = true;
        }
    }
    let _ = (cut_stdout, cut_stderr);
    if raw.timed_out {
        use std::fmt::Write as _;
        let _ = write!(stderr, "\n[command timed out after {timeout_secs}s]");
    }
    let duration_ms = raw.duration.as_millis().try_into().unwrap_or(u64::MAX);
    ExecOutput {
        sandbox_id: String::new(),
        exit_code: raw.exit_code,
        timed_out: raw.timed_out,
        duration_ms,
        stdout_bytes: stdout.len(),
        stderr_bytes: stderr.len(),
        stdout,
        stderr,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::fake::FakeBackend;
    use std::sync::Arc as StdArc;

    fn test_manager_with(
        backend: StdArc<FakeBackend>,
        edit: impl FnOnce(&mut ManagerConfig),
    ) -> StdArc<SandboxManager> {
        let mut config = ManagerConfig {
            idle_ttl: Duration::from_mins(30),
            max_lifetime: Duration::from_hours(4),
            cleanup_interval: Duration::from_secs(30),
            exec_default_timeout: Duration::from_secs(120),
            exec_max_timeout: Duration::from_secs(600),
            max_output_bytes: 262_144,
            max_file_bytes: 2 * 1024 * 1024,
            limits: ResourceLimits::default(),
        };
        edit(&mut config);
        let metrics = StdArc::new(Metrics::new().unwrap());
        SandboxManager::new(backend, config, metrics)
    }

    fn test_manager(backend: StdArc<FakeBackend>) -> StdArc<SandboxManager> {
        test_manager_with(backend, |_| {})
    }

    #[tokio::test]
    async fn create_returns_existing_active_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let first = manager.create(Some("work".into())).await.unwrap();
        assert!(first.created);
        assert_eq!(first.label.as_deref(), Some("work"));
        assert_eq!(backend.create_calls(), 1);

        let second = manager.create(None).await.unwrap();
        assert!(!second.created);
        assert_eq!(second.sandbox_id, first.sandbox_id);
        assert_eq!(backend.create_calls(), 1);
        assert_eq!(first.limits.cpu_limit, "2");
        assert_eq!(first.idle_ttl_seconds, 1800);
        assert_eq!(first.max_lifetime_seconds, 14_400);
    }

    #[tokio::test]
    async fn concurrent_create_only_creates_one_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let manager = StdArc::clone(&manager);
            handles.push(tokio::spawn(
                async move { manager.create(None).await.unwrap() },
            ));
        }
        let mut ids = std::collections::HashSet::new();
        for handle in handles {
            ids.insert(handle.await.unwrap().sandbox_id);
        }
        assert_eq!(ids.len(), 1);
        assert_eq!(backend.create_calls(), 1);
    }

    #[tokio::test]
    async fn create_failure_is_reported_and_allows_retry() {
        let backend = StdArc::new(FakeBackend::new());
        backend.set_create_error(Some("quota exceeded".into()));
        let manager = test_manager(StdArc::clone(&backend));
        let error = manager.create(None).await.unwrap_err();
        assert_eq!(error.code(), "BACKEND_ERROR");
        assert_eq!(backend.create_calls(), 1);

        let created = manager.create(None).await.unwrap();
        assert!(created.created);
        assert_eq!(backend.create_calls(), 2);
    }

    #[tokio::test]
    async fn exec_passes_request_and_updates_status() {
        let backend = StdArc::new(FakeBackend::new());
        backend.push_exec_result(Ok(ExecResult {
            exit_code: Some(7),
            stdout: b"hello\n".to_vec(),
            stderr: b"warn\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(42),
        }));
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None).await.unwrap();
        let output = manager
            .exec(
                Some(&created.sandbox_id),
                "echo hello".into(),
                Some("sub"),
                Some(30),
            )
            .await
            .unwrap();
        assert_eq!(output.exit_code, Some(7));
        assert_eq!(output.stdout, "hello\n");
        assert_eq!(output.stderr, "warn\n");
        assert!(!output.timed_out);
        assert!(!output.truncated);

        let request = backend.last_exec().unwrap();
        assert_eq!(request.command, "echo hello");
        assert_eq!(request.cwd, "/workspace/sub");
        assert_eq!(request.timeout_secs, 30);
        assert_eq!(request.capture_limit_bytes, 262_144);

        let status = manager.status(None).await.unwrap();
        let last_exec = status.last_exec.expect("last exec recorded");
        assert_eq!(last_exec.exit_code, Some(7));
        assert_eq!(last_exec.outcome, "success");
        assert!(last_exec.command_preview.contains("echo hello"));
    }

    #[tokio::test]
    async fn exec_validates_arguments() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        manager.create(None).await.unwrap();
        assert_eq!(
            manager
                .exec(None, "  ".into(), None, None)
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );
        assert_eq!(
            manager
                .exec(None, "ls".into(), None, Some(0))
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );
        assert_eq!(
            manager
                .exec(None, "ls".into(), None, Some(601))
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );
        assert_eq!(
            manager
                .exec(None, "ls".into(), Some("/etc"), None)
                .await
                .unwrap_err()
                .code(),
            "INVALID_PATH"
        );
        assert_eq!(
            manager
                .exec(Some("wrong-id"), "ls".into(), None, None)
                .await
                .unwrap_err()
                .code(),
            "SANDBOX_NOT_FOUND"
        );
        let default_req = backend.last_exec();
        assert!(default_req.is_none());
    }

    #[tokio::test]
    async fn output_is_capped_with_marker() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_output_bytes = 10;
        });
        backend.push_exec_result(Ok(ExecResult {
            exit_code: Some(0),
            stdout: b"0123456789ABCDEF".to_vec(),
            stderr: b"ERR".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(1),
        }));
        manager.create(None).await.unwrap();
        let output = manager.exec(None, "x".into(), None, None).await.unwrap();
        assert!(output.truncated);
        assert!(output.stdout.starts_with("0123456789"));
        assert!(output.stdout.contains("output truncated"));
        assert_eq!(output.stderr, "");
    }

    #[tokio::test]
    async fn output_truncation_combines_stdout_and_stderr() {
        let raw = ExecResult {
            exit_code: Some(0),
            stdout: b"12345".to_vec(),
            stderr: b"abcde".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::ZERO,
        };
        let output = format_exec_output(&raw, 8, 10);
        assert!(output.truncated);
        assert_eq!(output.stdout, "12345");
        assert!(output.stderr.starts_with("abc"));
        assert!(output.stderr.contains("output truncated"));
    }

    #[tokio::test]
    async fn timeout_result_is_marked() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        backend.push_exec_result(Ok(ExecResult {
            exit_code: Some(124),
            stdout: b"partial".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: true,
            duration: Duration::from_secs(5),
        }));
        manager.create(None).await.unwrap();
        let output = manager
            .exec(None, "sleep 99".into(), None, Some(5))
            .await
            .unwrap();
        assert!(output.timed_out);
        assert_eq!(output.exit_code, Some(124));
        assert!(output.stderr.contains("timed out after 5s"));
        let status = manager.status(None).await.unwrap();
        assert_eq!(status.last_exec.unwrap().outcome, "timeout");
    }

    #[tokio::test]
    async fn upload_download_roundtrip_text_and_base64() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None).await.unwrap();

        let uploaded = manager
            .upload(
                Some(&created.sandbox_id),
                "dir/a.txt",
                "hello\n",
                TransferEncoding::Text,
            )
            .await
            .unwrap();
        assert_eq!(uploaded.size_bytes, 6);
        let downloaded = manager.download(None, "dir/a.txt").await.unwrap();
        assert_eq!(downloaded.encoding, "text");
        assert_eq!(downloaded.content, "hello\n");

        let binary = [0u8, 159, 146, 150];
        let encoded = base64::engine::general_purpose::STANDARD.encode(binary);
        let uploaded = manager
            .upload(None, "bin/data.bin", &encoded, TransferEncoding::Base64)
            .await
            .unwrap();
        assert_eq!(uploaded.size_bytes, 4);
        let downloaded = manager.download(None, "bin/data.bin").await.unwrap();
        assert_eq!(downloaded.encoding, "base64");
        assert_eq!(downloaded.content, encoded);
        assert_eq!(downloaded.size_bytes, 4);
    }

    #[tokio::test]
    async fn upload_validates_paths_encoding_and_size() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_file_bytes = 4;
        });
        manager.create(None).await.unwrap();
        assert_eq!(
            manager
                .upload(None, "/etc/passwd", "x", TransferEncoding::Text)
                .await
                .unwrap_err()
                .code(),
            "INVALID_PATH"
        );
        assert_eq!(
            manager
                .upload(None, "../x", "x", TransferEncoding::Text)
                .await
                .unwrap_err()
                .code(),
            "INVALID_PATH"
        );
        assert_eq!(
            manager
                .upload(None, "a.txt", "12345", TransferEncoding::Text)
                .await
                .unwrap_err()
                .code(),
            "FILE_TOO_LARGE"
        );
        assert_eq!(
            manager
                .upload(None, "a.txt", "!!!!", TransferEncoding::Base64)
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );
        assert_eq!(
            manager
                .upload(None, "a.txt", "MTIzNDU=", TransferEncoding::Base64)
                .await
                .unwrap_err()
                .code(),
            "FILE_TOO_LARGE"
        );
        assert_eq!(
            manager.download(None, "nope.txt").await.unwrap_err().code(),
            "FILE_NOT_FOUND"
        );
        assert_eq!(
            manager
                .download(None, "a/../../b")
                .await
                .unwrap_err()
                .code(),
            "INVALID_PATH"
        );
    }

    #[tokio::test]
    async fn operations_require_an_active_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(backend);
        assert_eq!(
            manager
                .exec(None, "ls".into(), None, None)
                .await
                .unwrap_err()
                .code(),
            "NO_ACTIVE_SANDBOX"
        );
        assert_eq!(
            manager
                .upload(None, "a", "x", TransferEncoding::Text)
                .await
                .unwrap_err()
                .code(),
            "NO_ACTIVE_SANDBOX"
        );
        assert_eq!(
            manager.download(None, "a").await.unwrap_err().code(),
            "NO_ACTIVE_SANDBOX"
        );
        let status = manager.status(None).await.unwrap();
        assert!(!status.exists);
    }

    #[tokio::test]
    async fn destroy_is_idempotent_and_clears_slot() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None).await.unwrap();
        let destroyed = manager.destroy(None).await.unwrap();
        assert!(destroyed.existed);
        assert!(destroyed.destroyed);
        assert_eq!(
            destroyed.sandbox_id.as_deref(),
            Some(created.sandbox_id.as_str())
        );

        let again = manager.destroy(None).await.unwrap();
        assert!(!again.existed);
        assert!(!again.destroyed);

        let mismatch = manager.destroy(None).await.unwrap();
        assert!(!mismatch.existed);

        manager.create(None).await.unwrap();
        let wrong = manager.destroy(Some("sbx-wrong")).await.unwrap();
        assert!(!wrong.existed);
        // Wrong id must not destroy the active sandbox.
        assert!(manager.status(None).await.unwrap().exists);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_ttl_expires_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(10);
            config.max_lifetime = Duration::from_secs(100);
        });
        let created = manager.create(None).await.unwrap();
        assert!(manager.cleanup_expired().await.is_none());
        tokio::time::advance(Duration::from_secs(11)).await;
        let expired = manager.cleanup_expired().await;
        assert_eq!(expired.as_deref(), Some(created.sandbox_id.as_str()));
        assert!(!backend.has_sandbox(&created.sandbox_id));
        assert_eq!(backend.destroy_calls(), 1);
        assert!(!manager.status(None).await.unwrap().exists);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_ttl_is_reset_by_activity() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(10);
            config.max_lifetime = Duration::from_secs(100);
        });
        let created = manager.create(None).await.unwrap();
        tokio::time::advance(Duration::from_secs(7)).await;
        manager.exec(None, "true".into(), None, None).await.unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(manager.cleanup_expired().await.is_none());
        assert!(backend.has_sandbox(&created.sandbox_id));
    }

    #[tokio::test(start_paused = true)]
    async fn max_lifetime_is_enforced_even_with_activity() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(50);
            config.max_lifetime = Duration::from_secs(20);
        });
        let created = manager.create(None).await.unwrap();
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(4)).await;
            manager.exec(None, "true".into(), None, None).await.unwrap();
        }
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(manager.cleanup_expired().await.is_some());
        assert!(!backend.has_sandbox(&created.sandbox_id));
    }

    #[tokio::test(start_paused = true)]
    async fn expired_sandbox_is_replaced_on_next_create() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(5);
            config.max_lifetime = Duration::from_secs(50);
        });
        let first = manager.create(None).await.unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        let second = manager.create(None).await.unwrap();
        assert!(second.created);
        assert_ne!(first.sandbox_id, second.sandbox_id);
        assert_eq!(backend.create_calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn operation_expires_sandbox_before_running() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(5);
            config.max_lifetime = Duration::from_secs(50);
        });
        manager.create(None).await.unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        let error = manager
            .exec(None, "true".into(), None, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "SANDBOX_EXPIRED");
        assert_eq!(backend.create_calls(), 1);
    }

    #[tokio::test]
    async fn orphan_cleanup_deletes_stale_pods_only() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        backend.add_orphan("sbx-old1");
        backend.add_orphan("sbx-old2");

        let deleted = manager.run_orphan_cleanup().await.unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(backend.orphan_ids(), Vec::<String>::new());

        let active = manager.create(None).await.unwrap();
        backend.add_orphan(&active.sandbox_id);
        backend.add_orphan("sbx-orphan");
        let deleted = manager.run_orphan_cleanup().await.unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(backend.orphan_ids(), vec![active.sandbox_id.clone()]);
        assert!(backend.has_sandbox(&active.sandbox_id));
    }

    #[tokio::test]
    async fn externally_deleted_pod_is_replaced_on_create() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let first = manager.create(None).await.unwrap();
        // Simulate external deletion without touching the manager slot.
        assert!(backend.destroy(&first.sandbox_id).await.unwrap());
        let second = manager.create(None).await.unwrap();
        assert!(second.created);
        assert_ne!(second.sandbox_id, first.sandbox_id);
        assert_eq!(backend.create_calls(), 2);
    }

    #[tokio::test]
    async fn backend_not_found_clears_slot() {
        let backend = StdArc::new(FakeBackend::new());
        backend.push_exec_result(Err(BackendError::NotFound));
        let manager = test_manager(StdArc::clone(&backend));
        manager.create(None).await.unwrap();
        let error = manager
            .exec(None, "ls".into(), None, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "SANDBOX_NOT_FOUND");
        let status = manager.status(None).await.unwrap();
        assert!(!status.exists);
    }

    #[tokio::test]
    async fn shutdown_destroys_active_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None).await.unwrap();
        manager.shutdown().await;
        assert!(!backend.has_sandbox(&created.sandbox_id));
        assert_eq!(backend.destroy_calls(), 1);
        assert!(!manager.status(None).await.unwrap().exists);
    }

    #[tokio::test]
    async fn metrics_reflect_lifecycle_and_exec() {
        let backend = StdArc::new(FakeBackend::new());
        backend.push_exec_result(Ok(ExecResult {
            exit_code: Some(0),
            stdout: b"ok".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(5),
        }));
        let manager = test_manager(StdArc::clone(&backend));
        manager.create(None).await.unwrap();
        manager.exec(None, "true".into(), None, None).await.unwrap();
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 1"));
        assert!(text.contains("sandbox_mcp_sandbox_create_total{outcome=\"created\"} 1"));
        assert!(text.contains("sandbox_mcp_exec_total{outcome=\"success\"} 1"));
        assert!(text.contains("sandbox_mcp_exec_duration_seconds_count 1"));
        manager.destroy(None).await.unwrap();
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 0"));
        assert!(text.contains("sandbox_mcp_sandbox_destroy_total{outcome=\"destroyed\"} 1"));
    }

    #[test]
    fn timestamps_serialize_as_rfc3339_strings() {
        use time::format_description::well_known::Rfc3339;
        let now = OffsetDateTime::now_utc();
        let create = CreateOutput {
            sandbox_id: "sbx-test".into(),
            created: true,
            label: None,
            created_at: now,
            idle_ttl_seconds: 1800,
            max_lifetime_seconds: 14_400,
            idle_expires_at: now + time::Duration::seconds(1800),
            max_lifetime_expires_at: now + time::Duration::seconds(14_400),
            limits: ResourceLimits::default(),
        };
        let value = serde_json::to_value(&create).unwrap();
        let created_at = value["created_at"].as_str().expect("timestamp string");
        assert!(created_at.contains('T'), "{created_at}");
        assert!(created_at.ends_with('Z'), "{created_at}");
        assert!(OffsetDateTime::parse(created_at, &Rfc3339).is_ok());
        let idle = value["idle_expires_at"].as_str().expect("idle string");
        assert!(OffsetDateTime::parse(idle, &Rfc3339).is_ok());

        let missing = StatusOutput {
            sandbox_id: None,
            exists: false,
            phase: None,
            message: None,
            label: None,
            created_at: None,
            idle_seconds: None,
            idle_ttl_seconds: 1800,
            idle_expires_at: None,
            max_lifetime_seconds: 14_400,
            max_lifetime_expires_at: None,
            limits: ResourceLimits::default(),
            last_exec: None,
        };
        let value = serde_json::to_value(&missing).unwrap();
        assert!(value["created_at"].is_null());
        assert!(value["idle_expires_at"].is_null());
    }

    #[test]
    fn download_encoding_prefers_safe_text() {
        assert_eq!(text_download(b"hello\n"), Some("hello\n".into()));
        assert_eq!(text_download(b"a\0b"), None);
        assert_eq!(text_download(b"a\x01b"), None);
        assert_eq!(text_download(&[0xff, 0xfe]), None);
        let quoted = vec![b'"'; 2 * 1024 * 1024];
        assert_eq!(
            text_download(&quoted),
            None,
            "escaping would exceed response budget"
        );
    }

    #[tokio::test]
    async fn command_preview_is_bounded() {
        let preview = preview_command(&format!("echo {}\nsecond line\twith tab", "x".repeat(500)));
        assert!(preview.chars().count() <= 201);
        assert!(!preview.contains('\n'));
        let status_preview = status_command_preview(&"x".repeat(500));
        assert!(status_preview.chars().count() <= COMMAND_PREVIEW_MAX_CHARS + 1);
    }
}
