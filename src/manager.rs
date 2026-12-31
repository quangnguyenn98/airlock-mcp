//! Sandbox lifecycle manager.
//!
//! The manager owns the active sandbox map (bounded by `max_sandboxes`,
//! default 1), enforces per-sandbox idle and maximum lifetimes, limits exec
//! output and file transfers, serializes concurrent state transitions, and
//! records audit logs and Prometheus metrics.
//!
//! All lifecycle timing uses `tokio::time::Instant` so tests can pause time.

use std::collections::BTreeMap;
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
    BackendError, BackgroundRequest, CreateRequest, DirectoryEntry, ExecRequest, ExecResult,
    ExistingSandbox, JobInfo, NetworkMode, ResourceLimits, SandboxBackend,
};
use crate::config::Config;
use crate::metrics::Metrics;
use crate::paths::{
    WORKSPACE_ROOT, resolve_cwd, validate_label, validate_ls_path, validate_relative_path,
};

const MAX_COMMAND_BYTES: usize = 64 * 1024;
const COMMAND_PREVIEW_CHARS: usize = 200;
const COMMAND_PREVIEW_MAX_CHARS: usize = 120;
const MAX_ENV_VARS: usize = 64;
const MAX_ENV_BYTES: usize = 32 * 1024;
const RESERVED_ENV_NAMES: &[&str] = &["HOME", "TMPDIR", "PATH"];
const MAX_LS_ENTRIES: usize = 1000;
const ADOPT_LIST_ATTEMPTS: usize = 5;
const ADOPT_LIST_INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const ADOPT_LIST_MAX_BACKOFF: Duration = Duration::from_secs(2);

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
    pub max_jobs: usize,
    pub max_sandboxes: usize,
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
            max_jobs: config.max_jobs,
            max_sandboxes: config.max_sandboxes,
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
    #[error("multiple sandboxes are active; pass sandbox_id to select one")]
    AmbiguousSandbox {
        count: usize,
        active_ids: Vec<String>,
    },
    #[error(
        "sandbox limit reached (max_sandboxes={max}); destroy an existing sandbox or wait for expiry"
    )]
    SandboxLimit { max: usize },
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
    #[error("{0}")]
    OutOfRange(String),
    #[error("job not found")]
    JobNotFound,
    #[error("{0}")]
    JobLimit(String),
    #[error("sandbox is not running: {0}")]
    NotRunning(String),
    #[error("sandbox backend timed out")]
    BackendTimeout,
    #[error("sandbox backend error")]
    Backend(String),
    #[error("sandbox network mode mismatch")]
    NetworkMismatch {
        active: NetworkMode,
        requested: NetworkMode,
    },
}

impl ManagerError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoActiveSandbox => "NO_ACTIVE_SANDBOX",
            Self::AmbiguousSandbox { .. } => "AMBIGUOUS_SANDBOX",
            Self::SandboxLimit { .. } => "SANDBOX_LIMIT",
            Self::SandboxNotFound => "SANDBOX_NOT_FOUND",
            Self::SandboxExpired => "SANDBOX_EXPIRED",
            Self::SandboxDestroyed => "SANDBOX_DESTROYED",
            Self::InvalidArgument(_) => "INVALID_ARGUMENTS",
            Self::FileTooLarge(_) => "FILE_TOO_LARGE",
            Self::InvalidPath(_) => "INVALID_PATH",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::OutOfRange(_) => "OUT_OF_RANGE",
            Self::JobNotFound => "JOB_NOT_FOUND",
            Self::JobLimit(_) => "JOB_LIMIT",
            Self::NotRunning(_) => "SANDBOX_NOT_RUNNING",
            Self::BackendTimeout => "BACKEND_TIMEOUT",
            Self::Backend(_) => "BACKEND_ERROR",
            Self::NetworkMismatch { .. } => "NETWORK_MISMATCH",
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
            Self::NetworkMismatch { active, requested } => format!(
                "active sandbox uses network mode '{}', not '{}'",
                active.as_str(),
                requested.as_str()
            ),
            Self::AmbiguousSandbox { count, active_ids } => format!(
                "multiple sandboxes are active ({count}); pass sandbox_id to select one (active: {})",
                active_ids.join(", ")
            ),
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
    pub network: NetworkMode,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub idle_ttl_seconds: u64,
    pub max_lifetime_seconds: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub idle_expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub max_lifetime_expires_at: OffsetDateTime,
    pub limits: ResourceLimits,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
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
    pub offset: u64,
    pub length: u64,
    pub total_bytes: u64,
    pub eof: bool,
}

/// Result of a background `sandbox_exec`.
#[derive(Debug, Clone, Serialize)]
pub struct BackgroundExecOutput {
    pub sandbox_id: String,
    pub background: bool,
    pub job_id: String,
    pub pid: u32,
    pub log_path: String,
    pub command_preview: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub timeout_seconds: Option<u64>,
}

/// Result of `sandbox_jobs`.
#[derive(Debug, Clone, Serialize)]
pub struct JobsOutput {
    pub sandbox_id: String,
    pub jobs: Vec<JobInfo>,
    pub max_jobs: usize,
}

/// Result of `sandbox_kill`.
#[derive(Debug, Clone, Serialize)]
pub struct KillOutput {
    pub sandbox_id: String,
    pub job_id: String,
    pub status: String,
    pub killed: bool,
    pub exit_code: Option<i32>,
}

/// Result of `sandbox_ls`.
#[derive(Debug, Clone, Serialize)]
pub struct LsOutput {
    pub sandbox_id: String,
    pub path: String,
    pub entries: Vec<DirectoryEntry>,
    pub truncated: bool,
}

/// Options for foreground `sandbox_exec`.
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    pub cwd: Option<String>,
    pub timeout_secs: Option<u64>,
    pub env: BTreeMap<String, String>,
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
    pub network: Option<NetworkMode>,
    pub adopted: bool,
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

/// One active sandbox entry returned by `sandbox_list`.
#[derive(Debug, Clone, Serialize)]
pub struct SandboxListEntry {
    pub sandbox_id: String,
    pub label: Option<String>,
    pub network: NetworkMode,
    pub adopted: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub idle_seconds: u64,
    pub idle_ttl_seconds: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub idle_expires_at: OffsetDateTime,
    pub max_lifetime_seconds: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub max_lifetime_expires_at: OffsetDateTime,
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exec: Option<LastExecInfo>,
}

/// Result of `sandbox_list`.
#[derive(Debug, Clone, Serialize)]
pub struct ListOutput {
    pub count: usize,
    pub max_sandboxes: usize,
    pub sandboxes: Vec<SandboxListEntry>,
}

/// Result of `sandbox_extend`.
#[derive(Debug, Clone, Serialize)]
pub struct ExtendOutput {
    pub sandbox_id: String,
    pub ttl_seconds: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub idle_expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub max_lifetime_expires_at: OffsetDateTime,
}

/// Summary of startup re-adoption.
#[derive(Debug, Clone, Default)]
pub struct AdoptionSummary {
    /// Newest adopted sandbox id (kept for single-sandbox compatibility).
    pub adopted_sandbox_id: Option<String>,
    /// All adopted sandbox ids, newest first.
    pub adopted_sandbox_ids: Vec<String>,
    pub deleted_malformed: usize,
    pub deleted_expired: usize,
    pub deleted_excess: usize,
    pub ignored_terminating: usize,
}

/// Result of `sandbox_destroy`.
#[derive(Debug, Clone, Serialize)]
pub struct DestroyOutput {
    pub sandbox_id: Option<String>,
    pub existed: bool,
    pub destroyed: bool,
}

#[allow(clippy::struct_field_names)]
struct Activity {
    last_activity: Instant,
    idle_expires_at: Instant,
    last_exec: Option<LastExecInfo>,
    cwd: String,
}

struct ActiveSandbox {
    id: String,
    label: Option<String>,
    network: NetworkMode,
    adopted: bool,
    created_at_wall: OffsetDateTime,
    created_at: Instant,
    default_idle_ttl: Duration,
    activity: StdMutex<Activity>,
    jobs_lock: Mutex<()>,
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
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: String,
        label: Option<String>,
        network: NetworkMode,
        adopted: bool,
        created_at_wall: OffsetDateTime,
        created_at: Instant,
        idle_ttl: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            id,
            label,
            network,
            adopted,
            created_at_wall,
            created_at,
            default_idle_ttl: idle_ttl,
            activity: StdMutex::new(Activity {
                last_activity: now,
                idle_expires_at: now + idle_ttl,
                last_exec: None,
                cwd: WORKSPACE_ROOT.to_owned(),
            }),
            jobs_lock: Mutex::new(()),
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
        let now = Instant::now();
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        activity.last_activity = now;
        activity.idle_expires_at = now + self.default_idle_ttl;
    }

    fn last_activity(&self) -> Instant {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_activity
    }

    fn idle_expires_at(&self) -> Instant {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .idle_expires_at
    }

    fn extend_idle(&self, ttl: Duration, max_lifetime: Duration) -> bool {
        let now = Instant::now();
        let max_deadline = self.created_at + max_lifetime;
        if now >= max_deadline {
            return false;
        }
        let new_deadline = (now + ttl).min(max_deadline);
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        activity.last_activity = now;
        activity.idle_expires_at = new_deadline;
        true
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

    fn remembered_cwd(&self) -> String {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cwd
            .clone()
    }

    fn set_cwd(&self, cwd: String) {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cwd = cwd;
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

    fn expired_reason(&self, now: Instant, max_lifetime: Duration) -> Option<&'static str> {
        if now.saturating_duration_since(self.created_at) >= max_lifetime {
            return Some("max_lifetime");
        }
        if self.in_flight() == 0 && now >= self.idle_expires_at() {
            return Some("idle_ttl");
        }
        None
    }
}

struct SlotState {
    active: BTreeMap<String, Arc<ActiveSandbox>>,
}

fn ambiguous_error(state: &SlotState) -> ManagerError {
    let active_ids: Vec<String> = state.active.keys().cloned().collect();
    ManagerError::AmbiguousSandbox {
        count: active_ids.len(),
        active_ids,
    }
}

/// Manages the active sandbox map and all tool operations.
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
            state: Mutex::new(SlotState {
                active: BTreeMap::new(),
            }),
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
            .set_active_sandboxes(i64::try_from(state.active.len()).unwrap_or(i64::MAX));
    }

    #[allow(clippy::cast_precision_loss)]
    fn update_lifecycle_metrics(&self, active: &ActiveSandbox) {
        let now = Instant::now();
        let idle_remaining = active.idle_expires_at().saturating_duration_since(now);
        let idle_expires = OffsetDateTime::now_utc() + time_duration(idle_remaining);
        let age_seconds = now
            .saturating_duration_since(active.created_at)
            .as_secs_f64();
        self.metrics.set_sandbox_lifecycle(
            &active.id,
            idle_expires.unix_timestamp() as f64,
            age_seconds,
        );
    }

    fn clear_lifecycle_metrics(&self, sandbox_id: &str) {
        self.metrics.clear_sandbox_lifecycle(sandbox_id);
    }

    fn create_output(&self, active: &ActiveSandbox, created: bool) -> CreateOutput {
        self.update_lifecycle_metrics(active);
        let now_wall = OffsetDateTime::now_utc();
        let now = Instant::now();
        let idle_remaining = active.idle_expires_at().saturating_duration_since(now);
        let max_remaining = self
            .config
            .max_lifetime
            .saturating_sub(now.saturating_duration_since(active.created_at));
        CreateOutput {
            sandbox_id: active.id.clone(),
            created,
            label: active.label.clone(),
            network: active.network,
            created_at: active.created_at_wall,
            idle_ttl_seconds: self.config.idle_ttl.as_secs(),
            max_lifetime_seconds: self.config.max_lifetime.as_secs(),
            idle_expires_at: now_wall + time_duration(idle_remaining),
            max_lifetime_expires_at: now_wall + time_duration(max_remaining),
            limits: self.config.limits.clone(),
            hint: if self.config.max_sandboxes > 1 {
                Some(
                    "multiple sandboxes may be active: pass the returned sandbox_id to subsequent \
                     tool calls; omitting sandbox_id returns AMBIGUOUS_SANDBOX"
                        .to_owned(),
                )
            } else {
                None
            },
        }
    }

    /// `sandbox_create`: create a sandbox, or (with `max_sandboxes = 1`)
    /// return the active one.
    pub async fn create(
        &self,
        label: Option<String>,
        network: Option<NetworkMode>,
    ) -> Result<CreateOutput, ManagerError> {
        let label = validate_label(label.as_deref())
            .map_err(|e| ManagerError::InvalidArgument(e.to_string()))?;

        loop {
            let mut state = self.state.lock().await;
            if self.config.max_sandboxes == 1
                && let Some(active) = state.active.values().next().cloned()
            {
                let now = Instant::now();
                if let Some(reason) = active.expired_reason(now, self.config.max_lifetime) {
                    state.active.remove(&active.id);
                    self.set_gauge_from_state(&state);
                    self.clear_lifecycle_metrics(&active.id);
                    drop(state);
                    self.destroy_slot(active, reason).await;
                    continue;
                }

                match self.backend.status(&active.id).await {
                    Ok(status) if !status.exists => {
                        state.active.remove(&active.id);
                        self.set_gauge_from_state(&state);
                        self.clear_lifecycle_metrics(&active.id);
                        active.mark_destroyed();
                        self.metrics.record_destroy("absent");
                        info!(
                            event = "sandbox_reaped_externally",
                            sandbox_id = %active.id,
                            "active sandbox pod no longer exists; creating a new one"
                        );
                    }
                    Ok(status) => {
                        if let Some(requested) = network
                            && requested != active.network
                        {
                            self.metrics.record_create("failed");
                            warn!(
                                event = "sandbox_network_mismatch",
                                sandbox_id = %active.id,
                                active_network = active.network.as_str(),
                                requested_network = requested.as_str(),
                                "sandbox_create requested a different network mode"
                            );
                            return Err(ManagerError::NetworkMismatch {
                                active: active.network,
                                requested,
                            });
                        }
                        self.metrics.record_create("existing");
                        info!(
                            event = "sandbox_existing",
                            sandbox_id = %active.id,
                            phase = ?status.phase,
                            network = active.network.as_str(),
                            "sandbox_create returned the active sandbox"
                        );
                        return Ok(self.create_output(&active, false));
                    }
                    Err(error) => {
                        if let Some(requested) = network
                            && requested != active.network
                        {
                            self.metrics.record_create("failed");
                            return Err(ManagerError::NetworkMismatch {
                                active: active.network,
                                requested,
                            });
                        }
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
            } else if self.config.max_sandboxes > 1 {
                let now = Instant::now();
                let expired: Vec<(Arc<ActiveSandbox>, &'static str)> = state
                    .active
                    .values()
                    .filter_map(|active| {
                        active
                            .expired_reason(now, self.config.max_lifetime)
                            .map(|reason| (Arc::clone(active), reason))
                    })
                    .collect();
                if !expired.is_empty() {
                    for (active, _) in &expired {
                        state.active.remove(&active.id);
                        self.clear_lifecycle_metrics(&active.id);
                    }
                    self.set_gauge_from_state(&state);
                    drop(state);
                    for (active, reason) in expired {
                        info!(
                            event = "sandbox_expired",
                            sandbox_id = %active.id,
                            reason,
                            "sandbox expired before create"
                        );
                        self.destroy_slot(active, reason).await;
                    }
                    continue;
                }

                if state.active.len() >= self.config.max_sandboxes {
                    let snapshot: Vec<Arc<ActiveSandbox>> =
                        state.active.values().cloned().collect();
                    let mut absent = Vec::new();
                    for active in snapshot {
                        if let Ok(status) = self.backend.status(&active.id).await
                            && !status.exists
                        {
                            absent.push(active);
                        }
                    }
                    if !absent.is_empty() {
                        for active in absent {
                            if state.active.remove(&active.id).is_some() {
                                self.clear_lifecycle_metrics(&active.id);
                                active.mark_destroyed();
                                self.metrics.record_destroy("absent");
                                info!(
                                    event = "sandbox_reaped_externally",
                                    sandbox_id = %active.id,
                                    "active sandbox pod no longer exists; freeing capacity"
                                );
                            }
                        }
                        self.set_gauge_from_state(&state);
                        continue;
                    }
                    self.metrics.record_create("failed");
                    warn!(
                        event = "sandbox_limit_reached",
                        active_sandboxes = state.active.len(),
                        max_sandboxes = self.config.max_sandboxes,
                        "sandbox_create rejected: sandbox limit reached"
                    );
                    return Err(ManagerError::SandboxLimit {
                        max: self.config.max_sandboxes,
                    });
                }
            }

            let network = network.unwrap_or(NetworkMode::Public);
            let sandbox_id = Self::new_sandbox_id();
            let request = CreateRequest {
                sandbox_id: sandbox_id.clone(),
                label: label.clone(),
                network,
            };
            match self.backend.create(request).await {
                Ok(created) => {
                    let active = Arc::new(ActiveSandbox::new(
                        created.sandbox_id.clone(),
                        label.clone(),
                        network,
                        false,
                        created.created_at,
                        Instant::now(),
                        self.config.idle_ttl,
                    ));
                    state
                        .active
                        .insert(created.sandbox_id.clone(), Arc::clone(&active));
                    self.set_gauge_from_state(&state);
                    self.metrics.record_create("created");
                    info!(
                        event = "sandbox_created",
                        sandbox_id = %created.sandbox_id,
                        pod_name = %created.pod_name,
                        label = ?label,
                        network = network.as_str(),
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
            if state.active.is_empty() {
                return Err(ManagerError::NoActiveSandbox);
            }
            let active = if let Some(requested) = sandbox_id {
                match state.active.get(requested) {
                    Some(active) => Arc::clone(active),
                    None => return Err(ManagerError::SandboxNotFound),
                }
            } else {
                if state.active.len() > 1 {
                    return Err(ambiguous_error(&state));
                }
                Arc::clone(
                    state
                        .active
                        .values()
                        .next()
                        .expect("active map is not empty"),
                )
            };
            if active.is_destroyed() {
                state.active.remove(&active.id);
                self.set_gauge_from_state(&state);
                self.clear_lifecycle_metrics(&active.id);
                return Err(ManagerError::SandboxDestroyed);
            }
            let now = Instant::now();
            if let Some(reason) = active.expired_reason(now, self.config.max_lifetime) {
                state.active.remove(&active.id);
                self.set_gauge_from_state(&state);
                self.clear_lifecycle_metrics(&active.id);
                Some((active, reason))
            } else {
                drop(state);
                self.update_lifecycle_metrics(&active);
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
        let matches = state.active.remove(&entry.id).is_some();
        if matches {
            self.set_gauge_from_state(&state);
            self.clear_lifecycle_metrics(&entry.id);
            entry.mark_destroyed();
        }
        matches
    }

    async fn destroy_slot(&self, active: Arc<ActiveSandbox>, reason: &'static str) {
        self.clear_lifecycle_metrics(&active.id);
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
                "sandbox backend reports sandbox gone; cleared active sandbox entry"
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
        self.exec_with_options(
            sandbox_id,
            command,
            ExecOptions {
                cwd: cwd.map(str::to_owned),
                timeout_secs,
                env: BTreeMap::new(),
            },
        )
        .await
    }

    /// `sandbox_exec` with optional env, remembered cwd, and timeout options.
    pub async fn exec_with_options(
        &self,
        sandbox_id: Option<&str>,
        command: String,
        options: ExecOptions,
    ) -> Result<ExecOutput, ManagerError> {
        validate_command(&command)?;
        validate_env(&options.env)?;
        let timeout_secs = match options.timeout_secs {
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
        let explicit_cwd = options.cwd.as_deref();
        if let Some(cwd) = explicit_cwd {
            resolve_cwd(WORKSPACE_ROOT, Some(cwd))
                .map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        }

        let entry = self.resolves_active(sandbox_id).await?;
        let resolved_cwd = resolve_cwd(&entry.remembered_cwd(), explicit_cwd)
            .map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let guard = entry.begin_op();
        entry.touch();
        self.update_lifecycle_metrics(&entry);
        let command_preview = preview_command(&command);
        let started = Instant::now();
        let exec_id = new_id("exec");
        let full_log_path = format!(".airlock/exec/{exec_id}.log");
        let request = ExecRequest {
            command,
            cwd: resolved_cwd.clone(),
            timeout_secs,
            capture_limit_bytes: self.config.max_output_bytes,
            env: options.env,
            full_log_path: Some(full_log_path.clone()),
        };
        self.exec_inner(
            &entry,
            request,
            &command_preview,
            timeout_secs,
            started,
            guard,
            explicit_cwd.is_some(),
            resolved_cwd,
            full_log_path,
        )
        .await
    }

    /// `sandbox_exec` with `background=true`: start a detached job.
    pub async fn start_background(
        &self,
        sandbox_id: Option<&str>,
        command: String,
        cwd: Option<&str>,
        timeout_secs: Option<u64>,
        env: BTreeMap<String, String>,
    ) -> Result<BackgroundExecOutput, ManagerError> {
        validate_command(&command)?;
        validate_env(&env)?;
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
            Some(value) => Some(value),
            None => None,
        };
        if let Some(cwd) = cwd {
            resolve_cwd(WORKSPACE_ROOT, Some(cwd))
                .map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        }

        let entry = self.resolves_active(sandbox_id).await?;
        let resolved_cwd = resolve_cwd(&entry.remembered_cwd(), cwd)
            .map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let _jobs_guard = entry.jobs_lock.lock().await;
        let _guard = entry.begin_op();
        entry.touch();
        self.update_lifecycle_metrics(&entry);
        let started = Instant::now();

        let existing = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => return Err(ManagerError::SandboxDestroyed),
            result = self.backend.list_jobs(&entry.id) => match result {
                Ok(jobs) => jobs,
                Err(error) => return Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        let running = existing
            .iter()
            .filter(|job| job.status == "running")
            .count();
        if running >= self.config.max_jobs {
            return Err(ManagerError::JobLimit(format!(
                "background job limit reached ({})",
                self.config.max_jobs
            )));
        }

        let job_id = new_id("job");
        let log_path = format!("/workspace/.airlock/jobs/{job_id}.log");
        let started_at = OffsetDateTime::now_utc();
        let command_preview = status_command_preview(&command);
        let request = BackgroundRequest {
            job_id: job_id.clone(),
            command,
            cwd: resolved_cwd.clone(),
            env,
            timeout_secs,
            log_path: log_path.clone(),
            command_preview: command_preview.clone(),
            started_at,
        };
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => return Err(ManagerError::SandboxDestroyed),
            result = self.backend.start_job(&entry.id, request) => result,
        };
        let elapsed = started.elapsed();
        match result {
            Ok(start) => {
                if cwd.is_some() {
                    entry.set_cwd(resolved_cwd);
                }
                self.metrics.record_exec("success", elapsed.as_secs_f64());
                info!(
                    event = "sandbox_exec_background",
                    sandbox_id = %entry.id,
                    job_id = %job_id,
                    pid = start.pid,
                    command_preview = %command_preview,
                    timeout_seconds = ?timeout_secs,
                    log_path = %log_path,
                    "sandbox background job started"
                );
                Ok(BackgroundExecOutput {
                    sandbox_id: entry.id.clone(),
                    background: true,
                    job_id,
                    pid: start.pid,
                    log_path,
                    command_preview,
                    started_at,
                    timeout_seconds: timeout_secs,
                })
            }
            Err(error) => {
                let mapped = self.handle_operation_backend_error(&entry, error).await;
                self.metrics.record_exec("error", elapsed.as_secs_f64());
                if !matches!(mapped, ManagerError::SandboxDestroyed) {
                    warn!(
                        event = "sandbox_exec_background_error",
                        sandbox_id = %entry.id,
                        command_preview = %command_preview,
                        code = mapped.code(),
                        error = %mapped.public_message(),
                        "sandbox background job failed to start"
                    );
                }
                Err(mapped)
            }
        }
    }

    /// Run a command, mapping backend errors and clearing a dead slot.
    #[allow(clippy::too_many_arguments)]
    async fn exec_inner(
        &self,
        entry: &Arc<ActiveSandbox>,
        request: ExecRequest,
        command_preview: &str,
        timeout_secs: u64,
        started: Instant,
        _guard: InFlightGuard<'_>,
        explicit_cwd: bool,
        resolved_cwd: String,
        full_log_path: String,
    ) -> Result<ExecOutput, ManagerError> {
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => return Err(ManagerError::SandboxDestroyed),
            result = self.backend.exec(&entry.id, request) => result,
        };
        let elapsed = started.elapsed();
        entry.touch();
        self.update_lifecycle_metrics(entry);
        match result {
            Ok(raw) => {
                let mut output =
                    format_exec_output(&raw, self.config.max_output_bytes, timeout_secs);
                if output.truncated {
                    output.log_path = Some(full_log_path);
                }
                let output = ExecOutput {
                    sandbox_id: entry.id.clone(),
                    ..output
                };
                if explicit_cwd && !raw.timed_out {
                    entry.set_cwd(resolved_cwd);
                }
                self.metrics
                    .record_exec_output(raw.stdout.len() + raw.stderr.len());
                if output.truncated {
                    self.metrics.record_exec_truncated();
                }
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
                    log_path = ?output.log_path,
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
        self.update_lifecycle_metrics(&entry);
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
        self.update_lifecycle_metrics(&entry);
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
        self.download_with_range(sandbox_id, path, None, None).await
    }

    /// `sandbox_download` with optional byte offset/length slicing.
    pub async fn download_with_range(
        &self,
        sandbox_id: Option<&str>,
        path: &str,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> Result<DownloadOutput, ManagerError> {
        let path =
            validate_relative_path(path).map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let max = self.config.max_file_bytes;
        if let Some(length) = length
            && (length == 0 || length > max as u64)
        {
            return Err(ManagerError::InvalidArgument(format!(
                "length must be between 1 and {max} bytes"
            )));
        }
        let full_download = offset.is_none() && length.is_none();
        let effective_offset = offset.unwrap_or(0);
        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        entry.touch();
        self.update_lifecycle_metrics(&entry);
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => Err(ManagerError::SandboxDestroyed),
            result = self.backend.download_range(&entry.id, &path, effective_offset, length, max) => match result {
                Ok(range) => Ok(range),
                Err(error) => Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        entry.touch();
        match result {
            Ok(range) => {
                if effective_offset > range.total_bytes {
                    return Err(ManagerError::OutOfRange(format!(
                        "offset {effective_offset} exceeds file size {}",
                        range.total_bytes
                    )));
                }
                if full_download && range.total_bytes > max as u64 {
                    self.metrics
                        .record_file_transfer("download", "too_large", 0);
                    return Err(ManagerError::FileTooLarge(format!(
                        "file is {} bytes; limit is {max} bytes",
                        range.total_bytes
                    )));
                }
                let total_bytes = range.total_bytes;
                let mut data = range.data;
                let allowed = length.map_or(max, |value| usize::try_from(value).unwrap_or(max));
                if data.len() > allowed {
                    data.truncate(allowed);
                }
                let remaining = total_bytes.saturating_sub(effective_offset);
                if data.len() as u64 > remaining {
                    data.truncate(usize::try_from(remaining).unwrap_or(data.len()));
                }
                let returned = data.len();
                let eof = effective_offset.saturating_add(returned as u64) >= total_bytes;
                let (encoding, content) = match text_download(&data) {
                    Some(text) => ("text", text),
                    None => (
                        "base64",
                        base64::engine::general_purpose::STANDARD.encode(&data),
                    ),
                };
                self.metrics
                    .record_file_transfer("download", "success", returned);
                info!(
                    event = "sandbox_download",
                    sandbox_id = %entry.id,
                    path = %path,
                    size_bytes = returned,
                    offset = effective_offset,
                    length = returned,
                    total_bytes,
                    eof,
                    encoding,
                    "file downloaded from sandbox"
                );
                Ok(DownloadOutput {
                    sandbox_id: entry.id.clone(),
                    path,
                    size_bytes: returned,
                    encoding: encoding.to_owned(),
                    content,
                    offset: effective_offset,
                    length: returned as u64,
                    total_bytes,
                    eof,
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
                        offset = effective_offset,
                        code = error.code(),
                        error = %error.public_message(),
                        "sandbox download failed"
                    );
                }
                Err(error)
            }
        }
    }

    /// `sandbox_jobs`: list persisted background jobs with derived status.
    pub async fn jobs(&self, sandbox_id: Option<&str>) -> Result<JobsOutput, ManagerError> {
        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        entry.touch();
        self.update_lifecycle_metrics(&entry);
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => Err(ManagerError::SandboxDestroyed),
            result = self.backend.list_jobs(&entry.id) => match result {
                Ok(jobs) => Ok(jobs),
                Err(error) => Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        match result {
            Ok(mut jobs) => {
                jobs.sort_by(|a, b| {
                    a.started_at
                        .cmp(&b.started_at)
                        .then_with(|| a.job_id.cmp(&b.job_id))
                });
                info!(
                    event = "sandbox_jobs",
                    sandbox_id = %entry.id,
                    count = jobs.len(),
                    "listed sandbox background jobs"
                );
                Ok(JobsOutput {
                    sandbox_id: entry.id.clone(),
                    jobs,
                    max_jobs: self.config.max_jobs,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// `sandbox_kill`: terminate a background job's process group.
    pub async fn kill_job(
        &self,
        sandbox_id: Option<&str>,
        job_id: &str,
    ) -> Result<KillOutput, ManagerError> {
        validate_job_id(job_id)?;
        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        let _jobs_guard = entry.jobs_lock.lock().await;
        entry.touch();
        self.update_lifecycle_metrics(&entry);
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => Err(ManagerError::SandboxDestroyed),
            result = self.backend.kill_job(&entry.id, job_id) => match result {
                Ok(outcome) => Ok(outcome),
                Err(error) => Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        match result {
            Ok(outcome) => {
                info!(
                    event = "sandbox_kill",
                    sandbox_id = %entry.id,
                    job_id = %outcome.job_id,
                    status = %outcome.status,
                    killed = outcome.killed,
                    exit_code = ?outcome.exit_code,
                    "sandbox background job kill processed"
                );
                Ok(KillOutput {
                    sandbox_id: entry.id.clone(),
                    job_id: outcome.job_id,
                    status: outcome.status,
                    killed: outcome.killed,
                    exit_code: outcome.exit_code,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// `sandbox_ls`: list a directory under `/workspace`.
    pub async fn ls(
        &self,
        sandbox_id: Option<&str>,
        path: Option<&str>,
        long: bool,
    ) -> Result<LsOutput, ManagerError> {
        let rel = validate_ls_path(path).map_err(|e| ManagerError::InvalidPath(e.to_string()))?;
        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        entry.touch();
        self.update_lifecycle_metrics(&entry);
        let result = tokio::select! {
            biased;
            () = entry.cancel.cancelled() => Err(ManagerError::SandboxDestroyed),
            result = self.backend.list_dir(&entry.id, rel.as_deref(), long) => match result {
                Ok(listing) => Ok(listing),
                Err(error) => Err(self.handle_operation_backend_error(&entry, error).await),
            },
        };
        match result {
            Ok(mut listing) => {
                let mut truncated = listing.truncated;
                if listing.entries.len() > MAX_LS_ENTRIES {
                    listing.entries.truncate(MAX_LS_ENTRIES);
                    truncated = true;
                }
                let display_path = rel.clone().unwrap_or_else(|| ".".to_owned());
                info!(
                    event = "sandbox_ls",
                    sandbox_id = %entry.id,
                    path = %display_path,
                    long,
                    entries = listing.entries.len(),
                    truncated,
                    "listed sandbox directory"
                );
                Ok(LsOutput {
                    sandbox_id: entry.id.clone(),
                    path: display_path,
                    entries: listing.entries,
                    truncated,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// `sandbox_status`: report existence, timings, limits, and last exec.
    pub async fn status(&self, sandbox_id: Option<&str>) -> Result<StatusOutput, ManagerError> {
        let active = {
            let state = self.state.lock().await;
            if state.active.is_empty() {
                return Ok(self.missing_status(sandbox_id.map(str::to_owned)));
            }
            if let Some(requested) = sandbox_id {
                match state.active.get(requested) {
                    Some(active) => Arc::clone(active),
                    None => return Ok(self.missing_status(Some(requested.to_owned()))),
                }
            } else {
                if state.active.len() > 1 {
                    return Err(ambiguous_error(&state));
                }
                Arc::clone(
                    state
                        .active
                        .values()
                        .next()
                        .expect("active map is not empty"),
                )
            }
        };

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
                    "sandbox no longer exists; cleared active sandbox entry"
                );
            }
            return Ok(self.missing_status(Some(active.id.clone())));
        }

        self.update_lifecycle_metrics(&active);
        let now = Instant::now();
        let last_activity = active.last_activity();
        let idle_elapsed = now.saturating_duration_since(last_activity);
        let idle_remaining = active.idle_expires_at().saturating_duration_since(now);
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
            network: Some(active.network),
            adopted: active.adopted,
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

    /// `sandbox_list`: read-only snapshot of all active sandboxes.
    pub async fn list(&self) -> Result<ListOutput, ManagerError> {
        let actives: Vec<Arc<ActiveSandbox>> = {
            let state = self.state.lock().await;
            state.active.values().cloned().collect()
        };
        let mut entries = Vec::with_capacity(actives.len());
        for active in actives {
            let backend_status = match self.backend.status(&active.id).await {
                Ok(status) => status,
                Err(error) => {
                    let mapped = map_backend_error(error);
                    warn!(
                        event = "sandbox_list_status_error",
                        sandbox_id = %active.id,
                        code = mapped.code(),
                        error = %mapped.public_message(),
                        "sandbox list status query failed"
                    );
                    return Err(mapped);
                }
            };
            self.update_lifecycle_metrics(&active);
            let now = Instant::now();
            let last_activity = active.last_activity();
            let idle_elapsed = now.saturating_duration_since(last_activity);
            let idle_remaining = active.idle_expires_at().saturating_duration_since(now);
            let max_remaining = self
                .config
                .max_lifetime
                .saturating_sub(now.saturating_duration_since(active.created_at));
            let now_wall = OffsetDateTime::now_utc();
            entries.push(SandboxListEntry {
                sandbox_id: active.id.clone(),
                label: active.label.clone(),
                network: active.network,
                adopted: active.adopted,
                created_at: active.created_at_wall,
                idle_seconds: idle_elapsed.as_secs(),
                idle_ttl_seconds: self.config.idle_ttl.as_secs(),
                idle_expires_at: now_wall + time_duration(idle_remaining),
                max_lifetime_seconds: self.config.max_lifetime.as_secs(),
                max_lifetime_expires_at: now_wall + time_duration(max_remaining),
                exists: backend_status.exists,
                phase: backend_status.phase,
                message: backend_status.message,
                last_exec: active.last_exec(),
            });
        }
        entries.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.sandbox_id.cmp(&b.sandbox_id))
        });
        let count = entries.len();
        info!(
            event = "sandbox_list",
            count,
            max_sandboxes = self.config.max_sandboxes,
            "listed active sandboxes"
        );
        Ok(ListOutput {
            count,
            max_sandboxes: self.config.max_sandboxes,
            sandboxes: entries,
        })
    }

    fn missing_status(&self, sandbox_id: Option<String>) -> StatusOutput {
        StatusOutput {
            sandbox_id,
            exists: false,
            phase: None,
            message: None,
            label: None,
            network: None,
            adopted: false,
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

    /// `sandbox_extend`: explicitly extend the idle TTL without changing the
    /// hard maximum lifetime. Counts as sandbox activity.
    pub async fn extend(
        &self,
        sandbox_id: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<ExtendOutput, ManagerError> {
        let idle_ttl_secs = self.config.idle_ttl.as_secs();
        let ttl_secs = ttl_secs.unwrap_or(idle_ttl_secs);
        if ttl_secs == 0 || ttl_secs > idle_ttl_secs {
            return Err(ManagerError::InvalidArgument(format!(
                "ttl_secs must be between 1 and {idle_ttl_secs} seconds"
            )));
        }
        let entry = self.resolves_active(sandbox_id).await?;
        let _guard = entry.begin_op();
        if !entry.extend_idle(Duration::from_secs(ttl_secs), self.config.max_lifetime) {
            return Err(ManagerError::SandboxExpired);
        }
        self.update_lifecycle_metrics(&entry);
        let now = Instant::now();
        let now_wall = OffsetDateTime::now_utc();
        let idle_remaining = entry.idle_expires_at().saturating_duration_since(now);
        let max_remaining = self
            .config
            .max_lifetime
            .saturating_sub(now.saturating_duration_since(entry.created_at));
        let idle_expires_at = now_wall + time_duration(idle_remaining);
        let max_lifetime_expires_at = now_wall + time_duration(max_remaining);
        info!(
            event = "sandbox_extend",
            sandbox_id = %entry.id,
            ttl_seconds = ttl_secs,
            idle_expires_at = %idle_expires_at,
            max_lifetime_expires_at = %max_lifetime_expires_at,
            "sandbox idle TTL extended"
        );
        Ok(ExtendOutput {
            sandbox_id: entry.id.clone(),
            ttl_seconds: ttl_secs,
            idle_expires_at,
            max_lifetime_expires_at,
        })
    }

    /// `sandbox_reset`: destroy the active sandbox and create a fresh empty
    /// one with the same label and network mode. No workspace snapshot is
    /// restored (future work).
    pub async fn reset(&self, sandbox_id: Option<&str>) -> Result<CreateOutput, ManagerError> {
        let mut state = self.state.lock().await;
        if state.active.is_empty() {
            return Err(ManagerError::NoActiveSandbox);
        }
        let active = if let Some(requested) = sandbox_id {
            match state.active.get(requested) {
                Some(active) => Arc::clone(active),
                None => return Err(ManagerError::SandboxNotFound),
            }
        } else {
            if state.active.len() > 1 {
                return Err(ambiguous_error(&state));
            }
            Arc::clone(
                state
                    .active
                    .values()
                    .next()
                    .expect("active map is not empty"),
            )
        };
        if active.is_destroyed() {
            state.active.remove(&active.id);
            self.set_gauge_from_state(&state);
            self.clear_lifecycle_metrics(&active.id);
            return Err(ManagerError::SandboxDestroyed);
        }
        let old_id = active.id.clone();
        let label = active.label.clone();
        let network = active.network;
        state.active.remove(&old_id);
        self.set_gauge_from_state(&state);
        self.clear_lifecycle_metrics(&old_id);
        active.mark_destroyed();

        match self.backend.destroy(&old_id).await {
            Ok(deleted) => {
                self.metrics
                    .record_destroy(if deleted { "destroyed" } else { "absent" });
                info!(
                    event = "sandbox_destroyed",
                    sandbox_id = %old_id,
                    reason = "reset",
                    "sandbox destroyed for reset"
                );
            }
            Err(error) => {
                self.metrics.record_destroy("failed");
                self.metrics.record_cleanup_failure("reset");
                warn!(
                    event = "sandbox_destroy_failed",
                    sandbox_id = %old_id,
                    reason = "reset",
                    error = %error,
                    "failed to destroy sandbox for reset"
                );
                return Err(map_backend_error(error));
            }
        }

        let sandbox_id = Self::new_sandbox_id();
        let request = CreateRequest {
            sandbox_id,
            label: label.clone(),
            network,
        };
        match self.backend.create(request).await {
            Ok(created) => {
                let fresh = Arc::new(ActiveSandbox::new(
                    created.sandbox_id.clone(),
                    label.clone(),
                    network,
                    false,
                    created.created_at,
                    Instant::now(),
                    self.config.idle_ttl,
                ));
                state
                    .active
                    .insert(created.sandbox_id.clone(), Arc::clone(&fresh));
                self.set_gauge_from_state(&state);
                self.metrics.record_create("created");
                info!(
                    event = "sandbox_created",
                    sandbox_id = %created.sandbox_id,
                    previous_sandbox_id = %old_id,
                    pod_name = %created.pod_name,
                    label = ?label,
                    network = network.as_str(),
                    reason = "reset",
                    "sandbox recreated by reset"
                );
                Ok(self.create_output(&fresh, true))
            }
            Err(error) => {
                self.metrics.record_create("failed");
                error!(
                    event = "sandbox_reset_failed",
                    previous_sandbox_id = %old_id,
                    error = %error,
                    "sandbox reset create failed"
                );
                Err(map_backend_error(error))
            }
        }
    }

    /// Adopt existing labeled sandbox pods at startup. Retries the initial
    /// list a few times with short backoff, then fails closed. Up to
    /// `max_sandboxes` newest Pending/Running non-terminating pods are adopted;
    /// older excess, expired, malformed, and non-Pending/Running pods are
    /// deleted; terminating pods are ignored.
    pub async fn adopt_existing(&self) -> Result<AdoptionSummary, ManagerError> {
        let mut attempt = 1;
        let mut backoff = ADOPT_LIST_INITIAL_BACKOFF;
        let pods = loop {
            match self.backend.list_existing().await {
                Ok(pods) => break pods,
                Err(error) => {
                    if attempt >= ADOPT_LIST_ATTEMPTS {
                        error!(
                            event = "sandbox_adopt_list_failed",
                            attempt,
                            error = %error,
                            "failed to list existing sandboxes at startup"
                        );
                        return Err(map_backend_error(error));
                    }
                    warn!(
                        event = "sandbox_adopt_list_retry",
                        attempt,
                        backoff_ms = backoff.as_millis(),
                        error = %error,
                        "listing existing sandboxes failed; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    attempt += 1;
                    backoff = backoff.saturating_mul(2).min(ADOPT_LIST_MAX_BACKOFF);
                }
            }
        };
        info!(
            event = "sandbox_adopt_list",
            count = pods.len(),
            "listed existing managed sandbox pods at startup"
        );

        let now_wall = OffsetDateTime::now_utc();
        let now_instant = Instant::now();
        let max_lifetime = time_duration(self.config.max_lifetime);
        let mut summary = AdoptionSummary::default();
        let mut eligible: Vec<(OffsetDateTime, ExistingSandbox)> = Vec::new();
        let mut malformed: Vec<ExistingSandbox> = Vec::new();
        let mut wrong_phase: Vec<ExistingSandbox> = Vec::new();

        for pod in pods {
            if pod.terminating {
                summary.ignored_terminating += 1;
                continue;
            }
            let Some(sandbox_id) = pod.sandbox_id.as_deref() else {
                malformed.push(pod);
                continue;
            };
            if !valid_sandbox_id(sandbox_id) {
                malformed.push(pod);
                continue;
            }
            let Some(created_at) = pod.created_at else {
                malformed.push(pod);
                continue;
            };
            if matches!(pod.phase.as_deref(), Some("Pending" | "Running")) {
                eligible.push((created_at, pod));
            } else {
                wrong_phase.push(pod);
            }
        }

        for pod in malformed {
            match self.backend.delete_existing(&pod).await {
                Ok(deleted) => {
                    summary.deleted_malformed += 1;
                    if deleted {
                        self.metrics.record_destroy("destroyed");
                    } else {
                        self.metrics.record_destroy("absent");
                    }
                    info!(
                        event = "sandbox_adopt_malformed_deleted",
                        pod = %pod.pod_name,
                        "deleted malformed labeled sandbox pod at startup"
                    );
                }
                Err(error) => {
                    self.metrics.record_cleanup_failure("orphan");
                    warn!(
                        event = "sandbox_adopt_delete_failed",
                        pod = %pod.pod_name,
                        reason = "malformed",
                        error = %error,
                        "failed to delete malformed sandbox pod at startup"
                    );
                }
            }
        }
        for pod in wrong_phase {
            let id = pod.sandbox_id.as_deref().unwrap_or_default();
            match self.backend.destroy(id).await {
                Ok(deleted) => {
                    summary.deleted_malformed += 1;
                    self.metrics
                        .record_destroy(if deleted { "destroyed" } else { "absent" });
                    info!(
                        event = "sandbox_adopt_stale_deleted",
                        sandbox_id = %id,
                        phase = ?pod.phase,
                        "deleted non-adoptable sandbox pod at startup"
                    );
                }
                Err(error) => {
                    self.metrics.record_cleanup_failure("orphan");
                    warn!(
                        event = "sandbox_adopt_delete_failed",
                        sandbox_id = %id,
                        reason = "phase",
                        error = %error,
                        "failed to delete non-adoptable sandbox pod at startup"
                    );
                }
            }
        }

        let mut active_eligible = Vec::new();
        for (created_at, pod) in eligible {
            if now_wall - created_at >= max_lifetime {
                let id = pod.sandbox_id.as_deref().unwrap_or_default();
                match self.backend.destroy(id).await {
                    Ok(deleted) => {
                        summary.deleted_expired += 1;
                        self.metrics
                            .record_destroy(if deleted { "destroyed" } else { "absent" });
                        info!(
                            event = "sandbox_adopt_expired_deleted",
                            sandbox_id = %id,
                            "deleted expired sandbox pod at startup"
                        );
                    }
                    Err(error) => {
                        self.metrics.record_cleanup_failure("orphan");
                        warn!(
                            event = "sandbox_adopt_delete_failed",
                            sandbox_id = %id,
                            reason = "expired",
                            error = %error,
                            "failed to delete expired sandbox pod at startup"
                        );
                    }
                }
            } else {
                active_eligible.push((created_at, pod));
            }
        }
        active_eligible.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.pod_name.cmp(&b.1.pod_name)));

        let max_adopt = self.config.max_sandboxes.max(1);
        let mut selected: Vec<ExistingSandbox> = Vec::new();
        let mut seen_ids = std::collections::HashSet::new();
        for (index, (_, pod)) in active_eligible.into_iter().enumerate() {
            let id = pod.sandbox_id.clone().unwrap_or_default();
            let duplicate = !seen_ids.insert(id.clone());
            if index >= max_adopt || duplicate {
                match self.backend.destroy(&id).await {
                    Ok(deleted) => {
                        summary.deleted_excess += 1;
                        self.metrics
                            .record_destroy(if deleted { "destroyed" } else { "absent" });
                        info!(
                            event = "sandbox_adopt_excess_deleted",
                            sandbox_id = %id,
                            max_sandboxes = max_adopt,
                            "deleted excess sandbox pod at startup (capacity exceeded)"
                        );
                    }
                    Err(error) => {
                        self.metrics.record_cleanup_failure("orphan");
                        warn!(
                            event = "sandbox_adopt_delete_failed",
                            sandbox_id = %id,
                            reason = "excess",
                            error = %error,
                            "failed to delete excess sandbox pod at startup"
                        );
                    }
                }
                continue;
            }
            selected.push(pod);
        }

        let mut adopted_sandboxes = Vec::new();
        for pod in selected {
            let id = pod.sandbox_id.clone().unwrap_or_default();
            let created_at_wall = pod.created_at.unwrap_or(now_wall);
            let elapsed = (now_wall - created_at_wall).max(time::Duration::ZERO);
            let elapsed_std = Duration::try_from(elapsed).unwrap_or_default();
            let created_instant = now_instant.checked_sub(elapsed_std).unwrap_or(now_instant);
            let label = pod.label.clone();
            let active = Arc::new(ActiveSandbox::new(
                id,
                label,
                pod.network,
                true,
                created_at_wall,
                created_instant,
                self.config.idle_ttl,
            ));
            adopted_sandboxes.push((pod, active));
        }

        if !adopted_sandboxes.is_empty() {
            let mut state = self.state.lock().await;
            for (_, active) in &adopted_sandboxes {
                state.active.insert(active.id.clone(), Arc::clone(active));
            }
            self.set_gauge_from_state(&state);
            drop(state);
            for (pod, active) in &adopted_sandboxes {
                let id = active.id.clone();
                self.update_lifecycle_metrics(active);
                summary.adopted_sandbox_ids.push(id.clone());
                if summary.adopted_sandbox_id.is_none() {
                    summary.adopted_sandbox_id = Some(id.clone());
                }
                info!(
                    event = "sandbox_adopted",
                    sandbox_id = %id,
                    pod_name = %pod.pod_name,
                    phase = ?pod.phase,
                    network = pod.network.as_str(),
                    label = ?active.label,
                    created_at = %active.created_at_wall,
                    idle_ttl_seconds = self.config.idle_ttl.as_secs(),
                    max_lifetime_seconds = self.config.max_lifetime.as_secs(),
                    "adopted existing sandbox pod at startup"
                );
            }
        }
        info!(
            event = "sandbox_adopt_complete",
            adopted_sandbox_id = ?summary.adopted_sandbox_id,
            adopted_sandbox_ids = ?summary.adopted_sandbox_ids,
            deleted_malformed = summary.deleted_malformed,
            deleted_expired = summary.deleted_expired,
            deleted_excess = summary.deleted_excess,
            ignored_terminating = summary.ignored_terminating,
            "startup sandbox re-adoption complete"
        );
        Ok(summary)
    }

    /// `sandbox_destroy`: delete the active sandbox immediately. Idempotent.
    pub async fn destroy(&self, sandbox_id: Option<&str>) -> Result<DestroyOutput, ManagerError> {
        let taken = {
            let mut state = self.state.lock().await;
            if state.active.is_empty() {
                return Ok(DestroyOutput {
                    sandbox_id: sandbox_id.map(str::to_owned),
                    existed: false,
                    destroyed: false,
                });
            }
            let active = if let Some(requested) = sandbox_id {
                match state.active.remove(requested) {
                    Some(active) => active,
                    None => {
                        return Ok(DestroyOutput {
                            sandbox_id: Some(requested.to_owned()),
                            existed: false,
                            destroyed: false,
                        });
                    }
                }
            } else {
                if state.active.len() > 1 {
                    return Err(ambiguous_error(&state));
                }
                let id = state
                    .active
                    .keys()
                    .next()
                    .cloned()
                    .expect("active map is not empty");
                state.active.remove(&id).expect("active entry exists")
            };
            self.set_gauge_from_state(&state);
            self.clear_lifecycle_metrics(&active.id);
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

    /// One cleanup pass: destroy every active sandbox whose TTL elapsed.
    /// Returns the first destroyed sandbox id (if any).
    pub async fn cleanup_expired(&self) -> Option<String> {
        self.cleanup_expired_ids().await.into_iter().next()
    }

    async fn cleanup_expired_ids(&self) -> Vec<String> {
        let expired = {
            let mut state = self.state.lock().await;
            let now = Instant::now();
            let expired_ids: Vec<(String, &'static str)> = state
                .active
                .values()
                .filter_map(|active| {
                    active
                        .expired_reason(now, self.config.max_lifetime)
                        .map(|reason| (active.id.clone(), reason))
                })
                .collect();
            if expired_ids.is_empty() {
                let remaining: Vec<Arc<ActiveSandbox>> = state.active.values().cloned().collect();
                drop(state);
                for active in remaining {
                    self.update_lifecycle_metrics(&active);
                }
                return Vec::new();
            }
            let mut expired = Vec::new();
            for (id, reason) in expired_ids {
                if let Some(active) = state.active.remove(&id) {
                    self.clear_lifecycle_metrics(&id);
                    expired.push((active, reason));
                }
            }
            self.set_gauge_from_state(&state);
            let remaining: Vec<Arc<ActiveSandbox>> = state.active.values().cloned().collect();
            drop(state);
            for active in remaining {
                self.update_lifecycle_metrics(&active);
            }
            expired
        };
        let mut ids = Vec::new();
        for (active, reason) in expired {
            ids.push(active.id.clone());
            self.destroy_slot(active, reason).await;
        }
        ids
    }

    /// One orphan cleanup pass: remove managed sandbox pods that do not match
    /// any active sandbox (for example leftovers from a previous process).
    pub async fn run_orphan_cleanup(&self) -> Option<usize> {
        // Hold the state lock across listing/deleting so a sandbox created
        // concurrently can never be mistaken for an orphan.
        let state = self.state.lock().await;
        let active_ids: Vec<String> = state.active.keys().cloned().collect();
        match self.backend.cleanup_orphans(&active_ids).await {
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

    /// Preserve active sandboxes during graceful shutdown so the next server
    /// process can re-adopt them at startup. Explicit `sandbox_destroy` /
    /// `sandbox_reset`, TTL expiry, and each Pod's `activeDeadlineSeconds`
    /// still remove sandboxes deterministically.
    pub async fn shutdown(&self) {
        let ids: Vec<String> = {
            let state = self.state.lock().await;
            state.active.keys().cloned().collect()
        };
        info!(
            event = "sandboxes_preserved_on_shutdown",
            count = ids.len(),
            sandbox_ids = ?ids,
            "sandbox-mcp stopped without deleting active sandboxes; startup will re-adopt them"
        );
    }
}

fn new_id(prefix: &str) -> String {
    let simple = Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &simple[..12])
}

fn validate_command(command: &str) -> Result<(), ManagerError> {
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
    Ok(())
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_env(env: &BTreeMap<String, String>) -> Result<(), ManagerError> {
    if env.len() > MAX_ENV_VARS {
        return Err(ManagerError::InvalidArgument(format!(
            "env must not contain more than {MAX_ENV_VARS} variables"
        )));
    }
    let mut total = 0usize;
    for (name, value) in env {
        if !valid_env_name(name) {
            return Err(ManagerError::InvalidArgument(format!(
                "env variable name {name:?} must match [A-Za-z_][A-Za-z0-9_]*"
            )));
        }
        if RESERVED_ENV_NAMES.contains(&name.as_str()) {
            return Err(ManagerError::InvalidArgument(format!(
                "env variable {name} is reserved and cannot be overridden"
            )));
        }
        if value.contains('\0') {
            return Err(ManagerError::InvalidArgument(format!(
                "env variable {name} must not contain NUL bytes"
            )));
        }
        total = total.saturating_add(name.len()).saturating_add(value.len());
    }
    if total > MAX_ENV_BYTES {
        return Err(ManagerError::InvalidArgument(format!(
            "env must not exceed {MAX_ENV_BYTES} bytes total"
        )));
    }
    Ok(())
}

fn valid_sandbox_id(sandbox_id: &str) -> bool {
    !sandbox_id.is_empty()
        && sandbox_id.len() <= 40
        && sandbox_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn validate_job_id(job_id: &str) -> Result<(), ManagerError> {
    if job_id.is_empty()
        || job_id.len() > 64
        || !job_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ManagerError::InvalidArgument(
            "job_id must be 1-64 characters of [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(())
}

fn time_duration(duration: Duration) -> time::Duration {
    time::Duration::try_from(duration).unwrap_or(time::Duration::ZERO)
}

fn map_backend_error(error: BackendError) -> ManagerError {
    match error {
        BackendError::NotFound => ManagerError::SandboxNotFound,
        BackendError::NotRunning(phase) => ManagerError::NotRunning(phase),
        BackendError::FileNotFound => ManagerError::FileNotFound,
        BackendError::JobNotFound => ManagerError::JobNotFound,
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
        log_path: None,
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
            max_jobs: 8,
            max_sandboxes: 1,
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
        let first = manager.create(Some("work".into()), None).await.unwrap();
        assert!(first.created);
        assert_eq!(first.label.as_deref(), Some("work"));
        assert_eq!(backend.create_calls(), 1);

        let second = manager.create(None, None).await.unwrap();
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
            handles.push(tokio::spawn(async move {
                manager.create(None, None).await.unwrap()
            }));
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
        let error = manager.create(None, None).await.unwrap_err();
        assert_eq!(error.code(), "BACKEND_ERROR");
        assert_eq!(backend.create_calls(), 1);

        let created = manager.create(None, None).await.unwrap();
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
        let created = manager.create(None, None).await.unwrap();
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
        manager.create(None, None).await.unwrap();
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
        manager.create(None, None).await.unwrap();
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
        manager.create(None, None).await.unwrap();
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
        let created = manager.create(None, None).await.unwrap();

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
        manager.create(None, None).await.unwrap();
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
        let created = manager.create(None, None).await.unwrap();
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

        manager.create(None, None).await.unwrap();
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
        let created = manager.create(None, None).await.unwrap();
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
        let created = manager.create(None, None).await.unwrap();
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
        let created = manager.create(None, None).await.unwrap();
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
        let first = manager.create(None, None).await.unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        let second = manager.create(None, None).await.unwrap();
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
        manager.create(None, None).await.unwrap();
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

        let active = manager.create(None, None).await.unwrap();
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
        let first = manager.create(None, None).await.unwrap();
        // Simulate external deletion without touching the manager slot.
        assert!(backend.destroy(&first.sandbox_id).await.unwrap());
        let second = manager.create(None, None).await.unwrap();
        assert!(second.created);
        assert_ne!(second.sandbox_id, first.sandbox_id);
        assert_eq!(backend.create_calls(), 2);
    }

    #[tokio::test]
    async fn backend_not_found_clears_slot() {
        let backend = StdArc::new(FakeBackend::new());
        backend.push_exec_result(Err(BackendError::NotFound));
        let manager = test_manager(StdArc::clone(&backend));
        manager.create(None, None).await.unwrap();
        let error = manager
            .exec(None, "ls".into(), None, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "SANDBOX_NOT_FOUND");
        let status = manager.status(None).await.unwrap();
        assert!(!status.exists);
    }

    #[tokio::test]
    async fn shutdown_preserves_active_sandbox_for_readopt() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None, None).await.unwrap();
        manager.shutdown().await;
        assert!(backend.has_sandbox(&created.sandbox_id));
        assert_eq!(backend.destroy_calls(), 0);
        assert!(manager.status(None).await.unwrap().exists);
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
        manager.create(None, None).await.unwrap();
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
            network: NetworkMode::Public,
            created_at: now,
            idle_ttl_seconds: 1800,
            max_lifetime_seconds: 14_400,
            idle_expires_at: now + time::Duration::seconds(1800),
            max_lifetime_expires_at: now + time::Duration::seconds(14_400),
            limits: ResourceLimits::default(),
            hint: None,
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
            network: None,
            adopted: false,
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
    async fn exec_env_validation_and_passthrough() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        manager.create(None, None).await.unwrap();

        let mut env = BTreeMap::new();
        env.insert("FOO".to_owned(), "bar baz".to_owned());
        manager
            .exec_with_options(
                None,
                "env".into(),
                ExecOptions {
                    env: env.clone(),
                    ..ExecOptions::default()
                },
            )
            .await
            .unwrap();
        let request = backend.last_exec().unwrap();
        assert_eq!(request.env, env);

        for reserved in ["HOME", "TMPDIR", "PATH"] {
            let mut bad = BTreeMap::new();
            bad.insert(reserved.to_owned(), "/tmp".to_owned());
            let error = manager
                .exec_with_options(
                    None,
                    "true".into(),
                    ExecOptions {
                        env: bad,
                        ..ExecOptions::default()
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), "INVALID_ARGUMENTS", "{reserved}");
        }

        let mut bad = BTreeMap::new();
        bad.insert("1BAD".to_owned(), "x".to_owned());
        assert_eq!(
            manager
                .exec_with_options(
                    None,
                    "true".into(),
                    ExecOptions {
                        env: bad,
                        ..ExecOptions::default()
                    },
                )
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );

        let mut bad = BTreeMap::new();
        bad.insert("BAD".to_owned(), "a\0b".to_owned());
        assert_eq!(
            manager
                .exec_with_options(
                    None,
                    "true".into(),
                    ExecOptions {
                        env: bad,
                        ..ExecOptions::default()
                    },
                )
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );

        let mut many = BTreeMap::new();
        for index in 0..65 {
            many.insert(format!("VAR_{index}"), "x".to_owned());
        }
        assert_eq!(
            manager
                .exec_with_options(
                    None,
                    "true".into(),
                    ExecOptions {
                        env: many,
                        ..ExecOptions::default()
                    },
                )
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );

        let mut large = BTreeMap::new();
        large.insert("BIG".to_owned(), "x".repeat(32 * 1024));
        assert_eq!(
            manager
                .exec_with_options(
                    None,
                    "true".into(),
                    ExecOptions {
                        env: large,
                        ..ExecOptions::default()
                    },
                )
                .await
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENTS"
        );
    }

    #[tokio::test]
    async fn remembered_cwd_tracks_successful_explicit_execs() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None, None).await.unwrap();

        manager
            .exec(None, "pwd".into(), Some("work"), None)
            .await
            .unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/work");

        manager.exec(None, "pwd".into(), None, None).await.unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/work");

        manager
            .exec(None, "pwd".into(), Some("nested"), None)
            .await
            .unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/work/nested");

        backend.push_exec_result(Err(BackendError::Internal("boom".into())));
        let error = manager
            .exec(None, "pwd".into(), Some("other"), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "BACKEND_ERROR");
        manager.exec(None, "pwd".into(), None, None).await.unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/work/nested");

        manager.destroy(None).await.unwrap();
        manager.create(None, None).await.unwrap();
        manager.exec(None, "pwd".into(), None, None).await.unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace");
        assert_ne!(created.sandbox_id, "");
    }

    #[tokio::test]
    async fn truncated_exec_returns_downloadable_full_log() {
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
        manager.create(None, None).await.unwrap();
        let output = manager.exec(None, "x".into(), None, None).await.unwrap();
        assert!(output.truncated);
        let log_path = output.log_path.clone().expect("log_path when truncated");
        assert!(log_path.starts_with(".airlock/exec/"), "{log_path}");
        assert_eq!(
            std::path::Path::new(&log_path)
                .extension()
                .and_then(|ext| ext.to_str()),
            Some("log")
        );
        let log = manager.download(None, &log_path).await.unwrap();
        assert_eq!(log.content, "0123456789ABCDEFERR");

        manager.exec(None, "true".into(), None, None).await.unwrap();
        let small = manager.exec(None, "x".into(), None, None).await.unwrap();
        assert!(!small.truncated);
        assert_eq!(small.log_path, None);
    }

    #[tokio::test]
    async fn background_jobs_list_kill_and_limit() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_jobs = 1;
        });
        let created = manager.create(None, None).await.unwrap();
        let mut env = BTreeMap::new();
        env.insert("JOB_ENV".to_owned(), "yes".to_owned());
        let started = manager
            .start_background(None, "sleep 100".into(), Some("work"), Some(30), env)
            .await
            .unwrap();
        assert!(started.background);
        assert_eq!(started.sandbox_id, created.sandbox_id);
        assert!(started.job_id.starts_with("job-"));
        assert_eq!(
            started.log_path,
            format!("/workspace/.airlock/jobs/{}.log", started.job_id)
        );
        assert_eq!(started.timeout_seconds, Some(30));

        let jobs = manager.jobs(None).await.unwrap();
        assert_eq!(jobs.jobs.len(), 1);
        assert_eq!(jobs.jobs[0].job_id, started.job_id);
        assert_eq!(jobs.jobs[0].status, "running");
        assert_eq!(jobs.jobs[0].pid, started.pid);
        assert_eq!(jobs.jobs[0].timeout_seconds, Some(30));

        let metadata = manager
            .download(None, &format!(".airlock/jobs/{}.json", started.job_id))
            .await
            .unwrap();
        assert!(metadata.content.contains(&started.job_id));

        let limit = manager
            .start_background(None, "true".into(), None, None, BTreeMap::new())
            .await
            .unwrap_err();
        assert_eq!(limit.code(), "JOB_LIMIT");

        let killed = manager.kill_job(None, &started.job_id).await.unwrap();
        assert!(killed.killed);
        assert_eq!(killed.status, "killed");
        let again = manager.kill_job(None, &started.job_id).await.unwrap();
        assert!(!again.killed);
        assert_eq!(again.status, "already_exited");
        let missing = manager.kill_job(None, "job-missing").await.unwrap_err();
        assert_eq!(missing.code(), "JOB_NOT_FOUND");

        let jobs = manager.jobs(None).await.unwrap();
        assert_eq!(jobs.jobs[0].status, "exited");
        // A finished job no longer occupies a concurrent running slot.
        manager
            .start_background(None, "true".into(), None, None, BTreeMap::new())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn download_range_slicing_text_and_binary() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_file_bytes = 8;
        });
        let created = manager.create(None, None).await.unwrap();
        backend.put_file(&created.sandbox_id, "small.txt", b"0123456789");

        let slice = manager
            .download_with_range(None, "small.txt", Some(2), Some(3))
            .await
            .unwrap();
        assert_eq!(slice.content, "234");
        assert_eq!(slice.offset, 2);
        assert_eq!(slice.length, 3);
        assert_eq!(slice.size_bytes, 3);
        assert_eq!(slice.total_bytes, 10);
        assert!(!slice.eof);

        let tail = manager
            .download_with_range(None, "small.txt", Some(8), None)
            .await
            .unwrap();
        assert_eq!(tail.content, "89");
        assert!(tail.eof);

        let eof = manager
            .download_with_range(None, "small.txt", Some(10), None)
            .await
            .unwrap();
        assert_eq!(eof.content, "");
        assert_eq!(eof.length, 0);
        assert!(eof.eof);

        let out = manager
            .download_with_range(None, "small.txt", Some(11), None)
            .await
            .unwrap_err();
        assert_eq!(out.code(), "OUT_OF_RANGE");

        let too_long = manager
            .download_with_range(None, "small.txt", None, Some(9))
            .await
            .unwrap_err();
        assert_eq!(too_long.code(), "INVALID_ARGUMENTS");
        let zero = manager
            .download_with_range(None, "small.txt", None, Some(0))
            .await
            .unwrap_err();
        assert_eq!(zero.code(), "INVALID_ARGUMENTS");

        let full = manager.download(None, "small.txt").await.unwrap_err();
        assert_eq!(full.code(), "FILE_TOO_LARGE");

        backend.put_file(&created.sandbox_id, "bin.dat", &[0, 1, 2, 3, 4, 5, 6]);
        let binary = manager
            .download_with_range(None, "bin.dat", Some(2), Some(3))
            .await
            .unwrap();
        assert_eq!(binary.encoding, "base64");
        assert_eq!(binary.content, "AgME");
        assert_eq!(binary.offset, 2);
        assert_eq!(binary.length, 3);
        assert_eq!(binary.total_bytes, 7);
        assert!(!binary.eof);
    }

    #[tokio::test]
    async fn ls_lists_directories_and_bounds_entries() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(None, None).await.unwrap();
        backend.put_file(&created.sandbox_id, "dir/a.txt", b"abc");
        backend.put_file(&created.sandbox_id, "dir/sub/b.txt", b"abcd");
        backend.put_file(&created.sandbox_id, "root.bin", b"x");

        let listing = manager.ls(None, Some("dir"), false).await.unwrap();
        assert_eq!(listing.path, "dir");
        assert!(!listing.truncated);
        let names: Vec<_> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "sub"]);
        assert_eq!(listing.entries[0].kind, "file");
        assert!(listing.entries[0].size.is_none());

        let long = manager.ls(None, Some("dir"), true).await.unwrap();
        let file = long.entries.iter().find(|e| e.name == "a.txt").unwrap();
        assert_eq!(file.size, Some(3));
        assert!(file.mode.is_some());
        assert!(file.mtime.is_some());

        assert_eq!(
            manager
                .ls(None, Some("missing"), false)
                .await
                .unwrap_err()
                .code(),
            "FILE_NOT_FOUND"
        );
        assert_eq!(
            manager
                .ls(None, Some("../x"), false)
                .await
                .unwrap_err()
                .code(),
            "INVALID_PATH"
        );

        for index in 0..1005 {
            backend.put_file(&created.sandbox_id, &format!("many/f{index:04}"), b"x");
        }
        let capped = manager.ls(None, Some("many"), false).await.unwrap();
        assert_eq!(capped.entries.len(), 1000);
        assert!(capped.truncated);
    }

    #[tokio::test]
    async fn command_preview_is_bounded() {
        let preview = preview_command(&format!("echo {}\nsecond line\twith tab", "x".repeat(500)));
        assert!(preview.chars().count() <= 201);
        assert!(!preview.contains('\n'));
        let status_preview = status_command_preview(&"x".repeat(500));
        assert!(status_preview.chars().count() <= COMMAND_PREVIEW_MAX_CHARS + 1);
    }

    #[tokio::test]
    async fn create_network_mode_defaults_records_and_rejects_mismatch() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let default = manager.create(None, None).await.unwrap();
        assert_eq!(default.network, NetworkMode::Public);
        assert_eq!(
            backend.network(&default.sandbox_id),
            Some(NetworkMode::Public)
        );

        let existing = manager
            .create(None, Some(NetworkMode::Public))
            .await
            .unwrap();
        assert!(!existing.created);
        assert_eq!(existing.sandbox_id, default.sandbox_id);
        assert_eq!(existing.network, NetworkMode::Public);
        let mismatch = manager
            .create(None, Some(NetworkMode::None))
            .await
            .unwrap_err();
        assert_eq!(mismatch.code(), "NETWORK_MISMATCH");
        assert_eq!(backend.create_calls(), 1);

        let isolated_backend = StdArc::new(FakeBackend::new());
        let isolated_manager = test_manager(StdArc::clone(&isolated_backend));
        let isolated = isolated_manager
            .create(Some("offline".into()), Some(NetworkMode::None))
            .await
            .unwrap();
        assert!(isolated.created);
        assert_eq!(isolated.network, NetworkMode::None);
        assert_eq!(
            isolated_backend.network(&isolated.sandbox_id),
            Some(NetworkMode::None)
        );
        // Omitting network returns the active sandbox unchanged.
        let reused = isolated_manager.create(None, None).await.unwrap();
        assert!(!reused.created);
        assert_eq!(reused.sandbox_id, isolated.sandbox_id);
        assert_eq!(reused.network, NetworkMode::None);
        let same = isolated_manager
            .create(None, Some(NetworkMode::None))
            .await
            .unwrap();
        assert!(!same.created);
        let conflict = isolated_manager
            .create(None, Some(NetworkMode::Public))
            .await
            .unwrap_err();
        assert_eq!(conflict.code(), "NETWORK_MISMATCH");
        assert_eq!(isolated_backend.create_calls(), 1);
    }

    #[tokio::test]
    async fn reset_destroys_and_creates_fresh_with_same_label_and_network() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        assert_eq!(
            manager.reset(None).await.unwrap_err().code(),
            "NO_ACTIVE_SANDBOX"
        );

        let first = manager
            .create(Some("work".into()), Some(NetworkMode::None))
            .await
            .unwrap();
        backend.put_file(&first.sandbox_id, "note.txt", b"old");
        let wrong = manager.reset(Some("sbx-wrong")).await.unwrap_err();
        assert_eq!(wrong.code(), "SANDBOX_NOT_FOUND");
        assert!(backend.has_sandbox(&first.sandbox_id));

        let fresh = manager.reset(Some(&first.sandbox_id)).await.unwrap();
        assert!(fresh.created);
        assert_ne!(fresh.sandbox_id, first.sandbox_id);
        assert_eq!(fresh.label.as_deref(), Some("work"));
        assert_eq!(fresh.network, NetworkMode::None);
        assert!(!backend.has_sandbox(&first.sandbox_id));
        assert!(backend.has_sandbox(&fresh.sandbox_id));
        assert_eq!(backend.create_calls(), 2);
        assert_eq!(backend.destroy_calls(), 1);
        assert_eq!(backend.network(&fresh.sandbox_id), Some(NetworkMode::None));
        let status = manager.status(None).await.unwrap();
        assert_eq!(
            status.sandbox_id.as_deref(),
            Some(fresh.sandbox_id.as_str())
        );
        assert_eq!(status.label.as_deref(), Some("work"));
        assert_eq!(status.network, Some(NetworkMode::None));
        assert!(status.last_exec.is_none());
        assert_eq!(
            manager.download(None, "note.txt").await.unwrap_err().code(),
            "FILE_NOT_FOUND"
        );

        backend.set_destroy_error(Some("api down".into()));
        let destroy_failed = manager.reset(None).await.unwrap_err();
        assert_eq!(destroy_failed.code(), "BACKEND_ERROR");
        assert!(!manager.status(None).await.unwrap().exists);

        backend.set_create_error(Some("quota".into()));
        manager
            .create(Some("again".into()), Some(NetworkMode::Public))
            .await
            .unwrap_err();
        manager
            .create(Some("again".into()), Some(NetworkMode::Public))
            .await
            .unwrap();
        backend.set_create_error(Some("quota".into()));
        let create_failed = manager.reset(None).await.unwrap_err();
        assert_eq!(create_failed.code(), "BACKEND_ERROR");
        assert!(!manager.status(None).await.unwrap().exists);
    }

    #[tokio::test(start_paused = true)]
    async fn extend_validates_bounds_counts_as_activity_and_caps_at_max_lifetime() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(10);
            config.max_lifetime = Duration::from_secs(100);
        });
        assert_eq!(
            manager.extend(None, None).await.unwrap_err().code(),
            "NO_ACTIVE_SANDBOX"
        );
        let created = manager.create(None, None).await.unwrap();
        assert_eq!(
            manager.extend(None, Some(0)).await.unwrap_err().code(),
            "INVALID_ARGUMENTS"
        );
        assert_eq!(
            manager.extend(None, Some(11)).await.unwrap_err().code(),
            "INVALID_ARGUMENTS"
        );
        assert_eq!(
            manager
                .extend(Some("sbx-wrong"), None)
                .await
                .unwrap_err()
                .code(),
            "SANDBOX_NOT_FOUND"
        );

        let default = manager.extend(None, None).await.unwrap();
        assert_eq!(default.sandbox_id, created.sandbox_id);
        assert_eq!(default.ttl_seconds, 10);
        assert!(default.idle_expires_at <= default.max_lifetime_expires_at);

        tokio::time::advance(Duration::from_secs(7)).await;
        let explicit = manager.extend(None, Some(5)).await.unwrap();
        assert_eq!(explicit.ttl_seconds, 5);
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(manager.cleanup_expired().await.is_some());
        assert!(!backend.has_sandbox(&created.sandbox_id));

        let max_backend = StdArc::new(FakeBackend::new());
        let max_manager = test_manager_with(StdArc::clone(&max_backend), |config| {
            config.idle_ttl = Duration::from_secs(30);
            config.max_lifetime = Duration::from_secs(20);
        });
        max_manager.create(None, None).await.unwrap();
        tokio::time::advance(Duration::from_secs(19)).await;
        let capped = max_manager.extend(None, None).await.unwrap();
        assert_eq!(capped.ttl_seconds, 30);
        assert_eq!(capped.idle_expires_at, capped.max_lifetime_expires_at);
        tokio::time::advance(Duration::from_secs(2)).await;
        let expired = max_manager.extend(None, None).await.unwrap_err();
        assert_eq!(expired.code(), "SANDBOX_EXPIRED");
        assert_eq!(max_backend.create_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn status_is_read_only_and_does_not_extend_idle_ttl() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.idle_ttl = Duration::from_secs(10);
            config.max_lifetime = Duration::from_secs(100);
        });
        let created = manager.create(None, None).await.unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        let status = manager.status(None).await.unwrap();
        assert_eq!(
            status.sandbox_id.as_deref(),
            Some(created.sandbox_id.as_str())
        );
        assert!(!status.adopted);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(manager.cleanup_expired().await.is_some());
    }

    #[tokio::test]
    async fn adopt_existing_adopts_newest_and_cleans_others() {
        let backend = StdArc::new(FakeBackend::new());
        let now = OffsetDateTime::now_utc();
        let newest_time = now - time::Duration::minutes(10);
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-new".into(),
            sandbox_id: Some("sbx-new".into()),
            label: Some("kept".into()),
            network: NetworkMode::None,
            created_at: Some(newest_time),
            phase: Some("Pending".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-old".into(),
            sandbox_id: Some("sbx-old".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now - time::Duration::minutes(20)),
            phase: Some("Running".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-expired".into(),
            sandbox_id: Some("sbx-expired".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now - time::Duration::hours(5)),
            phase: Some("Running".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-term".into(),
            sandbox_id: Some("sbx-term".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now - time::Duration::minutes(1)),
            phase: Some("Running".into()),
            terminating: true,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-malformed".into(),
            sandbox_id: None,
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now),
            phase: Some("Running".into()),
            terminating: false,
        });

        let manager = test_manager(StdArc::clone(&backend));
        let summary = manager.adopt_existing().await.unwrap();
        assert_eq!(summary.adopted_sandbox_id.as_deref(), Some("sbx-new"));
        assert_eq!(summary.deleted_malformed, 1);
        assert_eq!(summary.deleted_expired, 1);
        assert_eq!(summary.deleted_excess, 1);
        assert_eq!(summary.ignored_terminating, 1);
        assert!(backend.has_sandbox("sbx-new"));
        assert!(!backend.has_sandbox("sbx-old"));
        assert!(!backend.has_sandbox("sbx-expired"));
        assert!(backend.has_sandbox("sbx-term"));
        assert!(
            backend
                .deleted_existing_pods()
                .contains(&"sandbox-malformed".to_owned())
        );

        let status = manager.status(None).await.unwrap();
        assert_eq!(status.sandbox_id.as_deref(), Some("sbx-new"));
        assert_eq!(status.label.as_deref(), Some("kept"));
        assert_eq!(status.network, Some(NetworkMode::None));
        assert_eq!(status.phase.as_deref(), Some("Pending"));
        assert!(status.adopted);
        assert!(status.last_exec.is_none());
        assert_eq!(status.created_at, Some(newest_time));
        let max_expires = status.max_lifetime_expires_at.unwrap();
        let expected_max = newest_time + time::Duration::hours(4);
        let delta = (max_expires - expected_max).abs();
        assert!(
            delta < time::Duration::seconds(5),
            "max lifetime anchored to creation: {delta}"
        );
        let idle_expires = status.idle_expires_at.unwrap();
        let idle_left = idle_expires - OffsetDateTime::now_utc();
        assert!(idle_left > time::Duration::minutes(29));
        assert!(idle_left <= time::Duration::minutes(30));

        manager.exec(None, "true".into(), None, None).await.unwrap();
        let status = manager.status(None).await.unwrap();
        assert!(status.adopted);
        assert!(status.last_exec.is_some());
    }

    #[tokio::test]
    async fn adopted_active_sandbox_is_not_removed_by_orphan_cleanup() {
        let backend = StdArc::new(FakeBackend::new());
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-adopt".into(),
            sandbox_id: Some("sbx-adopt".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(OffsetDateTime::now_utc()),
            phase: Some("Running".into()),
            terminating: false,
        });
        let manager = test_manager(StdArc::clone(&backend));
        manager.adopt_existing().await.unwrap();
        backend.add_orphan("sbx-adopt");
        backend.add_orphan("sbx-orphan");
        let deleted = manager.run_orphan_cleanup().await.unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(backend.orphan_ids(), vec!["sbx-adopt".to_owned()]);
        assert!(backend.has_sandbox("sbx-adopt"));
    }

    #[tokio::test(start_paused = true)]
    async fn adopt_retries_transient_list_failures() {
        let backend = StdArc::new(FakeBackend::new());
        backend.push_list_existing_error("first");
        backend.push_list_existing_error("second");
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-a".into(),
            sandbox_id: Some("sbx-a".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(OffsetDateTime::now_utc()),
            phase: Some("Running".into()),
            terminating: false,
        });
        let manager = test_manager(StdArc::clone(&backend));
        let summary = manager.adopt_existing().await.unwrap();
        assert_eq!(summary.adopted_sandbox_id.as_deref(), Some("sbx-a"));
        assert_eq!(backend.list_existing_calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn adopt_fails_closed_after_list_retries() {
        let backend = StdArc::new(FakeBackend::new());
        for index in 0..ADOPT_LIST_ATTEMPTS {
            backend.push_list_existing_error(&format!("failure-{index}"));
        }
        let manager = test_manager(StdArc::clone(&backend));
        let error = manager.adopt_existing().await.unwrap_err();
        assert_eq!(error.code(), "BACKEND_ERROR");
        assert_eq!(backend.list_existing_calls(), ADOPT_LIST_ATTEMPTS);
        assert!(!manager.status(None).await.unwrap().exists);
    }

    #[tokio::test]
    async fn multi_create_list_and_sandbox_limit() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });

        let empty = manager.list().await.unwrap();
        assert_eq!(empty.count, 0);
        assert_eq!(empty.max_sandboxes, 2);
        assert!(empty.sandboxes.is_empty());

        let first = manager
            .create(Some("alpha".into()), Some(NetworkMode::None))
            .await
            .unwrap();
        assert!(first.created);
        assert_eq!(first.label.as_deref(), Some("alpha"));
        assert_eq!(first.network, NetworkMode::None);

        let second = manager.create(Some("beta".into()), None).await.unwrap();
        assert!(second.created);
        assert_ne!(first.sandbox_id, second.sandbox_id);
        assert_eq!(second.label.as_deref(), Some("beta"));
        assert_eq!(second.network, NetworkMode::Public);
        assert_eq!(backend.create_calls(), 2);

        let limit = manager.create(None, None).await.unwrap_err();
        assert_eq!(limit.code(), "SANDBOX_LIMIT");
        assert!(limit.public_message().contains("max_sandboxes=2"));
        assert_eq!(backend.create_calls(), 2);

        let list = manager.list().await.unwrap();
        assert_eq!(list.count, 2);
        assert_eq!(list.max_sandboxes, 2);
        assert_eq!(list.sandboxes.len(), 2);
        let ids: Vec<_> = list
            .sandboxes
            .iter()
            .map(|entry| entry.sandbox_id.as_str())
            .collect();
        assert!(ids.contains(&first.sandbox_id.as_str()));
        assert!(ids.contains(&second.sandbox_id.as_str()));
        for entry in &list.sandboxes {
            assert!(entry.exists);
            assert_eq!(entry.phase.as_deref(), Some("Running"));
            assert!(entry.last_exec.is_none());
            assert_eq!(entry.idle_ttl_seconds, 1800);
            assert_eq!(entry.max_lifetime_seconds, 14_400);
        }
        let alpha = list
            .sandboxes
            .iter()
            .find(|entry| entry.sandbox_id == first.sandbox_id)
            .unwrap();
        assert_eq!(alpha.label.as_deref(), Some("alpha"));
        assert_eq!(alpha.network, NetworkMode::None);
        let beta = list
            .sandboxes
            .iter()
            .find(|entry| entry.sandbox_id == second.sandbox_id)
            .unwrap();
        assert_eq!(beta.label.as_deref(), Some("beta"));
        assert_eq!(beta.network, NetworkMode::Public);
        let hint = first.hint.clone().expect("multi-sandbox create hint");
        assert!(hint.contains("sandbox_id"), "{hint}");
        assert!(hint.contains("AMBIGUOUS_SANDBOX"), "{hint}");
        // The hint is additive JSON and survives serialization.
        let value = serde_json::to_value(&first).unwrap();
        assert!(value["hint"].as_str().unwrap().contains("sandbox_id"));

        // max_sandboxes=1 omits the hint entirely from serialized output.
        let single_backend = StdArc::new(FakeBackend::new());
        let single = test_manager_with(StdArc::clone(&single_backend), |_| {});
        let created = single.create(None, None).await.unwrap();
        assert!(created.hint.is_none());
        let value = serde_json::to_value(&created).unwrap();
        assert!(value.get("hint").is_none(), "{value}");
        let reset = single.reset(None).await.unwrap();
        assert!(reset.hint.is_none());
    }

    #[tokio::test]
    async fn multi_ambiguous_sandbox_and_explicit_selection() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });
        let a = manager.create(Some("a".into()), None).await.unwrap();
        let b = manager.create(Some("b".into()), None).await.unwrap();
        backend.put_file(&a.sandbox_id, "a.txt", b"from-a");
        backend.put_file(&b.sandbox_id, "b.txt", b"from-b");

        let ambiguous_errors: Vec<ManagerError> = vec![
            manager
                .exec(None, "true".into(), None, None)
                .await
                .unwrap_err(),
            manager.status(None).await.unwrap_err(),
            manager
                .upload(None, "x.txt", "x", TransferEncoding::Text)
                .await
                .unwrap_err(),
            manager.download(None, "a.txt").await.unwrap_err(),
            manager.ls(None, None, false).await.unwrap_err(),
            manager.jobs(None).await.unwrap_err(),
            manager.kill_job(None, "job-x").await.unwrap_err(),
            manager.extend(None, None).await.unwrap_err(),
            manager.reset(None).await.unwrap_err(),
            manager.destroy(None).await.unwrap_err(),
        ];
        for error in ambiguous_errors {
            assert_eq!(error.code(), "AMBIGUOUS_SANDBOX", "{error:?}");
            let message = error.public_message();
            assert!(message.contains('2'), "{message}");
            assert!(message.contains(&a.sandbox_id), "{message}");
            assert!(message.contains(&b.sandbox_id), "{message}");
        }
        // Ambiguous calls must not have changed state.
        assert_eq!(manager.list().await.unwrap().count, 2);
        assert!(backend.has_sandbox(&a.sandbox_id));
        assert!(backend.has_sandbox(&b.sandbox_id));

        let exec_a = manager
            .exec(Some(&a.sandbox_id), "echo a".into(), None, None)
            .await
            .unwrap();
        assert_eq!(exec_a.sandbox_id, a.sandbox_id);
        let exec_b = manager
            .exec(Some(&b.sandbox_id), "echo b".into(), None, None)
            .await
            .unwrap();
        assert_eq!(exec_b.sandbox_id, b.sandbox_id);

        let downloaded_a = manager
            .download(Some(&a.sandbox_id), "a.txt")
            .await
            .unwrap();
        assert_eq!(downloaded_a.content, "from-a");
        assert_eq!(
            manager
                .download(Some(&a.sandbox_id), "b.txt")
                .await
                .unwrap_err()
                .code(),
            "FILE_NOT_FOUND"
        );

        let status_b = manager.status(Some(&b.sandbox_id)).await.unwrap();
        assert_eq!(status_b.sandbox_id.as_deref(), Some(b.sandbox_id.as_str()));
        assert_eq!(status_b.label.as_deref(), Some("b"));
        assert!(status_b.last_exec.is_some());

        // Missing explicit id keeps the structured not-found/exists=false behavior.
        assert_eq!(
            manager
                .exec(Some("sbx-missing"), "true".into(), None, None)
                .await
                .unwrap_err()
                .code(),
            "SANDBOX_NOT_FOUND"
        );
        assert!(!manager.status(Some("sbx-missing")).await.unwrap().exists);

        let destroyed = manager.destroy(Some(&a.sandbox_id)).await.unwrap();
        assert!(destroyed.existed && destroyed.destroyed);
        assert_eq!(manager.list().await.unwrap().count, 1);
        assert!(backend.has_sandbox(&b.sandbox_id));

        // With exactly one active sandbox, omitted sandbox_id works again.
        let status_single = manager.status(None).await.unwrap();
        assert_eq!(
            status_single.sandbox_id.as_deref(),
            Some(b.sandbox_id.as_str())
        );
        let exec_single = manager
            .exec(None, "echo b".into(), None, None)
            .await
            .unwrap();
        assert_eq!(exec_single.sandbox_id, b.sandbox_id);

        let destroyed_last = manager.destroy(None).await.unwrap();
        assert!(destroyed_last.existed && destroyed_last.destroyed);
        assert_eq!(
            manager
                .exec(None, "true".into(), None, None)
                .await
                .unwrap_err()
                .code(),
            "NO_ACTIVE_SANDBOX"
        );
        assert_eq!(
            manager
                .exec(Some(&b.sandbox_id), "true".into(), None, None)
                .await
                .unwrap_err()
                .code(),
            "NO_ACTIVE_SANDBOX"
        );
        assert!(!manager.status(None).await.unwrap().exists);
        assert!(!manager.destroy(None).await.unwrap().existed);
    }

    #[tokio::test]
    async fn multi_cwd_and_jobs_are_independent_per_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });
        let a = manager.create(Some("a".into()), None).await.unwrap();
        let b = manager.create(Some("b".into()), None).await.unwrap();

        manager
            .exec(Some(&a.sandbox_id), "pwd".into(), Some("alpha"), None)
            .await
            .unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/alpha");

        manager
            .exec(Some(&b.sandbox_id), "pwd".into(), Some("beta"), None)
            .await
            .unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/beta");

        manager
            .exec(Some(&a.sandbox_id), "pwd".into(), None, None)
            .await
            .unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/alpha");
        manager
            .exec(Some(&b.sandbox_id), "pwd".into(), None, None)
            .await
            .unwrap();
        assert_eq!(backend.last_exec().unwrap().cwd, "/workspace/beta");

        let job_a = manager
            .start_background(
                Some(&a.sandbox_id),
                "sleep 100".into(),
                None,
                Some(30),
                BTreeMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(job_a.sandbox_id, a.sandbox_id);
        assert_eq!(
            manager.jobs(Some(&a.sandbox_id)).await.unwrap().jobs.len(),
            1
        );
        assert!(
            manager
                .jobs(Some(&b.sandbox_id))
                .await
                .unwrap()
                .jobs
                .is_empty()
        );
        assert_eq!(
            manager.jobs(None).await.unwrap_err().code(),
            "AMBIGUOUS_SANDBOX"
        );

        let status_a = manager.status(Some(&a.sandbox_id)).await.unwrap();
        let status_b = manager.status(Some(&b.sandbox_id)).await.unwrap();
        assert!(status_a.last_exec.is_some());
        assert!(status_b.last_exec.is_some());

        manager.destroy(Some(&a.sandbox_id)).await.unwrap();
        assert!(backend.has_sandbox(&b.sandbox_id));
        assert!(
            manager
                .jobs(Some(&b.sandbox_id))
                .await
                .unwrap()
                .jobs
                .is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn multi_idle_expiry_is_per_sandbox_and_list_is_read_only() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
            config.idle_ttl = Duration::from_secs(10);
            config.max_lifetime = Duration::from_secs(100);
        });
        let a = manager.create(Some("a".into()), None).await.unwrap();
        let b = manager.create(Some("b".into()), None).await.unwrap();

        tokio::time::advance(Duration::from_secs(6)).await;
        // Listing must not count as activity and must not extend idle TTL.
        let listed = manager.list().await.unwrap();
        assert_eq!(listed.count, 2);
        // Touch only A.
        manager
            .exec(Some(&a.sandbox_id), "true".into(), None, None)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        let expired = manager.cleanup_expired().await;
        assert_eq!(expired.as_deref(), Some(b.sandbox_id.as_str()));
        assert!(backend.has_sandbox(&a.sandbox_id));
        assert!(!backend.has_sandbox(&b.sandbox_id));
        let listed = manager.list().await.unwrap();
        assert_eq!(listed.count, 1);
        assert_eq!(listed.sandboxes[0].sandbox_id, a.sandbox_id);
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 1"), "{text}");
        assert!(!text.contains(&format!("sandbox_id=\"{}\"", b.sandbox_id)));
        assert!(text.contains(&format!("sandbox_id=\"{}\"", a.sandbox_id)));

        tokio::time::advance(Duration::from_secs(6)).await;
        let expired = manager.cleanup_expired().await;
        assert_eq!(expired.as_deref(), Some(a.sandbox_id.as_str()));
        assert_eq!(manager.list().await.unwrap().count, 0);
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 0"), "{text}");
        assert!(!text.contains(&format!("sandbox_id=\"{}\"", a.sandbox_id)));
    }

    #[tokio::test(start_paused = true)]
    async fn multi_max_lifetime_expiry_is_per_sandbox() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
            config.idle_ttl = Duration::from_secs(50);
            config.max_lifetime = Duration::from_secs(20);
        });
        let first = manager.create(None, None).await.unwrap();
        tokio::time::advance(Duration::from_secs(12)).await;
        let second = manager.create(None, None).await.unwrap();
        tokio::time::advance(Duration::from_secs(9)).await;
        // First is past max lifetime; second is still within it.
        let expired = manager.cleanup_expired().await;
        assert_eq!(expired.as_deref(), Some(first.sandbox_id.as_str()));
        assert!(!backend.has_sandbox(&first.sandbox_id));
        assert!(backend.has_sandbox(&second.sandbox_id));
        assert_eq!(manager.list().await.unwrap().count, 1);
        tokio::time::advance(Duration::from_secs(12)).await;
        let expired = manager.cleanup_expired().await;
        assert_eq!(expired.as_deref(), Some(second.sandbox_id.as_str()));
        assert_eq!(manager.list().await.unwrap().count, 0);
    }

    #[tokio::test]
    async fn multi_concurrent_create_respects_capacity() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });
        let mut handles = Vec::new();
        for _ in 0..8 {
            let manager = StdArc::clone(&manager);
            handles.push(tokio::spawn(
                async move { manager.create(None, None).await },
            ));
        }
        let mut created_ids = std::collections::HashSet::new();
        let mut limit_errors = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(output) => {
                    assert!(output.created);
                    created_ids.insert(output.sandbox_id);
                }
                Err(error) => {
                    assert_eq!(error.code(), "SANDBOX_LIMIT");
                    limit_errors += 1;
                }
            }
        }
        assert_eq!(created_ids.len(), 2);
        assert_eq!(limit_errors, 6);
        assert_eq!(backend.create_calls(), 2);
        assert_eq!(manager.list().await.unwrap().count, 2);
    }

    #[tokio::test]
    async fn multi_metrics_track_each_sandbox_and_clear_on_destroy() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });
        let a = manager.create(None, None).await.unwrap();
        let b = manager.create(None, None).await.unwrap();
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 2"), "{text}");
        assert!(text.contains(&format!("sandbox_id=\"{}\"", a.sandbox_id)));
        assert!(text.contains(&format!("sandbox_id=\"{}\"", b.sandbox_id)));
        assert!(text.contains("sandbox_mcp_sandbox_create_total{outcome=\"created\"} 2"));

        manager.destroy(Some(&a.sandbox_id)).await.unwrap();
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 1"), "{text}");
        assert!(!text.contains(&format!("sandbox_id=\"{}\"", a.sandbox_id)));
        assert!(text.contains(&format!("sandbox_id=\"{}\"", b.sandbox_id)));

        manager.destroy(Some(&b.sandbox_id)).await.unwrap();
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 0"), "{text}");
        assert!(!text.contains(&format!("sandbox_id=\"{}\"", b.sandbox_id)));
    }

    #[tokio::test]
    async fn multi_reset_keeps_other_sandboxes_and_shutdown_preserves_all() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });
        let a = manager
            .create(Some("a".into()), Some(NetworkMode::None))
            .await
            .unwrap();
        let b = manager.create(Some("b".into()), None).await.unwrap();
        assert_eq!(
            manager.reset(None).await.unwrap_err().code(),
            "AMBIGUOUS_SANDBOX"
        );
        let fresh_a = manager.reset(Some(&a.sandbox_id)).await.unwrap();
        assert!(fresh_a.created);
        assert_ne!(fresh_a.sandbox_id, a.sandbox_id);
        assert_eq!(fresh_a.label.as_deref(), Some("a"));
        assert_eq!(fresh_a.network, NetworkMode::None);
        let list = manager.list().await.unwrap();
        assert_eq!(list.count, 2);
        let ids: Vec<_> = list
            .sandboxes
            .iter()
            .map(|entry| entry.sandbox_id.as_str())
            .collect();
        assert!(ids.contains(&fresh_a.sandbox_id.as_str()));
        assert!(ids.contains(&b.sandbox_id.as_str()));
        assert!(!backend.has_sandbox(&a.sandbox_id));
        assert!(backend.has_sandbox(&b.sandbox_id));

        manager.shutdown().await;
        assert!(backend.has_sandbox(&fresh_a.sandbox_id));
        assert!(backend.has_sandbox(&b.sandbox_id));
        assert_eq!(manager.list().await.unwrap().count, 2);
        let text = manager.metrics().encode().unwrap();
        assert!(text.contains("sandbox_mcp_active_sandboxes 2"), "{text}");
    }

    #[tokio::test]
    async fn multi_adopt_newest_up_to_capacity_and_delete_excess() {
        let backend = StdArc::new(FakeBackend::new());
        let now = OffsetDateTime::now_utc();
        let newest_time = now - time::Duration::minutes(5);
        let second_time = now - time::Duration::minutes(10);
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-new1".into(),
            sandbox_id: Some("sbx-new1".into()),
            label: Some("one".into()),
            network: NetworkMode::None,
            created_at: Some(newest_time),
            phase: Some("Pending".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-new2".into(),
            sandbox_id: Some("sbx-new2".into()),
            label: Some("two".into()),
            network: NetworkMode::Public,
            created_at: Some(second_time),
            phase: Some("Running".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-old".into(),
            sandbox_id: Some("sbx-old".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now - time::Duration::minutes(20)),
            phase: Some("Running".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-expired".into(),
            sandbox_id: Some("sbx-expired".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now - time::Duration::hours(5)),
            phase: Some("Running".into()),
            terminating: false,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-sbx-term".into(),
            sandbox_id: Some("sbx-term".into()),
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now - time::Duration::minutes(1)),
            phase: Some("Running".into()),
            terminating: true,
        });
        backend.add_existing_sandbox(ExistingSandbox {
            pod_name: "sandbox-malformed".into(),
            sandbox_id: None,
            label: None,
            network: NetworkMode::Public,
            created_at: Some(now),
            phase: Some("Running".into()),
            terminating: false,
        });

        let manager = test_manager_with(StdArc::clone(&backend), |config| {
            config.max_sandboxes = 2;
        });
        let summary = manager.adopt_existing().await.unwrap();
        assert_eq!(summary.adopted_sandbox_id.as_deref(), Some("sbx-new1"));
        assert_eq!(summary.adopted_sandbox_ids, vec!["sbx-new1", "sbx-new2"]);
        assert_eq!(summary.deleted_malformed, 1);
        assert_eq!(summary.deleted_expired, 1);
        assert_eq!(summary.deleted_excess, 1);
        assert_eq!(summary.ignored_terminating, 1);
        assert!(backend.has_sandbox("sbx-new1"));
        assert!(backend.has_sandbox("sbx-new2"));
        assert!(!backend.has_sandbox("sbx-old"));
        assert!(!backend.has_sandbox("sbx-expired"));
        assert!(backend.has_sandbox("sbx-term"));
        assert!(
            backend
                .deleted_existing_pods()
                .contains(&"sandbox-malformed".to_owned())
        );

        let list = manager.list().await.unwrap();
        assert_eq!(list.count, 2);
        let new1 = list
            .sandboxes
            .iter()
            .find(|entry| entry.sandbox_id == "sbx-new1")
            .unwrap();
        assert_eq!(new1.label.as_deref(), Some("one"));
        assert_eq!(new1.network, NetworkMode::None);
        assert_eq!(new1.phase.as_deref(), Some("Pending"));
        assert!(new1.adopted);
        assert!(new1.last_exec.is_none());
        assert_eq!(new1.created_at, newest_time);
        let expected_max = newest_time + time::Duration::hours(4);
        assert!((new1.max_lifetime_expires_at - expected_max).abs() < time::Duration::seconds(5));
        let idle_left = new1.idle_expires_at - OffsetDateTime::now_utc();
        assert!(idle_left > time::Duration::minutes(29));
        assert!(idle_left <= time::Duration::minutes(30));

        let new2 = list
            .sandboxes
            .iter()
            .find(|entry| entry.sandbox_id == "sbx-new2")
            .unwrap();
        assert_eq!(new2.label.as_deref(), Some("two"));
        assert_eq!(new2.network, NetworkMode::Public);
        assert_eq!(new2.phase.as_deref(), Some("Running"));
        assert!(new2.adopted);
        assert_eq!(new2.created_at, second_time);

        manager
            .exec(Some("sbx-new1"), "true".into(), None, None)
            .await
            .unwrap();
        let status1 = manager.status(Some("sbx-new1")).await.unwrap();
        let status2 = manager.status(Some("sbx-new2")).await.unwrap();
        assert!(status1.adopted && status1.last_exec.is_some());
        assert!(status2.adopted && status2.last_exec.is_none());

        backend.add_orphan("sbx-new1");
        backend.add_orphan("sbx-new2");
        backend.add_orphan("sbx-orphan");
        let deleted = manager.run_orphan_cleanup().await.unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(
            backend.orphan_ids(),
            vec!["sbx-new1".to_owned(), "sbx-new2".to_owned()]
        );
        assert!(backend.has_sandbox("sbx-new1"));
        assert!(backend.has_sandbox("sbx-new2"));
    }

    #[tokio::test]
    async fn max_one_list_and_ambiguous_never_triggers() {
        let backend = StdArc::new(FakeBackend::new());
        let manager = test_manager(StdArc::clone(&backend));
        let created = manager.create(Some("solo".into()), None).await.unwrap();
        let list = manager.list().await.unwrap();
        assert_eq!(list.count, 1);
        assert_eq!(list.max_sandboxes, 1);
        assert_eq!(list.sandboxes[0].sandbox_id, created.sandbox_id);
        assert_eq!(list.sandboxes[0].label.as_deref(), Some("solo"));

        let existing = manager.create(None, None).await.unwrap();
        assert!(!existing.created);
        assert_eq!(existing.sandbox_id, created.sandbox_id);
        let status = manager.status(None).await.unwrap();
        assert_eq!(
            status.sandbox_id.as_deref(),
            Some(created.sandbox_id.as_str())
        );
        assert_eq!(backend.create_calls(), 1);
    }
}
