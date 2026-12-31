//! In-memory fake backend used by unit integration tests and local
//! development (`--backend fake`). It provides no isolation and must never be
//! used to execute untrusted commands.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

use super::{
    BackendError, BackendStatus, BackgroundRequest, BackgroundStart, CreateRequest, CreateResult,
    DirectoryEntry, DirectoryListing, DownloadRange, ExecRequest, ExecResult, ExistingSandbox,
    JobInfo, KillJobResult, MAX_EXEC_LOG_BYTES, MAX_EXEC_LOG_FILES, NetworkMode, SandboxBackend,
};
use crate::paths::validate_relative_path;

#[derive(Debug)]
struct FakeSandbox {
    pod_name: String,
    created_at: OffsetDateTime,
    label: Option<String>,
    network: NetworkMode,
    phase: String,
    terminating: bool,
}

#[derive(Debug, Clone)]
struct FakeJob {
    info: JobInfo,
    status: String,
    exit_code: Option<i32>,
}

#[derive(Debug, Default)]
struct FakeState {
    sandboxes: HashMap<String, FakeSandbox>,
    files: HashMap<String, HashMap<String, Vec<u8>>>,
    jobs: HashMap<String, HashMap<String, FakeJob>>,
    next_pid: u32,
    orphans: HashSet<String>,
    exec_results: VecDeque<Result<ExecResult, BackendError>>,
    exec_log_order: HashMap<String, VecDeque<String>>,
    create_error: Option<String>,
    destroy_error: Option<String>,
    create_calls: usize,
    destroy_calls: usize,
    last_exec: Option<ExecRequest>,
    cleanup_calls: usize,
    list_existing_calls: usize,
    list_existing_errors: VecDeque<String>,
    extra_existing: Vec<ExistingSandbox>,
    deleted_existing: Vec<String>,
}

/// Scriptable in-memory backend for tests.
#[derive(Debug, Default)]
pub struct FakeBackend {
    state: Mutex<FakeState>,
}

impl FakeBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue the next exec result. Queued results are returned in FIFO order.
    pub fn push_exec_result(&self, result: Result<ExecResult, BackendError>) {
        self.state.lock().unwrap().exec_results.push_back(result);
    }

    /// Make the next create call fail with [`BackendError::Internal`].
    pub fn set_create_error(&self, message: Option<String>) {
        self.state.lock().unwrap().create_error = message;
    }

    /// Make the next destroy call fail with [`BackendError::Internal`].
    pub fn set_destroy_error(&self, message: Option<String>) {
        self.state.lock().unwrap().destroy_error = message;
    }

    /// Queue a failure for the next `list_existing` call.
    pub fn push_list_existing_error(&self, message: &str) {
        self.state
            .lock()
            .unwrap()
            .list_existing_errors
            .push_back(message.to_owned());
    }

    /// Insert an existing pod as if it survived a previous server process.
    /// Malformed entries (missing id/creation time) are also listed so tests
    /// can exercise startup deletion.
    pub fn add_existing_sandbox(&self, existing: ExistingSandbox) {
        let mut state = self.state.lock().unwrap();
        let valid_id = existing
            .sandbox_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        if let (Some(id), Some(created_at)) = (valid_id, existing.created_at) {
            state.sandboxes.insert(
                id,
                FakeSandbox {
                    pod_name: existing.pod_name,
                    created_at,
                    label: existing.label,
                    network: existing.network,
                    phase: existing.phase.unwrap_or_else(|| "Running".into()),
                    terminating: existing.terminating,
                },
            );
        } else {
            state.extra_existing.push(existing);
        }
    }

    /// Register an orphan pod id that [`Self::cleanup_orphans`] should delete.
    pub fn add_orphan(&self, id: &str) {
        self.state.lock().unwrap().orphans.insert(id.to_owned());
    }

    /// Register a file directly (test setup helper).
    pub fn put_file(&self, sandbox_id: &str, path: &str, data: &[u8]) {
        self.state
            .lock()
            .unwrap()
            .files
            .entry(sandbox_id.to_owned())
            .or_default()
            .insert(path.to_owned(), data.to_vec());
    }

    /// Mark a scripted background job as exited (test helper).
    pub fn finish_job(&self, sandbox_id: &str, job_id: &str, exit_code: Option<i32>) {
        let mut state = self.state.lock().unwrap();
        if let Some(job) = state
            .jobs
            .get_mut(sandbox_id)
            .and_then(|jobs| jobs.get_mut(job_id))
        {
            job.status = "exited".into();
            job.exit_code = exit_code;
            job.info.status = "exited".into();
            job.info.exit_code = exit_code;
            if let Ok(bytes) = serde_json::to_vec(&job.info) {
                state
                    .files
                    .entry(sandbox_id.to_owned())
                    .or_default()
                    .insert(format!(".airlock/jobs/{job_id}.json"), bytes);
            }
        }
    }

    #[must_use]
    pub fn create_calls(&self) -> usize {
        self.state.lock().unwrap().create_calls
    }

    #[must_use]
    pub fn list_existing_calls(&self) -> usize {
        self.state.lock().unwrap().list_existing_calls
    }

    #[must_use]
    pub fn network(&self, id: &str) -> Option<NetworkMode> {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .get(id)
            .map(|sandbox| sandbox.network)
    }

    #[must_use]
    pub fn deleted_existing_pods(&self) -> Vec<String> {
        let mut pods = self.state.lock().unwrap().deleted_existing.clone();
        pods.sort();
        pods
    }

    #[must_use]
    pub fn has_extra_pod(&self, pod_name: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .extra_existing
            .iter()
            .any(|pod| pod.pod_name == pod_name)
    }

    #[must_use]
    pub fn destroy_calls(&self) -> usize {
        self.state.lock().unwrap().destroy_calls
    }

    #[must_use]
    pub fn cleanup_calls(&self) -> usize {
        self.state.lock().unwrap().cleanup_calls
    }

    #[must_use]
    pub fn last_exec(&self) -> Option<ExecRequest> {
        self.state.lock().unwrap().last_exec.clone()
    }

    #[must_use]
    pub fn has_sandbox(&self, id: &str) -> bool {
        self.state.lock().unwrap().sandboxes.contains_key(id)
    }

    #[must_use]
    pub fn orphan_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.state.lock().unwrap().orphans.iter().cloned().collect();
        ids.sort();
        ids
    }

    fn require_sandbox(state: &FakeState, sandbox_id: &str) -> Result<(), BackendError> {
        if state.sandboxes.contains_key(sandbox_id) {
            Ok(())
        } else {
            Err(BackendError::NotFound)
        }
    }
}

/// Remove the oldest removable paths (never `current`) while the retained
/// log count exceeds [`MAX_EXEC_LOG_FILES`] or the retained total exceeds
/// [`MAX_EXEC_LOG_BYTES`]. `order` is oldest-first; removed paths are returned
/// in removal order.
fn select_pruned_exec_logs(
    order: &mut VecDeque<String>,
    current: &str,
    mut size_of: impl FnMut(&str) -> u64,
) -> Vec<String> {
    let mut total: u64 = order.iter().map(|path| size_of(path)).sum();
    let mut removed = Vec::new();
    loop {
        let over_count = order.len() > MAX_EXEC_LOG_FILES;
        let over_bytes = total > MAX_EXEC_LOG_BYTES;
        if !over_count && !over_bytes {
            break;
        }
        let Some(position) = order.iter().position(|path| path != current) else {
            break;
        };
        if let Some(path) = order.remove(position) {
            total = total.saturating_sub(size_of(&path));
            removed.push(path);
        }
    }
    removed
}

#[async_trait]
impl SandboxBackend for FakeBackend {
    async fn create(&self, request: CreateRequest) -> Result<CreateResult, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.create_calls += 1;
        if let Some(message) = state.create_error.take() {
            return Err(BackendError::Internal(message));
        }
        if state.sandboxes.contains_key(&request.sandbox_id) {
            return Err(BackendError::Invalid("sandbox already exists".into()));
        }
        let created_at = OffsetDateTime::now_utc();
        let pod_name = format!("sandbox-{}", request.sandbox_id);
        state.sandboxes.insert(
            request.sandbox_id.clone(),
            FakeSandbox {
                pod_name: pod_name.clone(),
                created_at,
                label: request.label,
                network: request.network,
                phase: "Running".into(),
                terminating: false,
            },
        );
        state
            .files
            .insert(request.sandbox_id.clone(), HashMap::new());
        Ok(CreateResult {
            pod_name,
            sandbox_id: request.sandbox_id,
            created_at,
        })
    }

    async fn status(&self, sandbox_id: &str) -> Result<BackendStatus, BackendError> {
        let state = self.state.lock().unwrap();
        Ok(match state.sandboxes.get(sandbox_id) {
            Some(sandbox) => BackendStatus {
                exists: true,
                phase: Some(sandbox.phase.clone()),
                created_at: Some(sandbox.created_at),
                message: None,
            },
            None => BackendStatus {
                exists: false,
                phase: None,
                created_at: None,
                message: None,
            },
        })
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        request: ExecRequest,
    ) -> Result<ExecResult, BackendError> {
        let mut state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        let log_path = request.full_log_path.clone();
        let capture_limit = request.capture_limit_bytes;
        state.last_exec = Some(request);
        let result = if let Some(result) = state.exec_results.pop_front() {
            result
        } else {
            Ok(ExecResult {
                exit_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                duration: Duration::from_millis(1),
            })
        };
        if let (Ok(raw), Some(log_path)) = (&result, log_path) {
            let mut combined = raw.stdout.clone();
            combined.extend_from_slice(&raw.stderr);
            let would_truncate =
                raw.stdout_truncated || raw.stderr_truncated || combined.len() > capture_limit;
            if would_truncate {
                state
                    .files
                    .entry(sandbox_id.to_owned())
                    .or_default()
                    .insert(log_path.clone(), combined);
                let mut order = state.exec_log_order.remove(sandbox_id).unwrap_or_default();
                if let Some(position) = order.iter().position(|path| path == &log_path) {
                    order.remove(position);
                }
                order.push_back(log_path.clone());
                let sizes: HashMap<String, u64> =
                    state
                        .files
                        .get(sandbox_id)
                        .map_or_else(HashMap::new, |files| {
                            files
                                .iter()
                                .map(|(path, data)| (path.clone(), data.len() as u64))
                                .collect()
                        });
                let removed = select_pruned_exec_logs(&mut order, &log_path, |path| {
                    sizes.get(path).copied().unwrap_or(0)
                });
                state.exec_log_order.insert(sandbox_id.to_owned(), order);
                if let Some(files) = state.files.get_mut(sandbox_id) {
                    for path in removed {
                        files.remove(&path);
                    }
                }
            } else {
                // Mirror the wrapper: a small output leaves no retained log.
                if let Some(files) = state.files.get_mut(sandbox_id) {
                    files.remove(&log_path);
                }
                if let Some(order) = state.exec_log_order.get_mut(sandbox_id) {
                    order.retain(|path| path != &log_path);
                }
            }
        }
        result
    }

    async fn upload(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        max_bytes: usize,
    ) -> Result<(), BackendError> {
        validate_relative_path(path).map_err(|_| BackendError::PathEscape)?;
        if data.len() > max_bytes {
            return Err(BackendError::FileTooLarge);
        }
        let mut state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        state
            .files
            .entry(sandbox_id.to_owned())
            .or_default()
            .insert(path.to_owned(), data.to_vec());
        Ok(())
    }

    async fn download(
        &self,
        sandbox_id: &str,
        path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BackendError> {
        validate_relative_path(path).map_err(|_| BackendError::PathEscape)?;
        let state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        let data = state
            .files
            .get(sandbox_id)
            .and_then(|files| files.get(path))
            .cloned()
            .ok_or(BackendError::FileNotFound)?;
        if data.len() > max_bytes {
            return Err(BackendError::FileTooLarge);
        }
        Ok(data)
    }

    async fn download_range(
        &self,
        sandbox_id: &str,
        path: &str,
        offset: u64,
        length: Option<u64>,
        max_bytes: usize,
    ) -> Result<DownloadRange, BackendError> {
        validate_relative_path(path).map_err(|_| BackendError::PathEscape)?;
        let state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        let data = state
            .files
            .get(sandbox_id)
            .and_then(|files| files.get(path))
            .cloned()
            .ok_or(BackendError::FileNotFound)?;
        let total_bytes = data.len() as u64;
        let start = usize::try_from(offset.min(total_bytes)).unwrap_or(data.len());
        let want = length.unwrap_or(max_bytes as u64).min(max_bytes as u64);
        let want = usize::try_from(want).unwrap_or(max_bytes);
        let end = start.saturating_add(want).min(data.len());
        Ok(DownloadRange {
            data: data[start..end].to_vec(),
            total_bytes,
        })
    }

    async fn start_job(
        &self,
        sandbox_id: &str,
        request: BackgroundRequest,
    ) -> Result<BackgroundStart, BackendError> {
        let mut state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        state.next_pid = state.next_pid.saturating_add(1).max(1000);
        let pid = state.next_pid;
        let info = JobInfo {
            job_id: request.job_id.clone(),
            pid,
            status: "running".into(),
            exit_code: None,
            log_path: request.log_path.clone(),
            command_preview: request.command_preview,
            started_at: request.started_at,
            timeout_seconds: request.timeout_secs,
        };
        let metadata = serde_json::to_vec(&info).unwrap_or_default();
        let jobs_dir = format!(".airlock/jobs/{}", request.job_id);
        let files = state.files.entry(sandbox_id.to_owned()).or_default();
        files.insert(format!("{jobs_dir}.json"), metadata);
        files.insert(format!("{jobs_dir}.log"), Vec::new());
        state.jobs.entry(sandbox_id.to_owned()).or_default().insert(
            request.job_id,
            FakeJob {
                info,
                status: "running".into(),
                exit_code: None,
            },
        );
        Ok(BackgroundStart { pid })
    }

    async fn list_jobs(&self, sandbox_id: &str) -> Result<Vec<JobInfo>, BackendError> {
        let state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        let mut jobs: Vec<JobInfo> = state.jobs.get(sandbox_id).map_or_else(Vec::new, |jobs| {
            jobs.values()
                .map(|job| {
                    let mut info = job.info.clone();
                    info.status.clone_from(&job.status);
                    info.exit_code = job.exit_code;
                    info
                })
                .collect()
        });
        jobs.sort_by(|a, b| {
            a.started_at
                .cmp(&b.started_at)
                .then(a.job_id.cmp(&b.job_id))
        });
        Ok(jobs)
    }

    async fn kill_job(
        &self,
        sandbox_id: &str,
        job_id: &str,
    ) -> Result<KillJobResult, BackendError> {
        let mut state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        let Some(job) = state
            .jobs
            .get_mut(sandbox_id)
            .and_then(|jobs| jobs.get_mut(job_id))
        else {
            return Err(BackendError::JobNotFound);
        };
        if job.status == "exited" {
            return Ok(KillJobResult {
                job_id: job_id.to_owned(),
                status: "already_exited".into(),
                killed: false,
                exit_code: job.exit_code,
            });
        }
        job.status = "exited".into();
        job.exit_code = Some(143);
        job.info.status = "exited".into();
        job.info.exit_code = Some(143);
        let metadata = serde_json::to_vec(&job.info).unwrap_or_default();
        let result = KillJobResult {
            job_id: job_id.to_owned(),
            status: "killed".into(),
            killed: true,
            exit_code: job.exit_code,
        };
        state
            .files
            .entry(sandbox_id.to_owned())
            .or_default()
            .insert(format!(".airlock/jobs/{job_id}.json"), metadata);
        Ok(result)
    }

    async fn list_dir(
        &self,
        sandbox_id: &str,
        path: Option<&str>,
        long: bool,
    ) -> Result<DirectoryListing, BackendError> {
        use std::collections::BTreeMap;
        let state = self.state.lock().unwrap();
        Self::require_sandbox(&state, sandbox_id)?;
        let files = state.files.get(sandbox_id);
        let mut entries: BTreeMap<String, (String, u64)> = BTreeMap::new();
        if let Some(path) = path {
            if files.is_some_and(|files| files.contains_key(path)) {
                return Err(BackendError::Invalid("target is not a directory".into()));
            }
            let prefix = format!("{path}/");
            let mut found = false;
            if let Some(files) = files {
                for (key, data) in files {
                    let Some(rest) = key.strip_prefix(&prefix) else {
                        continue;
                    };
                    found = true;
                    match rest.split_once('/') {
                        Some((name, _)) => {
                            entries
                                .entry(name.to_owned())
                                .or_insert_with(|| ("dir".into(), 0));
                        }
                        None => {
                            entries.insert(rest.to_owned(), ("file".into(), data.len() as u64));
                        }
                    }
                }
            }
            if !found {
                return Err(BackendError::FileNotFound);
            }
        } else if let Some(files) = files {
            for (key, data) in files {
                match key.split_once('/') {
                    Some((name, _)) => {
                        entries
                            .entry(name.to_owned())
                            .or_insert_with(|| ("dir".into(), 0));
                    }
                    None => {
                        entries.insert(key.clone(), ("file".into(), data.len() as u64));
                    }
                }
            }
        }
        let total = entries.len();
        let truncated = total > 1000;
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let result = entries
            .into_iter()
            .take(1000)
            .map(|(name, (kind, size))| {
                if long {
                    DirectoryEntry {
                        name,
                        kind: kind.clone(),
                        size: Some(size),
                        mode: Some(if kind == "dir" { "0755" } else { "0644" }.into()),
                        mtime: Some(now.clone()),
                    }
                } else {
                    DirectoryEntry {
                        name,
                        kind,
                        size: None,
                        mode: None,
                        mtime: None,
                    }
                }
            })
            .collect();
        Ok(DirectoryListing {
            entries: result,
            truncated,
        })
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.destroy_calls += 1;
        if let Some(message) = state.destroy_error.take() {
            return Err(BackendError::Internal(message));
        }
        let existed = state.sandboxes.remove(sandbox_id).is_some();
        state.files.remove(sandbox_id);
        state.jobs.remove(sandbox_id);
        state.exec_log_order.remove(sandbox_id);
        state
            .extra_existing
            .retain(|pod| pod.sandbox_id.as_deref() != Some(sandbox_id));
        Ok(existed)
    }

    async fn list_existing(&self) -> Result<Vec<ExistingSandbox>, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.list_existing_calls += 1;
        if let Some(message) = state.list_existing_errors.pop_front() {
            return Err(BackendError::Internal(message));
        }
        let mut pods: Vec<ExistingSandbox> = state
            .sandboxes
            .iter()
            .map(|(id, sandbox)| ExistingSandbox {
                pod_name: sandbox.pod_name.clone(),
                sandbox_id: Some(id.clone()),
                label: sandbox.label.clone(),
                network: sandbox.network,
                created_at: Some(sandbox.created_at),
                phase: Some(sandbox.phase.clone()),
                terminating: sandbox.terminating,
            })
            .collect();
        pods.extend(state.extra_existing.iter().cloned());
        Ok(pods)
    }

    async fn delete_existing(&self, sandbox: &ExistingSandbox) -> Result<bool, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.deleted_existing.push(sandbox.pod_name.clone());
        let before = state.extra_existing.len();
        state
            .extra_existing
            .retain(|pod| pod.pod_name != sandbox.pod_name);
        let removed_extra = state.extra_existing.len() != before;
        let removed_sandbox = sandbox
            .sandbox_id
            .as_deref()
            .is_some_and(|id| state.sandboxes.remove(id).is_some());
        if removed_sandbox && let Some(id) = sandbox.sandbox_id.as_deref() {
            state.files.remove(id);
            state.jobs.remove(id);
            state.exec_log_order.remove(id);
        }
        Ok(removed_extra || removed_sandbox)
    }

    async fn cleanup_orphans(
        &self,
        active_sandbox_ids: &[String],
    ) -> Result<Vec<String>, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.cleanup_calls += 1;
        let mut deleted: Vec<String> = state
            .orphans
            .iter()
            .filter(|id| !active_sandbox_ids.iter().any(|active| active == *id))
            .cloned()
            .collect();
        deleted.sort();
        for id in &deleted {
            state.orphans.remove(id);
            state.files.remove(id);
            state.jobs.remove(id);
            state.exec_log_order.remove(id);
        }
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn fake_backend_lifecycle_and_files() {
        let backend = FakeBackend::new();
        backend
            .create(CreateRequest {
                sandbox_id: "sbx-1".into(),
                label: None,
                network: NetworkMode::Public,
            })
            .await
            .unwrap();
        assert!(backend.status("sbx-1").await.unwrap().exists);
        backend
            .upload("sbx-1", "dir/file.txt", b"hello", 10)
            .await
            .unwrap();
        assert_eq!(
            backend.download("sbx-1", "dir/file.txt", 10).await.unwrap(),
            b"hello"
        );
        assert!(matches!(
            backend.upload("sbx-1", "../x", b"x", 10).await,
            Err(BackendError::PathEscape)
        ));
        assert!(matches!(
            backend.download("sbx-1", "missing", 10).await,
            Err(BackendError::FileNotFound)
        ));
        assert!(backend.destroy("sbx-1").await.unwrap());
        assert!(!backend.destroy("sbx-1").await.unwrap());
    }

    async fn create_fake(backend: &FakeBackend) {
        backend
            .create(CreateRequest {
                sandbox_id: "sbx-1".into(),
                label: None,
                network: NetworkMode::Public,
            })
            .await
            .unwrap();
    }

    fn exec_request(log: &str, capture_limit: usize) -> ExecRequest {
        ExecRequest {
            command: "x".into(),
            cwd: "/workspace".into(),
            timeout_secs: 10,
            capture_limit_bytes: capture_limit,
            env: BTreeMap::new(),
            full_log_path: Some(log.into()),
        }
    }

    #[tokio::test]
    async fn exec_log_retained_only_when_output_exceeds_capture_limit() {
        let backend = FakeBackend::new();
        create_fake(&backend).await;

        backend.push_exec_result(Ok(ExecResult {
            exit_code: Some(0),
            stdout: b"small".to_vec(),
            stderr: b"err".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(1),
        }));
        backend
            .exec("sbx-1", exec_request(".airlock/exec/exec-small.log", 100))
            .await
            .unwrap();
        assert!(matches!(
            backend
                .download("sbx-1", ".airlock/exec/exec-small.log", 1024)
                .await,
            Err(BackendError::FileNotFound)
        ));

        backend.push_exec_result(Ok(ExecResult {
            exit_code: Some(0),
            stdout: b"0123456789ABCDEF".to_vec(),
            stderr: b"ERR".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(1),
        }));
        let request = exec_request(".airlock/exec/exec-big.log", 10);
        backend.exec("sbx-1", request).await.unwrap();
        let log = backend
            .download("sbx-1", ".airlock/exec/exec-big.log", 1024)
            .await
            .unwrap();
        assert_eq!(log, b"0123456789ABCDEFERR");
    }

    #[tokio::test]
    async fn exec_log_retention_bounds_file_count_and_total_bytes() {
        let backend = FakeBackend::new();
        create_fake(&backend).await;
        for index in 0..25 {
            backend.push_exec_result(Ok(ExecResult {
                exit_code: Some(0),
                stdout: vec![b'x'; 16],
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                duration: Duration::from_millis(1),
            }));
            let log = format!(".airlock/exec/exec-{index:02}.log");
            backend.exec("sbx-1", exec_request(&log, 10)).await.unwrap();
        }
        for index in 0..5 {
            let old = format!(".airlock/exec/exec-{index:02}.log");
            assert!(matches!(
                backend.download("sbx-1", &old, 1024).await,
                Err(BackendError::FileNotFound)
            ));
        }
        for index in 5..25 {
            let kept = format!(".airlock/exec/exec-{index:02}.log");
            assert_eq!(
                backend.download("sbx-1", &kept, 1024).await.unwrap(),
                vec![b'x'; 16]
            );
        }

        // Pure retention check: 4 x 10 MiB exceeds 32 MiB even though the
        // file count is under 20; the newest (current) is never removed.
        let mut order: VecDeque<String> = (0..4).map(|i| format!("log-{i}")).collect();
        let removed = select_pruned_exec_logs(&mut order, "log-3", |_| 10 * 1024 * 1024);
        assert_eq!(removed, vec!["log-0".to_owned()]);
        assert_eq!(order.len(), 3);
        // A single oversized current log is still retained.
        let mut only_current = VecDeque::from(["log-current".to_owned()]);
        let removed =
            select_pruned_exec_logs(&mut only_current, "log-current", |_| MAX_EXEC_LOG_BYTES + 1);
        assert_eq!(removed, Vec::<String>::new());
        assert_eq!(only_current.len(), 1);
    }
}
