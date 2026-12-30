//! In-memory fake backend used by unit integration tests and local
//! development (`--backend fake`). It provides no isolation and must never be
//! used to execute untrusted commands.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

use super::{
    BackendError, BackendStatus, CreateRequest, CreateResult, ExecRequest, ExecResult,
    SandboxBackend,
};
use crate::paths::validate_relative_path;

#[derive(Debug)]
struct FakeSandbox {
    created_at: OffsetDateTime,
}

#[derive(Debug, Default)]
struct FakeState {
    sandboxes: HashMap<String, FakeSandbox>,
    files: HashMap<String, HashMap<String, Vec<u8>>>,
    orphans: HashSet<String>,
    exec_results: VecDeque<Result<ExecResult, BackendError>>,
    create_error: Option<String>,
    create_calls: usize,
    destroy_calls: usize,
    last_exec: Option<ExecRequest>,
    cleanup_calls: usize,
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

    #[must_use]
    pub fn create_calls(&self) -> usize {
        self.state.lock().unwrap().create_calls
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
        state
            .sandboxes
            .insert(request.sandbox_id.clone(), FakeSandbox { created_at });
        state
            .files
            .insert(request.sandbox_id.clone(), HashMap::new());
        Ok(CreateResult {
            pod_name: format!("sandbox-{}", request.sandbox_id),
            sandbox_id: request.sandbox_id,
            created_at,
        })
    }

    async fn status(&self, sandbox_id: &str) -> Result<BackendStatus, BackendError> {
        let state = self.state.lock().unwrap();
        Ok(match state.sandboxes.get(sandbox_id) {
            Some(sandbox) => BackendStatus {
                exists: true,
                phase: Some("Running".into()),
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
        state.last_exec = Some(request);
        if let Some(result) = state.exec_results.pop_front() {
            return result;
        }
        Ok(ExecResult {
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(1),
        })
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

    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.destroy_calls += 1;
        let existed = state.sandboxes.remove(sandbox_id).is_some();
        state.files.remove(sandbox_id);
        Ok(existed)
    }

    async fn cleanup_orphans(
        &self,
        active_sandbox_id: Option<&str>,
    ) -> Result<Vec<String>, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.cleanup_calls += 1;
        let mut deleted: Vec<String> = state
            .orphans
            .iter()
            .filter(|id| Some(id.as_str()) != active_sandbox_id)
            .cloned()
            .collect();
        deleted.sort();
        for id in &deleted {
            state.orphans.remove(id);
            state.files.remove(id);
        }
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_backend_lifecycle_and_files() {
        let backend = FakeBackend::new();
        backend
            .create(CreateRequest {
                sandbox_id: "sbx-1".into(),
                label: None,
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
}
