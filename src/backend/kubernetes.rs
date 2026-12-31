//! Kubernetes gVisor backend.
//!
//! Creates one labeled, single-container Pod per sandbox in the configured
//! namespace, waits for it to be running, and uses `Api::exec` /
//! `AttachParams` for commands and bounded file transfers. Pod specs are built
//! by [`build_sandbox_pod`] and are also constrained fail-closed by the
//! `ValidatingAdmissionPolicy` in `deploy/kustomize`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use k8s_openapi::api::core::v1::{
    Capabilities, Container, EmptyDirVolumeSource, EnvVar, Namespace, Pod, PodSecurityContext,
    ResourceRequirements, SeccompProfile, SecurityContext, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Status};
use kube::api::{AttachParams, DeleteParams, ListParams, PostParams};
use kube::{Api, Client};
use serde::Deserialize;
use time::OffsetDateTime;
use tracing::{debug, info, warn};

use super::{
    ADMISSION_POLICY_ENFORCED, ANNOTATION_USER_LABEL, BackendError, BackendStatus,
    BackgroundRequest, BackgroundStart, CONTAINER_NAME, CreateRequest, CreateResult,
    DirectoryListing, DownloadRange, ExecRequest, ExecResult, ExistingSandbox, JobInfo,
    KillJobResult, LABEL_ADMISSION_POLICY, LABEL_MANAGED_BY, LABEL_NAME, LABEL_NETWORK,
    LABEL_SANDBOX_ID, MANAGED_BY_VALUE, MAX_EXEC_LOG_BYTES, MAX_EXEC_LOG_FILES, NetworkMode,
    RUNTIME_CLASS, ResourceLimits, SANDBOX_CAPABILITIES, SANDBOX_NAME_VALUE, SandboxBackend,
};

const SANDBOX_CONTAINER_NAME: &str = CONTAINER_NAME;
const POD_READY_POLL_INTERVAL: Duration = Duration::from_millis(500);
const HELPER_TIMEOUT: Duration = Duration::from_secs(60);
const EXEC_GRACE_SECONDS: u64 = 10;
const EXEC_DRAIN_GRACE: Duration = Duration::from_secs(5);
const HOST_TIMEOUT_COLLECT_GRACE: Duration = Duration::from_secs(2);
const EXEC_KILL_AFTER_SECONDS: u32 = 5;
const HELPER_CAPTURE_LIMIT: usize = 4096;
const TIMEOUT_MARKER_CONTENT: &str = "timeout";

/// Python watchdog for `sandbox_exec`. Arguments: timeout seconds, timeout
/// marker path, kill-after grace seconds, command argv. Writes the marker file
/// atomically only when the deadline actually fires, then sends TERM to the
/// command process group and KILL after the grace period. Keeps stdout/stderr
/// clean (the marker is a sidecar file) and returns 124 when timed out.
const EXEC_TIMEOUT_SCRIPT: &str = r#"import os, signal, subprocess, sys

timeout_secs = float(sys.argv[1])
marker = sys.argv[2]
kill_after = float(sys.argv[3])
argv = sys.argv[4:]

proc = subprocess.Popen(argv, start_new_session=True)
timed_out = False
try:
    rc = proc.wait(timeout=timeout_secs)
except subprocess.TimeoutExpired:
    timed_out = True
    tmp = marker + ".tmp"
    try:
        with open(tmp, "w") as handle:
            handle.write("timeout\n")
        os.replace(tmp, marker)
    except OSError:
        pass
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        rc = proc.wait(timeout=kill_after)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        rc = proc.wait()
if timed_out:
    sys.exit(124)
if rc < 0:
    sys.exit(128 - rc)
sys.exit(rc)
"#;

/// Python helper that prunes oldest `.airlock/exec/*.log` files down to the
/// configured file count and total byte bounds, never deleting the current
/// retained log. Arguments: directory, current log path, max files, max bytes.
const EXEC_LOG_PRUNE_SCRIPT: &str = r#"import os, stat, sys

directory = sys.argv[1]
current = os.path.abspath(sys.argv[2])
max_files = int(sys.argv[3])
max_bytes = int(sys.argv[4])

entries = []
try:
    names = os.listdir(directory)
except OSError:
    sys.exit(0)
for name in names:
    if not name.endswith(".log"):
        continue
    path = os.path.join(directory, name)
    try:
        st = os.lstat(path)
    except OSError:
        continue
    if not stat.S_ISREG(st.st_mode):
        continue
    absolute = os.path.abspath(path)
    entries.append((st.st_mtime_ns, absolute, st.st_size, absolute == current))
entries.sort(key=lambda item: (-item[0], item[1]))
total = sum(item[2] for item in entries)
count = len(entries)
for index in range(len(entries) - 1, -1, -1):
    if count <= max_files and total <= max_bytes:
        break
    _, path, size, is_current = entries[index]
    if is_current:
        continue
    try:
        os.unlink(path)
    except OSError:
        continue
    count -= 1
    total -= size
"#;

const EXEC_WRAPPER_TEMPLATE: &str = r#"set -u
cwd="$1"
cmd="$2"
timeout_secs="$3"
log_rel="$4"
capture_limit="$5"
max_log_files="$6"
max_log_bytes="$7"
real="$(realpath -m -- "$cwd" 2>/dev/null)" || { echo "sandbox-mcp: invalid working directory" >&2; exit 125; }
case "$real" in
  /workspace|/workspace/*) ;;
  *) echo "sandbox-mcp: working directory escapes /workspace" >&2; exit 126 ;;
esac
cd -- "$real" || { echo "sandbox-mcp: cannot enter working directory" >&2; exit 125; }
case "$log_rel" in
  .airlock/exec/*.log) ;;
  *) echo "sandbox-mcp: invalid exec log path" >&2; exit 127 ;;
esac
case "$capture_limit" in ''|*[!0-9]*) echo "sandbox-mcp: invalid capture limit" >&2; exit 127 ;; esac
case "$max_log_files" in ''|*[!0-9]*) echo "sandbox-mcp: invalid log retention" >&2; exit 127 ;; esac
case "$max_log_bytes" in ''|*[!0-9]*) echo "sandbox-mcp: invalid log retention" >&2; exit 127 ;; esac
log="/workspace/$log_rel"
marker="/workspace/${log_rel%.log}.timeout"
mkdir -p /workspace/.airlock/exec
rm -f -- "$log" "$marker" 2>/dev/null || true
exec 3>&1 4>&2
python3 -I -B -c '__EXEC_TIMEOUT_SCRIPT__' "$timeout_secs" "$marker" __EXEC_KILL_AFTER__ bash -lc "$cmd" > >(tee -a -- "$log" >&3) 2> >(tee -a -- "$log" >&4)
status=$?
wait
if [ -f "$log" ]; then
  size="$(wc -c < "$log" 2>/dev/null || echo 0)"
  size="${size//[^0-9]/}"
  size="${size:-0}"
  if [ "$size" -le "$capture_limit" ]; then
    rm -f -- "$log" 2>/dev/null || true
  fi
fi
python3 -I -B -c '__EXEC_LOG_PRUNE_SCRIPT__' "/workspace/.airlock/exec" "$log" "$max_log_files" "$max_log_bytes" >/dev/null 2>&1 || true
exit "$status"
"#;

/// Render the exec wrapper with the embedded watchdog and log-pruning helpers.
fn exec_wrapper() -> String {
    EXEC_WRAPPER_TEMPLATE
        .replace("__EXEC_TIMEOUT_SCRIPT__", EXEC_TIMEOUT_SCRIPT)
        .replace("__EXEC_LOG_PRUNE_SCRIPT__", EXEC_LOG_PRUNE_SCRIPT)
        .replace("__EXEC_KILL_AFTER__", &EXEC_KILL_AFTER_SECONDS.to_string())
}

/// Python helper for upload/download. It walks path components from the
/// workspace root with `O_NOFOLLOW` + `dir_fd` so symlinks and `..` cannot
/// escape `/workspace`. Exit codes: 2 not found, 20 escape/symlink, 21 not a
/// regular file, 22 invalid path, 27 too large.
const FILE_HELPER_SCRIPT: &str = r#"
import errno, json, os, stat, sys

def fail(code, message):
    sys.stderr.write(message + "\n")
    sys.exit(code)

mode = sys.argv[1]
root = sys.argv[2]
rel = sys.argv[3]
limit = int(sys.argv[4])

if mode == "list":
    if rel.startswith("/") or "\0" in rel:
        fail(22, "invalid path")
    parts = [] if rel == "" else rel.split("/")
    if len(parts) > 0 and any(p in ("", ".", "..") for p in parts):
        fail(22, "invalid path")
else:
    if not rel or rel.startswith("/") or "\0" in rel:
        fail(22, "invalid path")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        fail(22, "invalid path")

root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
fd = root_fd
try:
    for comp in parts[:-1]:
        try:
            next_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            if mode != "upload":
                fail(2, "file not found")
            try:
                os.mkdir(comp, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    fail(20, "path escapes workspace")
                raise
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                fail(20, "path escapes workspace")
            raise
        if fd != root_fd:
            os.close(fd)
        fd = next_fd
    if mode == "list":
        if parts:
            try:
                next_fd = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                fail(2, "file not found")
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    fail(20, "refusing to follow symlink")
                if exc.errno in (errno.ENOTDIR, errno.EISDIR):
                    try:
                        st = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
                        if stat.S_ISLNK(st.st_mode):
                            fail(20, "refusing to follow symlink")
                    except OSError:
                        pass
                    fail(21, "target is not a directory")
                raise
            if fd != root_fd:
                os.close(fd)
            fd = next_fd
        long_mode = len(sys.argv) > 5 and sys.argv[5] == "1"
        names = sorted(os.listdir(fd))
        truncated = len(names) > limit
        entries = []
        import datetime
        for name in names[:limit]:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode):
                kind = "file"
            elif stat.S_ISDIR(st.st_mode):
                kind = "dir"
            elif stat.S_ISLNK(st.st_mode):
                kind = "symlink"
            else:
                kind = "other"
            entry = {"name": name, "type": kind}
            if long_mode:
                entry["size"] = st.st_size
                entry["mode"] = stat.filemode(st.st_mode)
                entry["mtime"] = datetime.datetime.fromtimestamp(
                    st.st_mtime, datetime.timezone.utc
                ).isoformat().replace("+00:00", "Z")
            entries.append(entry)
        sys.stdout.write(json.dumps({"entries": entries, "truncated": truncated}))
        sys.exit(0)
    name = parts[-1]
    if mode == "upload":
        data = sys.stdin.buffer.read(limit + 1)
        if len(data) > limit:
            fail(27, "file too large")
        try:
            out_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                fail(20, "refusing to follow symlink")
            if exc.errno in (errno.EISDIR, errno.ENOTDIR):
                fail(21, "target is not a regular file")
            raise
        with os.fdopen(out_fd, "wb") as handle:
            handle.write(data)
    elif mode in ("download", "stat", "slice"):
        try:
            in_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            fail(2, "file not found")
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                fail(20, "refusing to follow symlink")
            if exc.errno in (errno.EISDIR, errno.ENOTDIR):
                fail(21, "target is not a regular file")
            raise
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(in_fd)
            fail(21, "target is not a regular file")
        if mode == "stat":
            os.close(in_fd)
            sys.stdout.write('{"total_bytes": %d}' % st.st_size)
        elif mode == "slice":
            offset = int(sys.argv[5])
            count = int(sys.argv[6])
            if offset < 0 or count < 0:
                os.close(in_fd)
                fail(22, "invalid range")
            with os.fdopen(in_fd, "rb") as handle:
                handle.seek(offset)
                data = handle.read(count + 1)
            if len(data) > count:
                data = data[:count]
            sys.stdout.buffer.write(data)
        else:
            if st.st_size > limit:
                os.close(in_fd)
                fail(27, "file too large")
            with os.fdopen(in_fd, "rb") as handle:
                data = handle.read(limit + 1)
            if len(data) > limit:
                fail(27, "file too large")
            sys.stdout.buffer.write(data)
    else:
        fail(22, "invalid mode")
finally:
    try:
        os.close(fd)
    except OSError:
        pass
"#;

/// Python helper for background jobs. Modes: start, list, kill.
const JOB_HELPER_SCRIPT: &str = r#"
import json, os, re, signal, subprocess, sys, time

mode = sys.argv[1]
root = "/workspace"
jobs_dir = "/workspace/.airlock/jobs"
job_re = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

SUPERVISOR = r'''import json, os, subprocess, sys
meta_path, exit_path, log_path = sys.argv[1:4]
spec = json.loads(sys.stdin.read())
env = os.environ.copy()
env.update(spec.get("env") or {})
argv = ["bash", "-lc", spec["command"]]
timeout = spec.get("timeout_seconds")
if timeout:
    argv = ["timeout", "--kill-after=5s", "--signal=TERM", str(int(timeout)) + "s"] + argv
with open(log_path, "ab", buffering=0) as log:
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, cwd=spec["cwd"], env=env)
    rc = proc.wait()
tmp = exit_path + ".tmp"
with open(tmp, "w") as handle:
    json.dump({"exit_code": rc}, handle)
os.replace(tmp, exit_path)
'''

def fail(code, message):
    sys.stderr.write(message + "\n")
    sys.exit(code)

def pid_alive(pid):
    if pid <= 0:
        return False
    try:
        with open("/proc/%d/stat" % pid, "r") as handle:
            fields = handle.read().rsplit(")", 1)[1].split()
        return fields[0] != "Z"
    except FileNotFoundError:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

def load_meta(job_id):
    if not job_re.match(job_id):
        fail(22, "invalid job id")
    path = os.path.join(jobs_dir, job_id + ".json")
    try:
        with open(path, "r") as handle:
            return json.load(handle)
    except FileNotFoundError:
        fail(28, "job not found")

def read_exit(job_id):
    path = os.path.join(jobs_dir, job_id + ".exit")
    try:
        with open(path, "r") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None
    except Exception:
        return None

if mode == "start":
    spec = json.loads(sys.stdin.read())
    job_id = spec["job_id"]
    if not job_re.match(job_id):
        fail(22, "invalid job id")
    cwd = os.path.realpath(spec.get("cwd") or root)
    if not (cwd == root or cwd.startswith(root + "/")):
        fail(20, "working directory escapes /workspace")
    if not os.path.isdir(cwd):
        fail(21, "working directory does not exist")
    os.makedirs(jobs_dir, mode=0o700, exist_ok=True)
    log_path = os.path.join(jobs_dir, job_id + ".log")
    exit_path = os.path.join(jobs_dir, job_id + ".exit")
    meta_path = os.path.join(jobs_dir, job_id + ".json")
    try:
        os.remove(exit_path)
    except FileNotFoundError:
        pass
    proc = subprocess.Popen(
        [sys.executable, "-I", "-B", "-c", SUPERVISOR, meta_path, exit_path, log_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        cwd=cwd,
    )
    meta = {
        "job_id": job_id,
        "pid": proc.pid,
        "log_path": spec["log_path"],
        "command_preview": spec["command_preview"],
        "started_at": spec["started_at"],
        "timeout_seconds": spec.get("timeout_seconds"),
    }
    tmp = meta_path + ".tmp"
    with open(tmp, "w") as handle:
        json.dump(meta, handle)
    os.replace(tmp, meta_path)
    payload = {
        "command": spec["command"],
        "cwd": cwd,
        "env": spec.get("env") or {},
        "timeout_seconds": spec.get("timeout_seconds"),
    }
    proc.stdin.write(json.dumps(payload).encode())
    proc.stdin.close()
    sys.stdout.write(json.dumps({"pid": proc.pid}))
elif mode == "list":
    jobs = []
    if os.path.isdir(jobs_dir):
        for name in sorted(os.listdir(jobs_dir)):
            if not name.endswith(".json"):
                continue
            job_id = name[:-5]
            if not job_re.match(job_id):
                continue
            try:
                with open(os.path.join(jobs_dir, name), "r") as handle:
                    meta = json.load(handle)
            except Exception:
                continue
            status = "running"
            exit_code = None
            ex = read_exit(job_id)
            if ex is not None:
                status = "exited"
                exit_code = ex.get("exit_code")
            elif not pid_alive(int(meta.get("pid", 0))):
                status = "exited"
            meta["job_id"] = job_id
            meta["status"] = status
            meta["exit_code"] = exit_code
            jobs.append(meta)
    sys.stdout.write(json.dumps({"jobs": jobs}))
elif mode == "kill":
    job_id = sys.stdin.read().strip()
    meta = load_meta(job_id)
    ex = read_exit(job_id)
    pid = int(meta.get("pid", 0))
    if ex is not None or not pid_alive(pid):
        exit_code = ex.get("exit_code") if ex is not None else None
        sys.stdout.write(json.dumps({
            "job_id": job_id,
            "status": "already_exited",
            "killed": False,
            "exit_code": exit_code,
        }))
        sys.exit(0)
    def send_signal(sig):
        try:
            os.killpg(pid, sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
    send_signal(signal.SIGTERM)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        ex = read_exit(job_id)
        if ex is not None or not pid_alive(pid):
            break
        time.sleep(0.05)
    ex = read_exit(job_id)
    exit_code = ex.get("exit_code") if ex is not None else None
    if ex is None:
        if pid_alive(pid):
            send_signal(signal.SIGKILL)
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and pid_alive(pid):
                time.sleep(0.05)
        exit_path = os.path.join(jobs_dir, job_id + ".exit")
        tmp = exit_path + ".tmp"
        try:
            with open(tmp, "w") as handle:
                json.dump({"exit_code": None, "killed": True}, handle)
            os.replace(tmp, exit_path)
        except OSError:
            pass
    sys.stdout.write(json.dumps({
        "job_id": job_id,
        "status": "killed",
        "killed": True,
        "exit_code": exit_code,
    }))
else:
    fail(22, "invalid mode")
"#;

/// Configuration for [`KubernetesGvisorBackend`].
#[derive(Debug, Clone)]
pub struct KubernetesConfig {
    pub namespace: String,
    pub image: String,
    pub image_pull_policy: String,
    pub priority_class: String,
    pub limits: ResourceLimits,
    pub create_timeout: Duration,
}

/// Inputs to [`build_sandbox_pod`].
#[derive(Debug, Clone)]
pub struct SandboxPodSpec {
    pub sandbox_id: String,
    pub namespace: String,
    pub image: String,
    pub image_pull_policy: String,
    pub priority_class: String,
    pub limits: ResourceLimits,
    pub label: Option<String>,
    pub network: NetworkMode,
}

/// Kubernetes backend that runs one gVisor Pod per sandbox.
pub struct KubernetesGvisorBackend {
    client: Client,
    api: Api<Pod>,
    config: KubernetesConfig,
}

impl KubernetesGvisorBackend {
    /// Build a backend from the default Kubernetes client configuration
    /// (in-cluster service account or kubeconfig).
    ///
    /// Fails closed before serving or adopting sandboxes unless the configured
    /// sandbox namespace exists and carries
    /// `sandbox-mcp.io/admission-policy=enforced`, proving the admission
    /// policy binding covers it.
    pub async fn new(config: KubernetesConfig) -> Result<Self, BackendError> {
        let client = Client::try_default()
            .await
            .map_err(|e| BackendError::Kubernetes(format!("client configuration: {e}")))?;
        let namespaces = Api::<Namespace>::all(client.clone());
        let namespace = namespaces.get(&config.namespace).await.map_err(|error| {
            let detail = match &error {
                kube::Error::Api(api_error) => {
                    format!("{} (status {})", api_error.message, api_error.code)
                }
                other => other.to_string(),
            };
            BackendError::Kubernetes(format!(
                "admission policy guard: cannot read namespace {:?}: {}",
                config.namespace,
                bounded_preview(&detail, 300)
            ))
        })?;
        check_admission_policy_label(&config.namespace, namespace.metadata.labels.as_ref())?;
        info!(
            event = "admission_policy_verified",
            namespace = %config.namespace,
            label = %format!("{LABEL_ADMISSION_POLICY}={ADMISSION_POLICY_ENFORCED}"),
            "sandbox namespace admission-policy label verified"
        );
        Ok(Self::from_client(client, config))
    }

    #[must_use]
    pub fn from_client(client: Client, config: KubernetesConfig) -> Self {
        let api = Api::<Pod>::namespaced(client.clone(), &config.namespace);
        Self {
            client,
            api,
            config,
        }
    }

    #[must_use]
    pub fn client(&self) -> &Client {
        &self.client
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.config.namespace
    }

    fn pod_name(sandbox_id: &str) -> Result<String, BackendError> {
        if sandbox_id.is_empty()
            || sandbox_id.len() > 40
            || !sandbox_id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(BackendError::Invalid("invalid sandbox id".into()));
        }
        Ok(format!("sandbox-{sandbox_id}"))
    }

    async fn ensure_running(&self, sandbox_id: &str) -> Result<String, BackendError> {
        let name = Self::pod_name(sandbox_id)?;
        let pod = self.api.get(&name).await.map_err(map_kube_error)?;
        let phase = pod
            .status
            .as_ref()
            .and_then(|status| status.phase.clone())
            .unwrap_or_else(|| "Unknown".into());
        if phase != "Running" {
            return Err(BackendError::NotRunning(phase));
        }
        Ok(name)
    }

    async fn wait_until_running(&self, name: &str) -> Result<(), BackendError> {
        let deadline = tokio::time::Instant::now() + self.config.create_timeout;
        loop {
            let last_state = match self.api.get(name).await {
                Ok(pod) => {
                    let phase = pod
                        .status
                        .as_ref()
                        .and_then(|status| status.phase.clone())
                        .unwrap_or_else(|| "Unknown".into());
                    if phase == "Running" && pod_container_ready(&pod) {
                        return Ok(());
                    }
                    if phase == "Failed" || phase == "Succeeded" {
                        let message = pod
                            .status
                            .as_ref()
                            .and_then(|status| status.message.clone())
                            .unwrap_or_default();
                        let _ = self.delete_pod(name).await;
                        return Err(BackendError::Internal(format!(
                            "sandbox pod exited before becoming ready (phase {phase}): {}",
                            bounded_preview(&message, 200)
                        )));
                    }
                    pod_waiting_state(&pod).unwrap_or_else(|| format!("phase {phase}"))
                }
                Err(kube::Error::Api(api_error)) if api_error.code == 404 => {
                    "pod not found yet".to_owned()
                }
                Err(error) => {
                    let mapped = map_kube_error(error);
                    let _ = self.delete_pod(name).await;
                    return Err(mapped);
                }
            };
            if tokio::time::Instant::now() >= deadline {
                let _ = self.delete_pod(name).await;
                warn!(
                    event = "sandbox_create_timeout",
                    pod = %name,
                    last_state = %last_state,
                    "sandbox pod did not become ready before the create timeout"
                );
                return Err(BackendError::Timeout);
            }
            tokio::time::sleep(POD_READY_POLL_INTERVAL).await;
        }
    }

    async fn delete_pod(&self, name: &str) -> Result<bool, BackendError> {
        match self
            .api
            .delete(name, &DeleteParams::default().grace_period(0))
            .await
        {
            Ok(_) => Ok(true),
            Err(kube::Error::Api(api_error)) if api_error.code == 404 => Ok(false),
            Err(error) => Err(map_kube_error(error)),
        }
    }

    async fn run_attached(
        &self,
        pod_name: &str,
        argv: Vec<String>,
        stdin_data: Option<&[u8]>,
        host_timeout: Duration,
        capture_limit: usize,
    ) -> Result<AttachedOutput, BackendError> {
        let started = tokio::time::Instant::now();
        let params = AttachParams::default()
            .container(SANDBOX_CONTAINER_NAME)
            .stdout(true)
            .stderr(true)
            .stdin(stdin_data.is_some())
            .max_stdin_buf_size(64 * 1024)
            .max_stdout_buf_size(64 * 1024)
            .max_stderr_buf_size(64 * 1024);
        let mut attached = self
            .api
            .exec(pod_name, argv, &params)
            .await
            .map_err(map_kube_error)?;

        let stdout = attached
            .stdout()
            .ok_or_else(|| BackendError::Internal("exec stdout not attached".into()))?;
        let stderr = attached
            .stderr()
            .ok_or_else(|| BackendError::Internal("exec stderr not attached".into()))?;
        let stdout_capture = Arc::new(StdMutex::new(CaptureBuffer::default()));
        let stderr_capture = Arc::new(StdMutex::new(CaptureBuffer::default()));
        let stdout_task = tokio::spawn(read_capped(
            stdout,
            capture_limit,
            Arc::clone(&stdout_capture),
        ));
        let stderr_task = tokio::spawn(read_capped(
            stderr,
            capture_limit,
            Arc::clone(&stderr_capture),
        ));

        let stdin_task = match (attached.stdin(), stdin_data) {
            (Some(mut writer), Some(data)) => {
                let data = data.to_vec();
                Some(tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt as _;
                    writer.write_all(&data).await?;
                    writer.shutdown().await
                }))
            }
            (None, Some(_)) => {
                return Err(BackendError::Internal(
                    "exec stdin requested but not attached".into(),
                ));
            }
            (_, None) => None,
        };

        let status_fut = attached
            .take_status()
            .ok_or_else(|| BackendError::Internal("exec status stream unavailable".into()))?;

        let mut host_timed_out = false;
        let status_result = tokio::select! {
            status = status_fut => Some(status),
            () = tokio::time::sleep(host_timeout) => {
                host_timed_out = true;
                None
            }
        };

        if host_timed_out {
            // The remote process may still be running. Closing the attach
            // stream unblocks the reader tasks; collect whatever was already
            // queued with a bounded grace timeout.
            drop(attached);
            if let Some(task) = stdin_task {
                task.abort();
            }
            drain_capture_tasks(stdout_task, stderr_task, HOST_TIMEOUT_COLLECT_GRACE).await;
        } else {
            // Drain queued stdout/stderr frames while the kube-rs websocket
            // pump is still alive. Dropping AttachedProcess first aborts the
            // pump and can lose output from commands that print a lot and
            // exit immediately.
            drain_capture_tasks(stdout_task, stderr_task, EXEC_DRAIN_GRACE).await;
            if let Some(task) = stdin_task {
                task.abort();
            }
            drop(attached);
        }

        let (stdout, stdout_truncated) = snapshot_capture(&stdout_capture);
        let (stderr, stderr_truncated) = snapshot_capture(&stderr_capture);
        let duration = started.elapsed();

        if host_timed_out {
            return Ok(AttachedOutput {
                exit_code: None,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                timed_out: true,
                duration,
            });
        }

        let exit_code = match status_result {
            Some(Some(status)) => exit_code_from_status(&status),
            Some(None) => {
                return Err(BackendError::Internal(
                    "exec stream closed before the exit status arrived".into(),
                ));
            }
            None => None,
        };

        Ok(AttachedOutput {
            exit_code,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            timed_out: false,
            duration,
        })
    }

    async fn run_helper_script(
        &self,
        sandbox_id: &str,
        script: &str,
        helper_args: Vec<String>,
        stdin_data: Option<&[u8]>,
        capture_limit: usize,
    ) -> Result<AttachedOutput, BackendError> {
        let pod_name = self.ensure_running(sandbox_id).await?;
        let mut command = vec![
            "python3".to_owned(),
            "-I".to_owned(),
            "-B".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
        ];
        command.extend(helper_args);
        self.run_attached(
            &pod_name,
            command,
            stdin_data,
            HELPER_TIMEOUT,
            capture_limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_file_helper(
        &self,
        sandbox_id: &str,
        mode: &str,
        path: &str,
        limit: usize,
        extra: &[String],
        stdin_data: Option<&[u8]>,
        capture_limit: usize,
    ) -> Result<AttachedOutput, BackendError> {
        let mut args = vec![
            mode.to_owned(),
            "/workspace".to_owned(),
            path.to_owned(),
            limit.to_string(),
        ];
        args.extend(extra.iter().cloned());
        self.run_helper_script(
            sandbox_id,
            FILE_HELPER_SCRIPT,
            args,
            stdin_data,
            capture_limit,
        )
        .await
    }

    async fn timeout_marker_present(
        &self,
        pod_name: &str,
        marker_rel: &str,
    ) -> Result<bool, BackendError> {
        let argv = vec![
            "python3".to_owned(),
            "-I".to_owned(),
            "-B".to_owned(),
            "-c".to_owned(),
            FILE_HELPER_SCRIPT.to_owned(),
            "download".to_owned(),
            "/workspace".to_owned(),
            marker_rel.to_owned(),
            "64".to_owned(),
        ];
        let output = self
            .run_attached(pod_name, argv, None, HELPER_TIMEOUT, HELPER_CAPTURE_LIMIT)
            .await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        match output.exit_code {
            Some(0) => Ok(parse_timeout_marker(&output.stdout)),
            Some(2) => Ok(false),
            _ => Err(map_helper_failure(&output)),
        }
    }

    async fn run_job_helper(
        &self,
        sandbox_id: &str,
        mode: &str,
        input: &serde_json::Value,
    ) -> Result<AttachedOutput, BackendError> {
        let payload = if mode == "kill" {
            input["job_id"].as_str().unwrap_or_default().to_owned()
        } else {
            input.to_string()
        };
        self.run_helper_script(
            sandbox_id,
            JOB_HELPER_SCRIPT,
            vec![mode.to_owned()],
            Some(payload.as_bytes()),
            1024 * 1024,
        )
        .await
    }
}

#[derive(Deserialize)]
struct JobsPayload {
    jobs: Vec<JobInfo>,
}

struct AttachedOutput {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    timed_out: bool,
    duration: Duration,
}

impl AttachedOutput {
    fn into_exec_result(self) -> ExecResult {
        ExecResult {
            exit_code: self.exit_code,
            stdout: self.stdout,
            stderr: self.stderr,
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
            timed_out: self.timed_out,
            duration: self.duration,
        }
    }
}

#[async_trait]
impl SandboxBackend for KubernetesGvisorBackend {
    async fn create(&self, request: CreateRequest) -> Result<CreateResult, BackendError> {
        if self.config.limits.active_deadline_seconds == 0
            || self.config.limits.active_deadline_seconds > 14_400
        {
            return Err(BackendError::Invalid(
                "active_deadline_seconds must be in 1..=14400".into(),
            ));
        }
        let pod_name = Self::pod_name(&request.sandbox_id)?;
        let pod = build_sandbox_pod(&SandboxPodSpec {
            sandbox_id: request.sandbox_id.clone(),
            namespace: self.config.namespace.clone(),
            image: self.config.image.clone(),
            image_pull_policy: self.config.image_pull_policy.clone(),
            priority_class: self.config.priority_class.clone(),
            limits: self.config.limits.clone(),
            label: request.label,
            network: request.network,
        });

        if let Err(error) = self.api.create(&PostParams::default(), &pod).await {
            // The API server did not create the Pod (for example a name
            // collision or an admission denial), so do not delete anything.
            return Err(map_kube_error(error));
        }

        if let Err(error) = self.wait_until_running(&pod_name).await {
            let _ = self.delete_pod(&pod_name).await;
            return Err(error);
        }

        debug!(event = "sandbox_pod_ready", sandbox_id = %request.sandbox_id, pod = %pod_name);
        Ok(CreateResult {
            sandbox_id: request.sandbox_id,
            pod_name,
            created_at: time::OffsetDateTime::now_utc(),
        })
    }

    async fn status(&self, sandbox_id: &str) -> Result<BackendStatus, BackendError> {
        let name = Self::pod_name(sandbox_id)?;
        match self.api.get(&name).await {
            Ok(pod) => {
                let phase = pod.status.as_ref().and_then(|s| s.phase.clone());
                let message = pod
                    .status
                    .as_ref()
                    .and_then(|s| s.message.clone())
                    .or_else(|| pod_waiting_state(&pod));
                Ok(BackendStatus {
                    exists: true,
                    phase,
                    created_at: None,
                    message,
                })
            }
            Err(kube::Error::Api(api_error)) if api_error.code == 404 => Ok(BackendStatus {
                exists: false,
                phase: None,
                created_at: None,
                message: None,
            }),
            Err(error) => Err(map_kube_error(error)),
        }
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        request: ExecRequest,
    ) -> Result<ExecResult, BackendError> {
        let pod_name = self.ensure_running(sandbox_id).await?;
        let log_rel = request
            .full_log_path
            .clone()
            .unwrap_or_else(|| ".airlock/exec/default.log".into());
        let marker_rel = timeout_marker_path(&log_rel);
        let mut argv = Vec::new();
        if !request.env.is_empty() {
            argv.push("env".to_owned());
            for (name, value) in &request.env {
                argv.push(format!("{name}={value}"));
            }
        }
        argv.extend([
            "bash".to_owned(),
            "-lc".to_owned(),
            exec_wrapper(),
            "sandbox-mcp".to_owned(),
            request.cwd.clone(),
            request.command.clone(),
            request.timeout_secs.to_string(),
            log_rel,
            request.capture_limit_bytes.to_string(),
            MAX_EXEC_LOG_FILES.to_string(),
            MAX_EXEC_LOG_BYTES.to_string(),
        ]);
        let remote_timeout = Duration::from_secs(request.timeout_secs);
        let host_timeout = remote_timeout + Duration::from_secs(EXEC_GRACE_SECONDS);
        let output = self
            .run_attached(
                &pod_name,
                argv,
                None,
                host_timeout,
                request.capture_limit_bytes,
            )
            .await?;
        let host_timed_out = output.timed_out;
        let mut result = output.into_exec_result();
        if !host_timed_out && result.exit_code == Some(124) {
            // Exit 124 is ambiguous (GNU/traditional timeout status or a
            // command that legitimately exited 124). Only consult the sidecar
            // marker in this ambiguous case; common exits need no extra
            // roundtrip and exit 137 (OOM/SIGKILL) is never classified as a
            // timeout.
            let marker_present = self.timeout_marker_present(&pod_name, &marker_rel).await?;
            result.timed_out = classify_timed_out(host_timed_out, result.exit_code, marker_present);
        } else {
            result.timed_out = classify_timed_out(host_timed_out, result.exit_code, false);
        }
        Ok(result)
    }

    async fn upload(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        max_bytes: usize,
    ) -> Result<(), BackendError> {
        if data.len() > max_bytes {
            return Err(BackendError::FileTooLarge);
        }
        let output = self
            .run_file_helper(
                sandbox_id,
                "upload",
                path,
                max_bytes,
                &[],
                Some(data),
                HELPER_CAPTURE_LIMIT,
            )
            .await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        if output.exit_code == Some(0) {
            return Ok(());
        }
        Err(map_helper_failure(&output))
    }

    async fn download(
        &self,
        sandbox_id: &str,
        path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BackendError> {
        let output = self
            .run_file_helper(
                sandbox_id,
                "download",
                path,
                max_bytes,
                &[],
                None,
                max_bytes.max(1024),
            )
            .await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        if output.exit_code == Some(0) {
            if output.stdout_truncated || output.stdout.len() > max_bytes {
                return Err(BackendError::FileTooLarge);
            }
            return Ok(output.stdout);
        }
        Err(map_helper_failure(&output))
    }

    async fn download_range(
        &self,
        sandbox_id: &str,
        path: &str,
        offset: u64,
        length: Option<u64>,
        max_bytes: usize,
    ) -> Result<DownloadRange, BackendError> {
        let stat = self
            .run_file_helper(
                sandbox_id,
                "stat",
                path,
                max_bytes,
                &[],
                None,
                HELPER_CAPTURE_LIMIT,
            )
            .await?;
        if stat.timed_out {
            return Err(BackendError::Timeout);
        }
        if stat.exit_code != Some(0) {
            return Err(map_helper_failure(&stat));
        }
        let payload: serde_json::Value = serde_json::from_slice(&stat.stdout)
            .map_err(|error| BackendError::Internal(format!("stat helper output: {error}")))?;
        let total_bytes = payload
            .get("total_bytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| BackendError::Internal("stat helper missing total_bytes".into()))?;
        if offset >= total_bytes {
            return Ok(DownloadRange {
                data: Vec::new(),
                total_bytes,
            });
        }
        let count = length
            .unwrap_or(max_bytes as u64)
            .min(max_bytes as u64)
            .min(total_bytes - offset);
        if count == 0 {
            return Ok(DownloadRange {
                data: Vec::new(),
                total_bytes,
            });
        }
        let count_usize = usize::try_from(count).unwrap_or(max_bytes);
        let extra = vec![offset.to_string(), count.to_string()];
        let slice = self
            .run_file_helper(
                sandbox_id,
                "slice",
                path,
                max_bytes,
                &extra,
                None,
                count_usize.max(1024),
            )
            .await?;
        if slice.timed_out {
            return Err(BackendError::Timeout);
        }
        if slice.exit_code != Some(0) {
            return Err(map_helper_failure(&slice));
        }
        if slice.stdout_truncated || slice.stdout.len() > count_usize {
            return Err(BackendError::Internal(
                "slice helper returned more bytes than requested".into(),
            ));
        }
        Ok(DownloadRange {
            data: slice.stdout,
            total_bytes,
        })
    }

    async fn start_job(
        &self,
        sandbox_id: &str,
        request: BackgroundRequest,
    ) -> Result<BackgroundStart, BackendError> {
        let started_at = request
            .started_at
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|error| BackendError::Internal(format!("format timestamp: {error}")))?;
        let input = serde_json::json!({
            "job_id": request.job_id,
            "command": request.command,
            "cwd": request.cwd,
            "env": request.env,
            "timeout_seconds": request.timeout_secs,
            "log_path": request.log_path,
            "command_preview": request.command_preview,
            "started_at": started_at,
        });
        let output = self.run_job_helper(sandbox_id, "start", &input).await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        if output.exit_code != Some(0) {
            return Err(map_helper_failure(&output));
        }
        let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|error| BackendError::Internal(format!("job helper output: {error}")))?;
        let pid = payload
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or_else(|| BackendError::Internal("job helper missing pid".into()))?;
        Ok(BackgroundStart { pid })
    }

    async fn list_jobs(&self, sandbox_id: &str) -> Result<Vec<JobInfo>, BackendError> {
        let output = self
            .run_job_helper(sandbox_id, "list", &serde_json::json!({}))
            .await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        if output.exit_code != Some(0) {
            return Err(map_helper_failure(&output));
        }
        let payload: JobsPayload = serde_json::from_slice(&output.stdout)
            .map_err(|error| BackendError::Internal(format!("job list output: {error}")))?;
        Ok(payload.jobs)
    }

    async fn kill_job(
        &self,
        sandbox_id: &str,
        job_id: &str,
    ) -> Result<KillJobResult, BackendError> {
        let output = self
            .run_job_helper(sandbox_id, "kill", &serde_json::json!({"job_id": job_id}))
            .await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        if output.exit_code != Some(0) {
            return Err(map_helper_failure(&output));
        }
        let result: KillJobResult = serde_json::from_slice(&output.stdout)
            .map_err(|error| BackendError::Internal(format!("job kill output: {error}")))?;
        Ok(result)
    }

    async fn list_dir(
        &self,
        sandbox_id: &str,
        path: Option<&str>,
        long: bool,
    ) -> Result<DirectoryListing, BackendError> {
        let extra = vec![if long { "1".to_owned() } else { "0".to_owned() }];
        let output = self
            .run_file_helper(
                sandbox_id,
                "list",
                path.unwrap_or(""),
                1000,
                &extra,
                None,
                1024 * 1024,
            )
            .await?;
        if output.timed_out {
            return Err(BackendError::Timeout);
        }
        if output.exit_code != Some(0) {
            return Err(map_helper_failure(&output));
        }
        let listing: DirectoryListing = serde_json::from_slice(&output.stdout)
            .map_err(|error| BackendError::Internal(format!("list helper output: {error}")))?;
        Ok(listing)
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError> {
        let name = Self::pod_name(sandbox_id)?;
        self.delete_pod(&name).await
    }

    async fn list_existing(&self) -> Result<Vec<ExistingSandbox>, BackendError> {
        let selector = format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}");
        let pods = self
            .api
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(map_kube_error)?;
        Ok(pods.items.iter().map(existing_sandbox_from_pod).collect())
    }

    async fn delete_existing(&self, sandbox: &ExistingSandbox) -> Result<bool, BackendError> {
        if sandbox.pod_name.is_empty() {
            return Err(BackendError::Invalid("existing pod has no name".into()));
        }
        self.delete_pod(&sandbox.pod_name).await
    }

    async fn cleanup_orphans(
        &self,
        active_sandbox_ids: &[String],
    ) -> Result<Vec<String>, BackendError> {
        let selector = format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}");
        let pods = self
            .api
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(map_kube_error)?;
        let mut deleted = Vec::new();
        let mut failures = Vec::new();
        for pod in pods.items {
            let labels = pod.metadata.labels.as_ref();
            let id = labels
                .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
                .cloned();
            let Some(id) = id else { continue };
            if active_sandbox_ids.iter().any(|active| active == &id) {
                continue;
            }
            // Already terminating pods will disappear on their own; avoid
            // counting repeated delete calls as cleanup failures.
            if pod.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let Some(name) = pod.metadata.name.as_deref() else {
                continue;
            };
            match self.delete_pod(name).await {
                Ok(true) => deleted.push(id),
                Ok(false) => {}
                Err(error) => {
                    warn!(event = "orphan_cleanup_error", pod = %name, error = %error);
                    failures.push(format!("{name}: {error}"));
                }
            }
        }
        if failures.is_empty() {
            Ok(deleted)
        } else {
            Err(BackendError::Internal(format!(
                "failed to delete {} orphan pod(s): {}",
                failures.len(),
                bounded_preview(&failures.join("; "), 300)
            )))
        }
    }
}

fn timestamp_to_offset(timestamp: &k8s_openapi::jiff::Timestamp) -> Option<OffsetDateTime> {
    let seconds = timestamp.as_second();
    let nanos = u32::try_from(timestamp.subsec_nanosecond()).ok()?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .replace_nanosecond(nanos)
        .ok()
}

fn existing_sandbox_from_pod(pod: &Pod) -> ExistingSandbox {
    let labels = pod.metadata.labels.as_ref();
    let sandbox_id = labels
        .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
        .filter(|id| !id.is_empty())
        .cloned();
    let network = NetworkMode::from_label(
        labels
            .and_then(|labels| labels.get(LABEL_NETWORK))
            .map(String::as_str),
    );
    ExistingSandbox {
        pod_name: pod.metadata.name.clone().unwrap_or_default(),
        sandbox_id,
        label: pod
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(ANNOTATION_USER_LABEL))
            .cloned(),
        network,
        created_at: pod
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|timestamp| timestamp.0)
            .as_ref()
            .and_then(timestamp_to_offset),
        phase: pod.status.as_ref().and_then(|status| status.phase.clone()),
        terminating: pod.metadata.deletion_timestamp.is_some(),
    }
}

/// Build the pod spec for one sandbox. This function is pure so unit tests can
/// assert every security-relevant field without a cluster.
#[must_use]
pub fn build_sandbox_pod(spec: &SandboxPodSpec) -> Pod {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_NAME.to_owned(), SANDBOX_NAME_VALUE.to_owned());
    labels.insert(LABEL_MANAGED_BY.to_owned(), MANAGED_BY_VALUE.to_owned());
    labels.insert(LABEL_SANDBOX_ID.to_owned(), spec.sandbox_id.clone());
    labels.insert(LABEL_NETWORK.to_owned(), spec.network.as_str().to_owned());

    let annotations = spec.label.as_ref().map(|label| {
        let mut map = BTreeMap::new();
        map.insert(ANNOTATION_USER_LABEL.to_owned(), label.clone());
        map
    });

    let requests = BTreeMap::from([
        ("cpu".to_owned(), Quantity(spec.limits.cpu_request.clone())),
        (
            "memory".to_owned(),
            Quantity(spec.limits.memory_request.clone()),
        ),
        (
            "ephemeral-storage".to_owned(),
            Quantity(spec.limits.ephemeral_storage_request.clone()),
        ),
    ]);
    let limits = BTreeMap::from([
        ("cpu".to_owned(), Quantity(spec.limits.cpu_limit.clone())),
        (
            "memory".to_owned(),
            Quantity(spec.limits.memory_limit.clone()),
        ),
        (
            "ephemeral-storage".to_owned(),
            Quantity(spec.limits.ephemeral_storage_limit.clone()),
        ),
    ]);

    let container = Container {
        name: SANDBOX_CONTAINER_NAME.to_owned(),
        image: Some(spec.image.clone()),
        image_pull_policy: Some(spec.image_pull_policy.clone()),
        command: Some(vec!["sleep".to_owned(), "infinity".to_owned()]),
        env: Some(vec![
            EnvVar {
                name: "HOME".into(),
                value: Some("/workspace".into()),
                ..Default::default()
            },
            EnvVar {
                name: "TMPDIR".into(),
                value: Some("/tmp".into()),
                ..Default::default()
            },
            EnvVar {
                name: "DEBIAN_FRONTEND".into(),
                value: Some("noninteractive".into()),
                ..Default::default()
            },
            EnvVar {
                name: "LANG".into(),
                value: Some("C.UTF-8".into()),
                ..Default::default()
            },
        ]),
        resources: Some(ResourceRequirements {
            requests: Some(requests),
            limits: Some(limits),
            ..Default::default()
        }),
        security_context: Some(SecurityContext {
            run_as_user: Some(0),
            run_as_group: Some(0),
            run_as_non_root: Some(false),
            allow_privilege_escalation: Some(false),
            privileged: Some(false),
            read_only_root_filesystem: Some(false),
            capabilities: Some(Capabilities {
                add: Some(
                    SANDBOX_CAPABILITIES
                        .iter()
                        .map(|cap| (*cap).to_owned())
                        .collect(),
                ),
                drop: Some(vec!["ALL".to_owned()]),
            }),
            seccomp_profile: Some(SeccompProfile {
                type_: "RuntimeDefault".into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        volume_mounts: Some(vec![
            VolumeMount {
                name: "workspace".into(),
                mount_path: "/workspace".into(),
                ..Default::default()
            },
            VolumeMount {
                name: "tmp".into(),
                mount_path: "/tmp".into(),
                ..Default::default()
            },
        ]),
        ..Default::default()
    };

    Pod {
        metadata: ObjectMeta {
            name: Some(format!("sandbox-{}", spec.sandbox_id)),
            namespace: Some(spec.namespace.clone()),
            labels: Some(labels),
            annotations,
            ..Default::default()
        },
        spec: Some(k8s_openapi::api::core::v1::PodSpec {
            runtime_class_name: Some(RUNTIME_CLASS.to_owned()),
            restart_policy: Some("Never".into()),
            active_deadline_seconds: Some(i64::from(spec.limits.active_deadline_seconds)),
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            termination_grace_period_seconds: Some(1),
            priority_class_name: Some(spec.priority_class.clone()),
            service_account_name: Some("default".into()),
            security_context: Some(PodSecurityContext {
                run_as_user: Some(0),
                run_as_group: Some(0),
                run_as_non_root: Some(false),
                seccomp_profile: Some(SeccompProfile {
                    type_: "RuntimeDefault".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            containers: vec![container],
            volumes: Some(vec![
                Volume {
                    name: "workspace".into(),
                    empty_dir: Some(EmptyDirVolumeSource {
                        size_limit: Some(Quantity(spec.limits.workspace_size_limit.clone())),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Volume {
                    name: "tmp".into(),
                    empty_dir: Some(EmptyDirVolumeSource {
                        size_limit: Some(Quantity(spec.limits.tmp_size_limit.clone())),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        }),
        status: None,
    }
}

#[derive(Debug, Default)]
struct CaptureBuffer {
    data: Vec<u8>,
    truncated: bool,
}

type SharedCapture = Arc<StdMutex<CaptureBuffer>>;

async fn read_capped<R>(mut reader: R, limit: usize, capture: SharedCapture)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let mut capture = capture.lock().unwrap_or_else(PoisonError::into_inner);
                if capture.data.len() < limit {
                    let take = (limit - capture.data.len()).min(read);
                    capture.data.extend_from_slice(&buffer[..take]);
                    if take < read {
                        capture.truncated = true;
                    }
                } else {
                    capture.truncated = true;
                }
            }
        }
    }
}

fn snapshot_capture(capture: &SharedCapture) -> (Vec<u8>, bool) {
    let capture = capture.lock().unwrap_or_else(PoisonError::into_inner);
    (capture.data.clone(), capture.truncated)
}

/// Wait up to `grace` for both capture tasks to finish, then abort any task
/// still running. Captured bytes are stored in `SharedCapture`, so partial
/// output remains available even when a task is aborted.
async fn drain_capture_tasks(
    mut stdout_task: tokio::task::JoinHandle<()>,
    mut stderr_task: tokio::task::JoinHandle<()>,
    grace: Duration,
) {
    let deadline = tokio::time::Instant::now() + grace;
    let _ = tokio::time::timeout_at(deadline, async {
        let _ = tokio::join!(&mut stdout_task, &mut stderr_task);
    })
    .await;
    if !stdout_task.is_finished() {
        stdout_task.abort();
        let _ = stdout_task.await;
    }
    if !stderr_task.is_finished() {
        stderr_task.abort();
        let _ = stderr_task.await;
    }
}

fn exit_code_from_status(status: &Status) -> Option<i32> {
    if status.status.as_deref() == Some("Success") {
        return Some(0);
    }
    if let Some(causes) = status
        .details
        .as_ref()
        .and_then(|details| details.causes.as_ref())
    {
        for cause in causes {
            if cause.reason.as_deref() == Some("ExitCode")
                && let Some(message) = cause.message.as_deref()
                && let Ok(code) = message.trim().parse::<i32>()
            {
                return Some(code);
            }
        }
    }
    if status.reason.as_deref() == Some("NonZeroExitCode") {
        return Some(1);
    }
    None
}

fn map_helper_failure(output: &AttachedOutput) -> BackendError {
    match output.exit_code {
        Some(2) => BackendError::FileNotFound,
        Some(20) => BackendError::PathEscape,
        Some(22) => BackendError::Invalid("invalid path".into()),
        Some(21) => BackendError::Invalid("target is not a regular file".into()),
        Some(27) => BackendError::FileTooLarge,
        Some(28) => BackendError::JobNotFound,
        code => BackendError::Internal(format!(
            "file transfer helper failed (exit {}): {}",
            code.map_or_else(|| "signal".to_owned(), |c| c.to_string()),
            bounded_preview(&String::from_utf8_lossy(&output.stderr), 200)
        )),
    }
}

fn pod_container_ready(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|status| status.container_statuses.as_ref())
        .is_some_and(|statuses| {
            statuses
                .iter()
                .any(|status| status.name == SANDBOX_CONTAINER_NAME && status.ready)
        })
}

fn pod_waiting_state(pod: &Pod) -> Option<String> {
    let statuses = pod.status.as_ref()?.container_statuses.as_ref()?;
    for status in statuses {
        if let Some(state) = &status.state {
            if let Some(waiting) = &state.waiting {
                let reason = waiting.reason.clone().unwrap_or_else(|| "Waiting".into());
                return Some(match &waiting.message {
                    Some(message) if !message.is_empty() => {
                        format!("{reason}: {}", bounded_preview(message, 160))
                    }
                    _ => reason,
                });
            }
            if let Some(terminated) = &state.terminated {
                return Some(format!(
                    "terminated ({}): {}",
                    terminated.exit_code,
                    bounded_preview(terminated.message.as_deref().unwrap_or(""), 120)
                ));
            }
        }
    }
    None
}

fn map_kube_error(error: kube::Error) -> BackendError {
    match error {
        kube::Error::Api(api_error) if api_error.code == 404 => BackendError::NotFound,
        other => BackendError::Kubernetes(bounded_preview(&other.to_string(), 400)),
    }
}

/// Pure admission-policy label check: the sandbox namespace must carry
/// `sandbox-mcp.io/admission-policy=enforced`. Missing, wrong, or unexpected
/// values fail closed with a clear startup error.
fn check_admission_policy_label(
    namespace: &str,
    labels: Option<&BTreeMap<String, String>>,
) -> Result<(), BackendError> {
    match labels
        .and_then(|labels| labels.get(LABEL_ADMISSION_POLICY))
        .map(String::as_str)
    {
        Some(value) if value == ADMISSION_POLICY_ENFORCED => Ok(()),
        Some(value) => Err(BackendError::Kubernetes(format!(
            "admission policy guard: namespace {namespace:?} has {LABEL_ADMISSION_POLICY}={value:?}; \
             expected {ADMISSION_POLICY_ENFORCED:?} so the admission policy binding covers sandbox pods"
        ))),
        None => Err(BackendError::Kubernetes(format!(
            "admission policy guard: namespace {namespace:?} is missing required label \
             {LABEL_ADMISSION_POLICY}={ADMISSION_POLICY_ENFORCED:?}; refusing to start without \
             fail-closed admission policy coverage"
        ))),
    }
}

/// Derive the timeout sidecar path from the exec log path.
fn timeout_marker_path(log_rel: &str) -> String {
    log_rel.strip_suffix(".log").map_or_else(
        || format!("{log_rel}.timeout"),
        |stem| format!("{stem}.timeout"),
    )
}

fn parse_timeout_marker(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| text.trim() == TIMEOUT_MARKER_CONTENT)
}

/// Classify `timed_out` deterministically: host-side timeout wins; a wrapper
/// exit code 124 is a timeout only when the wrapper watchdog wrote its marker.
/// Exit 137 (OOM/SIGKILL) and other exit codes are never inferred as timeouts.
fn classify_timed_out(
    host_timed_out: bool,
    exit_code: Option<i32>,
    timeout_marker_present: bool,
) -> bool {
    host_timed_out || (exit_code == Some(124) && timeout_marker_present)
}

/// Sanitize a string for logs and error details: collapse control characters
/// (including newlines) and bound the length.
pub(crate) fn bounded_preview(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.chars().count() >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Encode bytes as standard base64 (test helper for the embedded script).
#[must_use]
pub fn encode_base64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ExecRequest;

    fn test_spec() -> SandboxPodSpec {
        SandboxPodSpec {
            sandbox_id: "sbx-0123456789ab".into(),
            namespace: "sandbox-workloads".into(),
            image: "ghcr.io/quangnguyenn98/sandbox-image:0.1.0".into(),
            image_pull_policy: "IfNotPresent".into(),
            priority_class: "sandbox-workloads-low".into(),
            limits: ResourceLimits::default(),
            label: Some("test label".into()),
            network: NetworkMode::Public,
        }
    }

    #[test]
    fn pod_spec_enforces_security_invariants() {
        let pod = build_sandbox_pod(&test_spec());
        let metadata = &pod.metadata;
        assert_eq!(metadata.name.as_deref(), Some("sandbox-sbx-0123456789ab"));
        assert_eq!(metadata.namespace.as_deref(), Some("sandbox-workloads"));
        let labels = metadata.labels.as_ref().unwrap();
        assert_eq!(
            labels.get(LABEL_NAME).map(String::as_str),
            Some(SANDBOX_NAME_VALUE)
        );
        assert_eq!(
            labels.get(LABEL_MANAGED_BY).map(String::as_str),
            Some(MANAGED_BY_VALUE)
        );
        assert_eq!(
            labels.get(LABEL_SANDBOX_ID).map(String::as_str),
            Some("sbx-0123456789ab")
        );
        assert_eq!(
            labels.get(LABEL_NETWORK).map(String::as_str),
            Some("public")
        );
        assert_eq!(
            metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(ANNOTATION_USER_LABEL))
                .map(String::as_str),
            Some("test label")
        );

        let spec = pod.spec.as_ref().unwrap();
        assert_eq!(spec.runtime_class_name.as_deref(), Some("gvisor"));
        assert_eq!(spec.restart_policy.as_deref(), Some("Never"));
        assert_eq!(spec.active_deadline_seconds, Some(14_400));
        assert_eq!(spec.automount_service_account_token, Some(false));
        assert_eq!(spec.enable_service_links, Some(false));
        assert_eq!(spec.termination_grace_period_seconds, Some(1));
        assert_eq!(spec.host_network, None);
        assert_eq!(spec.host_pid, None);
        assert_eq!(spec.host_ipc, None);
        assert!(spec.image_pull_secrets.as_ref().is_none_or(Vec::is_empty));
        assert!(spec.dns_policy.is_none());
        assert!(spec.dns_config.is_none());
        assert!(spec.node_name.is_none());
        assert!(spec.node_selector.is_none());
        assert!(spec.tolerations.as_ref().is_none_or(Vec::is_empty));
        assert_eq!(spec.init_containers.as_ref().map_or(0, Vec::len), 0);
        assert_eq!(
            spec.priority_class_name.as_deref(),
            Some("sandbox-workloads-low")
        );
        assert_eq!(spec.service_account_name.as_deref(), Some("default"));

        let pod_security = spec.security_context.as_ref().unwrap();
        assert_eq!(pod_security.run_as_user, Some(0));
        assert_eq!(
            pod_security
                .seccomp_profile
                .as_ref()
                .map(|p| p.type_.as_str()),
            Some("RuntimeDefault")
        );

        assert_eq!(spec.containers.len(), 1);
        let container = &spec.containers[0];
        assert_eq!(container.name, "sandbox");
        assert_eq!(
            container.image.as_deref(),
            Some("ghcr.io/quangnguyenn98/sandbox-image:0.1.0")
        );
        assert_eq!(
            container.command,
            Some(vec!["sleep".to_owned(), "infinity".to_owned()])
        );
        assert!(container.ports.as_ref().is_none_or(Vec::is_empty));
        assert!(container.env_from.as_ref().is_none_or(Vec::is_empty));
        let env_vars = container.env.as_ref().unwrap();
        for env_var in env_vars {
            assert!(
                env_var.value_from.is_none(),
                "{} must not use env.valueFrom",
                env_var.name
            );
        }
        let env: BTreeMap<_, _> = env_vars
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_deref().unwrap()))
            .collect();
        assert_eq!(env.get("HOME"), Some(&"/workspace"));
        assert_eq!(env.get("TMPDIR"), Some(&"/tmp"));

        let sc = container.security_context.as_ref().unwrap();
        assert_eq!(sc.run_as_user, Some(0));
        assert_eq!(sc.allow_privilege_escalation, Some(false));
        assert_eq!(sc.privileged, Some(false));
        assert_eq!(sc.read_only_root_filesystem, Some(false));
        assert_eq!(
            sc.seccomp_profile.as_ref().map(|p| p.type_.as_str()),
            Some("RuntimeDefault")
        );
        let caps = sc.capabilities.as_ref().unwrap();
        assert_eq!(caps.drop, Some(vec!["ALL".to_owned()]));
        let added = caps.add.as_ref().unwrap();
        for dangerous in [
            "SYS_ADMIN",
            "NET_ADMIN",
            "NET_RAW",
            "SYS_PTRACE",
            "SYS_CHROOT",
            "MKNOD",
            "NET_BIND_SERVICE",
            "SETPCAP",
        ] {
            assert!(
                !added.iter().any(|c| c == dangerous),
                "{dangerous} must not be added"
            );
        }
        for allowed in SANDBOX_CAPABILITIES {
            assert!(added.iter().any(|c| c == allowed), "missing {allowed}");
        }

        let resources = container.resources.as_ref().unwrap();
        let limits = resources.limits.as_ref().unwrap();
        assert_eq!(limits.get("cpu").map(|q| q.0.as_str()), Some("2"));
        assert_eq!(limits.get("memory").map(|q| q.0.as_str()), Some("2Gi"));
        assert_eq!(
            limits.get("ephemeral-storage").map(|q| q.0.as_str()),
            Some("6Gi")
        );
        let requests = resources.requests.as_ref().unwrap();
        assert_eq!(requests.get("cpu").map(|q| q.0.as_str()), Some("100m"));
        assert_eq!(requests.get("memory").map(|q| q.0.as_str()), Some("128Mi"));

        let mounts: BTreeMap<_, _> = container
            .volume_mounts
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| (m.mount_path.as_str(), m.name.as_str()))
            .collect();
        assert_eq!(mounts.get("/workspace"), Some(&"workspace"));
        assert_eq!(mounts.get("/tmp"), Some(&"tmp"));

        let volumes = spec.volumes.as_ref().unwrap();
        assert_eq!(volumes.len(), 2);
        for volume in volumes {
            let empty_dir = volume.empty_dir.as_ref().expect("volumes must be emptyDir");
            assert!(volume.host_path.is_none());
            assert!(volume.persistent_volume_claim.is_none());
            assert!(volume.secret.is_none());
            assert!(volume.config_map.is_none());
            let size = empty_dir.size_limit.as_ref().map(|q| q.0.as_str());
            match volume.name.as_str() {
                "workspace" => assert_eq!(size, Some("4Gi")),
                "tmp" => assert_eq!(size, Some("1Gi")),
                other => panic!("unexpected volume {other}"),
            }
        }
    }

    #[test]
    fn pod_spec_carries_none_network_label() {
        let mut spec = test_spec();
        spec.network = NetworkMode::None;
        let pod = build_sandbox_pod(&spec);
        let labels = pod.metadata.labels.as_ref().unwrap();
        assert_eq!(labels.get(LABEL_NETWORK).map(String::as_str), Some("none"));
    }

    #[test]
    fn existing_sandbox_parsing_preserves_metadata_and_defaults_network() {
        let pod = build_sandbox_pod(&test_spec());
        let existing = existing_sandbox_from_pod(&pod);
        assert_eq!(existing.pod_name, "sandbox-sbx-0123456789ab");
        assert_eq!(existing.sandbox_id.as_deref(), Some("sbx-0123456789ab"));
        assert_eq!(existing.label.as_deref(), Some("test label"));
        assert_eq!(existing.network, NetworkMode::Public);
        assert!(!existing.terminating);

        let mut missing_network = pod.clone();
        missing_network
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .remove(LABEL_NETWORK);
        assert_eq!(
            existing_sandbox_from_pod(&missing_network).network,
            NetworkMode::Public
        );

        let mut invalid_network = pod.clone();
        invalid_network
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(LABEL_NETWORK.into(), "private".into());
        assert_eq!(
            existing_sandbox_from_pod(&invalid_network).network,
            NetworkMode::Public
        );

        let mut none_network = pod.clone();
        none_network
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(LABEL_NETWORK.into(), "none".into());
        assert_eq!(
            existing_sandbox_from_pod(&none_network).network,
            NetworkMode::None
        );

        let mut malformed = pod.clone();
        malformed
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .remove(LABEL_SANDBOX_ID);
        assert!(existing_sandbox_from_pod(&malformed).sandbox_id.is_none());

        let mut terminating = pod;
        terminating.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(0).unwrap(),
            ));
        assert!(existing_sandbox_from_pod(&terminating).terminating);
    }

    #[test]
    fn pod_spec_without_label_has_no_annotations() {
        let mut spec = test_spec();
        spec.label = None;
        let pod = build_sandbox_pod(&spec);
        assert!(pod.metadata.annotations.is_none());
    }

    #[test]
    fn exec_wrapper_and_helper_script_contain_required_guards() {
        let wrapper = exec_wrapper();
        assert!(wrapper.contains("realpath -m"));
        assert!(wrapper.contains("/workspace|/workspace/*"));
        assert!(wrapper.contains("bash -lc"));
        assert!(wrapper.contains("SIGTERM"));
        assert!(wrapper.contains("SIGKILL"));
        assert!(wrapper.contains("mkdir -p /workspace/.airlock/exec"));
        assert!(wrapper.contains("capture_limit"));
        assert!(wrapper.contains("__EXEC_LOG_PRUNE_SCRIPT__") || wrapper.contains("max_files"));
        assert!(!wrapper.contains("__EXEC_TIMEOUT_SCRIPT__"));
        assert!(!wrapper.contains("__EXEC_LOG_PRUNE_SCRIPT__"));
        assert!(!wrapper.contains("__EXEC_KILL_AFTER__"));
        assert!(wrapper.contains(&format!(
            "\"$timeout_secs\" \"$marker\" {EXEC_KILL_AFTER_SECONDS} bash -lc"
        )));
        assert!(FILE_HELPER_SCRIPT.contains("O_NOFOLLOW"));
        assert!(FILE_HELPER_SCRIPT.contains("dir_fd=fd"));
        assert!(FILE_HELPER_SCRIPT.contains("file too large"));
    }

    #[test]
    fn exec_wrapper_has_valid_bash_syntax() {
        if std::process::Command::new("bash")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let wrapper = exec_wrapper();
        let status = std::process::Command::new("bash")
            .args(["-n", "-c", &wrapper])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn exec_timeout_script_distinguishes_natural_exit_codes_from_real_timeout() {
        if std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("sandbox-mcp-timeout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let run = |timeout: &str, kill_after: &str, command: &str, marker: &str| {
            std::process::Command::new("python3")
                .args([
                    "-I",
                    "-B",
                    "-c",
                    EXEC_TIMEOUT_SCRIPT,
                    timeout,
                    marker,
                    kill_after,
                    "bash",
                    "-lc",
                    command,
                ])
                .output()
                .unwrap()
        };

        let marker = dir.join("natural-124.timeout");
        let output = run("5", "0.2", "exit 124", marker.to_str().unwrap());
        assert_eq!(output.status.code(), Some(124));
        assert!(!marker.exists());
        assert!(!classify_timed_out(false, Some(124), false));

        let marker = dir.join("natural-137.timeout");
        let output = run("5", "0.2", "exit 137", marker.to_str().unwrap());
        assert_eq!(output.status.code(), Some(137));
        assert!(!marker.exists());
        assert!(!classify_timed_out(false, Some(137), false));

        let marker = dir.join("real-timeout.timeout");
        let output = run(
            "0.2",
            "0.2",
            "trap '' TERM; sleep 30",
            marker.to_str().unwrap(),
        );
        assert_eq!(output.status.code(), Some(124));
        assert_eq!(std::fs::read(&marker).unwrap(), b"timeout\n");
        assert!(parse_timeout_marker(&std::fs::read(&marker).unwrap()));
        assert!(classify_timed_out(false, Some(124), true));

        // Host timeout semantics: timed_out true with no exit code.
        assert!(classify_timed_out(true, None, false));
        assert_eq!(
            timeout_marker_path(".airlock/exec/exec-1.log"),
            ".airlock/exec/exec-1.timeout"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exec_log_prune_script_keeps_newest_and_protects_current() {
        if std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("sandbox-mcp-prune-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for index in 0..4 {
            std::fs::write(dir.join(format!("exec-{index}.log")), vec![b'x'; 4]).unwrap();
        }
        // Make file 0 oldest and file 3 newest.
        let base = std::time::SystemTime::now();
        for index in 0..4 {
            let path = dir.join(format!("exec-{index}.log"));
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(base + Duration::from_secs(index))
                .unwrap();
        }
        let current = dir.join("exec-3.log");
        let status = std::process::Command::new("python3")
            .args([
                "-I",
                "-B",
                "-c",
                EXEC_LOG_PRUNE_SCRIPT,
                dir.to_str().unwrap(),
                current.to_str().unwrap(),
                "20",
                "8",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        // Total 16 bytes > 8 bytes: prune oldest until <= 8 (keep files 2, 3).
        assert!(!dir.join("exec-0.log").exists());
        assert!(!dir.join("exec-1.log").exists());
        assert!(dir.join("exec-2.log").exists());
        assert!(dir.join("exec-3.log").exists());

        // File-count bound with a huge byte allowance; current is newest.
        for index in 4..25 {
            std::fs::write(dir.join(format!("exec-{index}.log")), b"x").unwrap();
        }
        let current = dir.join("exec-24.log");
        let status = std::process::Command::new("python3")
            .args([
                "-I",
                "-B",
                "-c",
                EXEC_LOG_PRUNE_SCRIPT,
                dir.to_str().unwrap(),
                current.to_str().unwrap(),
                &MAX_EXEC_LOG_FILES.to_string(),
                &MAX_EXEC_LOG_BYTES.to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let remaining = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
            .count();
        assert_eq!(remaining, MAX_EXEC_LOG_FILES);
        assert!(current.exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn admission_policy_label_check_fails_closed() {
        let labels = BTreeMap::from([(
            LABEL_ADMISSION_POLICY.to_owned(),
            ADMISSION_POLICY_ENFORCED.to_owned(),
        )]);
        assert!(check_admission_policy_label("sandbox-workloads", Some(&labels)).is_ok());

        let missing = BTreeMap::from([("other".to_owned(), "x".to_owned())]);
        let error = check_admission_policy_label("sandbox-workloads", Some(&missing)).unwrap_err();
        assert!(
            error.to_string().contains("missing required label"),
            "{error}"
        );

        let wrong = BTreeMap::from([(LABEL_ADMISSION_POLICY.to_owned(), "disabled".to_owned())]);
        let error = check_admission_policy_label("sandbox-workloads", Some(&wrong)).unwrap_err();
        assert!(
            error.to_string().contains("expected \"enforced\""),
            "{error}"
        );

        assert!(check_admission_policy_label("sandbox-workloads", None).is_err());
    }

    #[tokio::test]
    async fn drain_capture_tasks_collects_late_frames_and_partial_output() {
        use tokio::io::AsyncWriteExt as _;

        let (mut stdout_writer, stdout_reader) = tokio::io::duplex(64);
        let (mut stderr_writer, stderr_reader) = tokio::io::duplex(64);
        let stdout_capture = Arc::new(StdMutex::new(CaptureBuffer::default()));
        let stderr_capture = Arc::new(StdMutex::new(CaptureBuffer::default()));
        let stdout_task =
            tokio::spawn(read_capped(stdout_reader, 100, Arc::clone(&stdout_capture)));
        let stderr_task =
            tokio::spawn(read_capped(stderr_reader, 100, Arc::clone(&stderr_capture)));
        let writer_task = tokio::spawn(async move {
            stdout_writer.write_all(b"early").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stdout_writer.write_all(b"-late").await.unwrap();
            stdout_writer.shutdown().await.unwrap();
        });
        stderr_writer.write_all(b"err").await.unwrap();
        stderr_writer.shutdown().await.unwrap();
        drain_capture_tasks(stdout_task, stderr_task, Duration::from_secs(1)).await;
        writer_task.await.unwrap();
        assert_eq!(snapshot_capture(&stdout_capture).0, b"early-late");
        assert_eq!(snapshot_capture(&stderr_capture).0, b"err");

        // A stream that stays open is bounded by the grace timeout but keeps
        // the bytes already captured.
        let (mut writer, reader) = tokio::io::duplex(64);
        let capture = Arc::new(StdMutex::new(CaptureBuffer::default()));
        let task = tokio::spawn(read_capped(reader, 100, Arc::clone(&capture)));
        writer.write_all(b"partial").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let idle = tokio::spawn(std::future::pending::<()>());
        let started = std::time::Instant::now();
        drain_capture_tasks(task, idle, Duration::from_millis(50)).await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(snapshot_capture(&capture).0, b"partial");
        drop(writer);
    }

    #[test]
    fn helper_script_runs_upload_download_and_rejects_escapes() {
        // Validate the embedded Python helper against a temp workspace when
        // python3 is available locally.
        let python = std::process::Command::new("python3")
            .arg("--version")
            .output();
        if python.is_err() {
            return;
        }
        let root = std::env::temp_dir().join(format!("sandbox-mcp-files-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        let run = |mode: &str, path: &str, limit: &str, input: &[u8]| {
            use std::io::Write as _;
            let mut child = std::process::Command::new("python3")
                .args([
                    "-I",
                    "-B",
                    "-c",
                    FILE_HELPER_SCRIPT,
                    mode,
                    root.to_str().unwrap(),
                    path,
                    limit,
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.as_mut().unwrap().write_all(input).unwrap();
            child.wait_with_output().unwrap()
        };

        let uploaded = run("upload", "dir/sub/file.txt", "1048576", b"hello world");
        assert_eq!(uploaded.status.code(), Some(0), "{uploaded:?}");
        assert_eq!(
            std::fs::read(root.join("dir/sub/file.txt")).unwrap(),
            b"hello world"
        );

        let downloaded = run("download", "dir/sub/file.txt", "1048576", b"");
        assert_eq!(downloaded.status.code(), Some(0));
        assert_eq!(downloaded.stdout, b"hello world");

        let too_large = run("upload", "big.bin", "4", b"12345");
        assert_eq!(too_large.status.code(), Some(27));

        let traversal = run("upload", "../escape.txt", "100", b"x");
        assert_eq!(traversal.status.code(), Some(22));

        std::os::unix::fs::symlink("/etc/passwd", root.join("link")).unwrap();
        let symlink_read = run("download", "link", "100", b"");
        assert_eq!(symlink_read.status.code(), Some(20));

        let symlink_write = run("upload", "link", "100", b"x");
        assert_eq!(symlink_write.status.code(), Some(20));

        std::os::unix::fs::symlink("/tmp", root.join("dirlink")).unwrap();
        let symlink_dir = run("upload", "dirlink/x", "100", b"x");
        assert_eq!(symlink_dir.status.code(), Some(20));

        let missing = run("download", "missing.txt", "100", b"");
        assert_eq!(missing.status.code(), Some(2));

        let directory = run("download", "dir", "100", b"");
        assert_eq!(directory.status.code(), Some(21));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exit_code_extraction_handles_success_failure_and_missing() {
        let status = Status {
            status: Some("Success".into()),
            ..Default::default()
        };
        assert_eq!(exit_code_from_status(&status), Some(0));

        let status = Status {
            status: Some("Failure".into()),
            reason: Some("NonZeroExitCode".into()),
            ..Default::default()
        };
        assert_eq!(exit_code_from_status(&status), Some(1));

        let status = Status {
            status: Some("Failure".into()),
            details: Some(
                k8s_openapi::apimachinery::pkg::apis::meta::v1::StatusDetails {
                    causes: Some(vec![
                        k8s_openapi::apimachinery::pkg::apis::meta::v1::StatusCause {
                            reason: Some("ExitCode".into()),
                            message: Some("42".into()),
                            field: None,
                        },
                    ]),
                    ..Default::default()
                },
            ),
            ..Default::default()
        };
        assert_eq!(exit_code_from_status(&status), Some(42));
    }

    #[tokio::test]
    async fn pod_name_rejects_invalid_ids_and_accepts_generated_ids() {
        assert_eq!(
            KubernetesGvisorBackend::pod_name("sbx-0123456789ab").unwrap(),
            "sandbox-sbx-0123456789ab"
        );
        assert!(KubernetesGvisorBackend::pod_name("BAD_ID").is_err());
        assert!(KubernetesGvisorBackend::pod_name("").is_err());
        assert!(KubernetesGvisorBackend::pod_name(&"a".repeat(41)).is_err());
    }

    #[test]
    fn preview_is_bounded_and_single_line() {
        let text = "line1\nline2\t\u{0007}".repeat(100);
        let preview = bounded_preview(&text, 40);
        assert!(preview.chars().count() <= 41);
        assert!(!preview.contains('\n'));
        assert!(!preview.contains('\t'));
    }

    #[test]
    fn exec_request_shape_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<KubernetesGvisorBackend>();
        let _ = ExecRequest {
            command: "echo hi".into(),
            cwd: "/workspace".into(),
            timeout_secs: 10,
            capture_limit_bytes: 1024,
            env: BTreeMap::new(),
            full_log_path: Some(".airlock/exec/test.log".into()),
        };
        let _ = encode_base64(b"abc");
    }
}
