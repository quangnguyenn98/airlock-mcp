# Backends

The MCP tool contract is backend-agnostic. The manager in `src/manager.rs`
handles lifecycle, TTLs, limits, logging, and metrics; a backend implements
the `SandboxBackend` trait in `src/backend/mod.rs`.

## Trait

```rust
#[async_trait]
pub trait SandboxBackend: Send + Sync {
    async fn create(&self, request: CreateRequest) -> Result<CreateResult, BackendError>;
    async fn status(&self, sandbox_id: &str) -> Result<BackendStatus, BackendError>;
    async fn exec(&self, sandbox_id: &str, request: ExecRequest) -> Result<ExecResult, BackendError>;
    async fn upload(&self, sandbox_id: &str, path: &str, data: &[u8], max_bytes: usize) -> Result<(), BackendError>;
    async fn download(&self, sandbox_id: &str, path: &str, max_bytes: usize) -> Result<Vec<u8>, BackendError>;
    async fn download_range(&self, sandbox_id: &str, path: &str, offset: u64, length: Option<u64>, max_bytes: usize) -> Result<DownloadRange, BackendError>;
    async fn start_job(&self, sandbox_id: &str, request: BackgroundRequest) -> Result<BackgroundStart, BackendError>;
    async fn list_jobs(&self, sandbox_id: &str) -> Result<Vec<JobInfo>, BackendError>;
    async fn kill_job(&self, sandbox_id: &str, job_id: &str) -> Result<KillJobResult, BackendError>;
    async fn list_dir(&self, sandbox_id: &str, path: Option<&str>, long: bool) -> Result<DirectoryListing, BackendError>;
    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError>;
    async fn list_existing(&self) -> Result<Vec<ExistingSandbox>, BackendError>;
    async fn delete_existing(&self, sandbox: &ExistingSandbox) -> Result<bool, BackendError>;
    async fn cleanup_orphans(&self, active_sandbox_ids: &[String]) -> Result<Vec<String>, BackendError>;
}
```

Contract notes:

- `create` creates the sandbox and waits until it is ready to exec. On failure
  it must clean up partial resources.
- `exec` runs `bash -lc <command>` in a fresh shell with the validated absolute
  `cwd`, applies optional per-call `env` (already validated by the manager;
  reserved `HOME`/`TMPDIR`/`PATH` never reach the backend), enforces the timeout
  (including killing processes), captures stdout/stderr up to
  `capture_limit_bytes` per stream (continuing to drain so the remote process
  is never blocked), and reports the exit code, timeout flag, and truncation
  flags. The manager then applies the combined 256 KiB output limit and
  truncation marker. When `full_log_path` is set, the backend persists the full
  combined stdout+stderr inside the sandbox at that workspace-relative path;
  the manager only exposes it as `log_path` when output was truncated.
  Remembered `cwd` is manager state
  (per sandbox, reset on destroy/re-adopt), not backend state.
- `upload`/`download` enforce the workspace boundary and `max_bytes`, reject
  symlink/traversal escapes, and treat the path as relative to `/workspace`.
- `download_range` returns a byte slice (up to `max_bytes`) plus the total file
  size so the manager can allow slices of files larger than the per-call cap
  while keeping the full-download total-size cap and `OUT_OF_RANGE` checks.
- `start_job`/`list_jobs`/`kill_job` persist job metadata under
  `/workspace/.airlock/jobs/`, report `running`/`exited` status and exit code,
  and terminate the job process group with TERM then KILL. The manager enforces
  the concurrent running-job cap (`SANDBOX_MCP_MAX_JOBS`) and returns
  `JOB_NOT_FOUND` for missing jobs. Jobs do not extend idle TTL and die with
  the sandbox.
- `list_dir` lists a workspace-relative directory without following symlinks,
  returning at most 1000 entries plus a `truncated` flag; `long` adds size,
  mode, and mtime.
- `create` receives the immutable `network: NetworkMode` (`public` or `none`)
  and must carry it on the resource (the Kubernetes backend records it in the
  `sandbox-mcp.io/network` label).
- `destroy` is idempotent and immediate: deleting a missing sandbox succeeds
  with `false`. It must not wait for running commands.
- `list_existing` returns managed resources for startup re-adoption, including
  original `sandbox_id`, user label, network mode, creation time, phase, and
  whether the resource is terminating. Malformed resources may carry `None`
  for `sandbox_id`/`created_at` so the manager can delete them as orphans with
  `delete_existing`. `delete_existing` deletes by the backend's own identity
  (pod name in Kubernetes).
- `cleanup_orphans` removes managed sandboxes whose ids are not in
  `active_sandbox_ids` (crash recovery). It is called periodically and on
  startup, and must not delete any active or adopted sandbox.
- Errors are typed (`NotFound`, `NotRunning`, `FileNotFound`, `PathEscape`,
  `FileTooLarge`, `Timeout`, `Invalid`, `Kubernetes`, `Internal`); the manager
  maps them to stable structured tool error codes and clears the dead sandbox's
  entry from the active map.

## Kubernetes gVisor backend (v1)

`KubernetesGvisorBackend` in `src/backend/kubernetes.rs`:

- Creates one Pod per sandbox in the configured namespace with a deterministic
  name `sandbox-<sandbox_id>` and labels:
  `app.kubernetes.io/name=sandbox-mcp-sandbox`,
  `app.kubernetes.io/managed-by=sandbox-mcp`, `sandbox-mcp.io/sandbox-id=<id>`,
  and `sandbox-mcp.io/network=public|none`. The optional user label is stored
  as the annotation `sandbox-mcp.io/user-label`.
- Pod spec invariants (asserted by unit tests and enforced fail-closed by the
  ValidatingAdmissionPolicy in `deploy/kustomize`):
  - `runtimeClassName: gvisor`, `restartPolicy: Never`,
    `activeDeadlineSeconds` = max lifetime (≤ 14400),
    `automountServiceAccountToken: false`, `enableServiceLinks: false`,
    `terminationGracePeriodSeconds: 1`, `priorityClassName` from config.
  - Single container named `sandbox`, image from config, command
    `sleep infinity`, env `HOME=/workspace`, `TMPDIR=/tmp`,
    `DEBIAN_FRONTEND=noninteractive`, `LANG=C.UTF-8`.
  - Root inside gVisor (`runAsUser: 0`), writable ephemeral rootfs,
    `allowPrivilegeEscalation: false`, `privileged: false`, seccomp
    `RuntimeDefault`, capabilities drop `ALL` plus the minimal package-manager
    allowlist (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `SETFCAP`,
    `SETGID`, `SETUID`).
  - Resource requests 100m / 128Mi and limits 2 CPU / 2Gi, ephemeral-storage
    6Gi, `/workspace` emptyDir 4Gi, `/tmp` emptyDir 1Gi.
  - No service account token, PVC, hostPath, Secret, ConfigMap, or host
    namespaces.
- Waits for the Pod to be `Running` with the container ready (create timeout,
  default 90 s), polling every 500 ms, and deletes the Pod on failure/timeout.
- Exec uses `kube::Api::exec` with `AttachParams`: stdin/stdout/stderr streams,
  status object parsing for the exit code. Optional per-call env vars are
  passed via `env NAME=VALUE ... bash -lc <wrapper>`. Commands run through a
  bash wrapper that re-validates `cwd` under `/workspace` with `realpath`,
  wraps the command in `timeout --kill-after=5s --signal=TERM <timeout>s bash
  -lc <command>`, and tees combined stdout+stderr into
  `/workspace/.airlock/exec/<exec_id>.log` so truncation preserves full output.
  The host side waits up to timeout + 10 s, then drops the attach stream. Exit
  code 124 (or 137 after the timeout elapses) is reported as `timed_out`.
- Upload/download/list execute an embedded Python 3 helper inside the container
  (`python3 -I -B -c ...`). The helper walks path components from `/workspace`
  with `O_NOFOLLOW` + `dir_fd`, creates parent directories mode 0700, writes
  files mode 0600, rejects symlinks/directories/non-regular files, and enforces
  the configured per-file size limit. Download slicing stats then seeks/reads
  only the requested range. Directory listing opens the target directory with
  `O_NOFOLLOW`, stats entries without following symlinks, and returns JSON with
  up to 1000 entries. This avoids shell-quoting issues and symlink escapes.
- Background jobs run a separate embedded Python helper that launches a
  detached session leader (`start_new_session=True`) supervising
  `bash -lc <command>` (optionally under GNU `timeout` when the caller supplied
  a timeout), writes JSON metadata under `/workspace/.airlock/jobs/<job_id>.json`,
  captures output to `/workspace/.airlock/jobs/<job_id>.log`, and records exit
  status in a sidecar file. Listing derives `running`/`exited` from the exit
  sidecar and process liveness; killing sends TERM then KILL to the process
  group (`os.killpg`) and is idempotent.
- `destroy` deletes the deterministic Pod with grace period 0. `status` gets
  the Pod and maps 404 to `exists: false`. `cleanup_orphans` lists Pods labeled
  `app.kubernetes.io/managed-by=sandbox-mcp` and deletes any not matching an
  active sandbox id, skipping already-terminating Pods. `list_existing` lists the same
  labeled Pods and parses the sandbox id, user-label annotation, network label
  (missing/invalid defaults to `public`), creation timestamp, phase, and
  deletion timestamp for startup re-adoption; `delete_existing` deletes by Pod
  name so malformed labeled Pods can be removed as orphans.
- RBAC needs only `pods` get/list/watch/create/delete, `pods/exec`
  create/get, and `pods/log` get in the sandbox namespace.

## Manager concurrency model

The manager owns a bounded map of active sandboxes keyed by `sandbox_id`
(`SANDBOX_MCP_MAX_SANDBOXES`, default 1, range 1..=16). Each entry keeps its
own label, immutable network mode, adopted flag, creation/idle/max-lifetime
timers, remembered cwd, `last_exec`, background-job serialization, in-flight
guard, and cancellation token. Global create/reset transitions and orphan
cleanup hold the manager lock across backend calls so capacity checks,
re-adoption, and orphan deletion cannot race with concurrent creates.

- With `max_sandboxes=1`, `create` returns the existing active sandbox and
  preserves `NETWORK_MISMATCH` behavior.
- With `max_sandboxes>1`, `create` always creates a new sandbox up to capacity
  and returns `SANDBOX_LIMIT` when full. Tools with optional `sandbox_id`
  return `AMBIGUOUS_SANDBOX` when multiple sandboxes are active and the id is
  omitted; `sandbox_list` enumerates active sandboxes without mutating state.
- Startup re-adoption calls `list_existing` and adopts the newest
  Pending/Running non-terminating pods up to `max_sandboxes`, preserving each
  id/label/network and anchoring each hard lifetime to its pod creation time.
  `cleanup_orphans` receives every active id so none of them can be deleted.

## Fake backend (tests and local development)

`FakeBackend` in `src/backend/fake.rs` keeps sandboxes/files/jobs in memory and
returns scripted exec results (`push_exec_result`), records calls and network
modes for assertions, simulates re-adoptable existing pods and list failures,
simulates orphans, and stores simulated background job metadata and logs in its
in-memory file map (`finish_job` lets tests mark a job exited).
It provides **no isolation whatsoever**; it exists so `cargo test` passes
without a cluster and so `--backend fake` can be used for local UI/MCP wiring.
Never use it with untrusted input.

## Future backends

The interface intentionally avoids Kubernetes types so other isolation
mechanisms can be added without changing the MCP tool contract or schemas.

A future **off-host microVM backend** — for example a `fastvm` backlog item
using Cloud Hypervisor/KVM on an x86_64 host for Firecracker/Kata-class
isolation — could implement `SandboxBackend` over a mutually authenticated
REST API:

- `create` → start a microVM from a pinned rootfs/kernel, wait for readiness.
- `exec` → stream a command over the agent protocol with timeout/kill.
- `upload`/`download` → bounded file RPCs with workspace path validation.
- `destroy`/`cleanup_orphans` → stop/delete VMs by id, list stale VMs.

Such a `fastvm` backend is future work and is not part of v1; no code or
assets for it are included in this repository. It would be selected with `--backend` (or a future config value)
and documented here with its own threat model (host networking, VM image
distribution, metadata service exposure, and operator trust).

## Adding a backend

1. Implement `SandboxBackend` in `src/backend/<name>.rs`.
2. Map errors to `BackendError` variants so the manager can produce structured
   tool errors and clear dead sandbox entries.
3. Add a `BackendKind` value in `src/config.rs` and wire construction in
   `src/main.rs`.
4. Add unit tests using deterministic mocks; keep cluster-dependent portions
   thin. Document the backend's isolation guarantees and limitations here and
   in `docs/threat-model.md`.
