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
    async fn destroy(&self, sandbox_id: &str) -> Result<bool, BackendError>;
    async fn cleanup_orphans(&self, active_sandbox_id: Option<&str>) -> Result<Vec<String>, BackendError>;
}
```

Contract notes:

- `create` creates the sandbox and waits until it is ready to exec. On failure
  it must clean up partial resources.
- `exec` runs `bash -lc <command>` in a fresh shell with the validated absolute
  `cwd`, enforces the timeout (including killing processes), captures
  stdout/stderr up to `capture_limit_bytes` per stream (continuing to drain so
  the remote process is never blocked), and reports the exit code, timeout
  flag, and truncation flags. The manager then applies the combined 256 KiB
  output limit and truncation marker.
- `upload`/`download` enforce the workspace boundary and `max_bytes`, reject
  symlink/traversal escapes, and treat the path as relative to `/workspace`.
- `destroy` is idempotent and immediate: deleting a missing sandbox succeeds
  with `false`. It must not wait for running commands.
- `cleanup_orphans` removes managed sandboxes other than `active_sandbox_id`
  (crash recovery). It is called periodically and on startup.
- Errors are typed (`NotFound`, `NotRunning`, `FileNotFound`, `PathEscape`,
  `FileTooLarge`, `Timeout`, `Invalid`, `Kubernetes`, `Internal`); the manager
  maps them to stable structured tool error codes and clears a dead slot.

## Kubernetes gVisor backend (v1)

`KubernetesGvisorBackend` in `src/backend/kubernetes.rs`:

- Creates one Pod per sandbox in the configured namespace with a deterministic
  name `sandbox-<sandbox_id>` and labels:
  `app.kubernetes.io/name=sandbox-mcp-sandbox`,
  `app.kubernetes.io/managed-by=sandbox-mcp`, `sandbox-mcp.io/sandbox-id=<id>`.
  The optional user label is stored as the annotation
  `sandbox-mcp.io/user-label`.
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
  status object parsing for the exit code. Commands run through a bash wrapper
  that re-validates `cwd` under `/workspace` with `realpath` and wraps the
  command in `timeout --kill-after=5s --signal=TERM <timeout>s bash -lc
  <command>`. The host side waits up to timeout + 10 s, then drops the attach
  stream. Exit code 124 (or 137 after the timeout elapses) is reported as
  `timed_out`.
- Upload/download execute an embedded Python 3 helper inside the container
  (`python3 -I -B -c ...`). The helper walks path components from `/workspace`
  with `O_NOFOLLOW` + `dir_fd`, creates parent directories mode 0700, writes
  files mode 0600, rejects symlinks/directories/non-regular files, and enforces
  the configured per-file size limit. This avoids shell-quoting issues and symlink escapes.
- `destroy` deletes the deterministic Pod with grace period 0. `status` gets
  the Pod and maps 404 to `exists: false`. `cleanup_orphans` lists Pods labeled
  `app.kubernetes.io/managed-by=sandbox-mcp` and deletes any not matching the
  active id, skipping already-terminating Pods.
- RBAC needs only `pods` get/list/watch/create/delete, `pods/exec`
  create/get, and `pods/log` get in the sandbox namespace.

## Fake backend (tests and local development)

`FakeBackend` in `src/backend/fake.rs` keeps sandboxes/files in memory and
returns scripted exec results (`push_exec_result`), records calls for
assertions, and simulates orphans. It provides **no isolation whatsoever**; it
exists so `cargo test` passes without a cluster and so `--backend fake` can be
used for local UI/MCP wiring. Never use it with untrusted input.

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
   tool errors and clear dead slots.
3. Add a `BackendKind` value in `src/config.rs` and wire construction in
   `src/main.rs`.
4. Add unit tests using deterministic mocks; keep cluster-dependent portions
   thin. Document the backend's isolation guarantees and limitations here and
   in `docs/threat-model.md`.
