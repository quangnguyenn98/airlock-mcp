# airlock-mcp

An MCP airlock that gives AI agents on-demand, isolated code-execution
sandboxes on Kubernetes using [gVisor](https://gvisor.dev/).

The project ships `sandbox-mcp`, a small Rust service in your cluster. It creates ephemeral
`RuntimeClass: gvisor` Pods in a dedicated namespace, exposes a small MCP tool
surface (`create`, `exec`, `upload`, `download`, `status`, `list`, `extend`,
`reset`, `destroy`, `ls`, `jobs`, `kill`), and enforces lifecycle, resource,
network, and file-transfer limits. By default one sandbox is active at a time;
`SANDBOX_MCP_MAX_SANDBOXES` (1..=16) enables concurrent sandboxes with
per-sandbox lifecycle state and `sandbox_list` to enumerate them. Each sandbox
has an immutable network mode: `public`
(default; DNS plus public internet with private/metadata ranges blocked) or
`none` (no egress at all, including DNS). `sandbox_reset` starts a fresh empty
sandbox with the same label/network, `sandbox_extend` explicitly extends the
idle TTL, and surviving sandboxes are re-adopted after a server restart.
`sandbox_exec` supports per-call environment variables, remembered working
directories, detached background jobs, and full-output logs retained only when
output is truncated (bounded to the newest 20 logs / 32 MiB);
`sandbox_download` supports byte-range slicing; `sandbox_ls` lists workspace
directories. v0.7.0 adds optional multi-token identities with per-token
rate limiting while keeping the legacy single-token configuration unchanged.
Sandbox Pods
never mount the caller's workspace or credentials; files move only through
explicit bounded upload/download tools.

It is a standalone open-source project (Apache-2.0). It is tested with
[ZeroClaw](https://github.com/zeroclaw) but is not affiliated with or endorsed
by any agent framework; any MCP Streamable HTTP client with bearer auth works.

## Status

Early development (`v0.7.2`). APIs, manifests, and limits may still change.

## Design at a glance

- **Backend-agnostic core**: a `SandboxBackend` trait with a Kubernetes gVisor
  backend in v1 and an in-memory fake backend for tests. Additional backends
  (for example an off-host microVM daemon) can be added without changing the
  MCP tool contract. See [docs/backends.md](docs/backends.md).
- **Ephemeral by default**: a bounded map of active sandboxes per server
  instance (`--max-sandboxes` / `SANDBOX_MCP_MAX_SANDBOXES`, default 1, range
  1..=16), per-sandbox idle TTL (default 30 min) and hard maximum lifetime
  (default 4 h), explicit `sandbox_destroy`, expiry-checked `sandbox_extend`,
  wipe-only `sandbox_reset`, `sandbox_list`, startup re-adoption of up to
  `max_sandboxes` surviving labeled pods, and background/orphan cleanup.
- **Per-sandbox network mode**: `network: "public"` (default) allows DNS and
  public internet while excluding private/metadata ranges; `network: "none"`
  blocks all ingress and egress including DNS. Immutable for the sandbox
  lifetime and enforced by the pod label `sandbox-mcp.io/network` plus
  NetworkPolicies.
- **No implicit trust**: sandbox Pods have no ServiceAccount token, no PVC, no
  host mounts, no privileged mode, no host ports, no env/secret references, no
  image pull secrets, no placement overrides, default DNS, no access to
  private networks or cloud metadata, and run with seccomp `RuntimeDefault`
  and dropped capabilities.
- **Explicit data boundary**: the sandbox starts empty; text/base64 files move
  only through size-limited `sandbox_upload` and `sandbox_download` (with
  optional byte-range slicing). Exec output truncation logs and background job
  records/logs stay inside the sandbox workspace.
- **Fail closed**: the sandbox namespace carries
  `sandbox-mcp.io/admission-policy: "enforced"`; a ValidatingAdmissionPolicy
  binding selects namespaces with that label (Deny + Audit) to enforce the
  sandbox Pod contract on CREATE and UPDATE, rejecting missing
  `runtimeClassName: gvisor`, host ports, env/secret references, image pull
  secrets, placement overrides, non-default DNS, and missing/invalid
  `sandbox-mcp.io/network` labels. The server verifies the namespace exists
  with that label at startup and fails closed before adopting sandboxes or
  serving otherwise. Plain `runc` is never accepted as a fallback. The policy
  enforces a defined subset of Pod fields (it does not explicitly constrain
  every field such as `hostUsers`, `shareProcessNamespace`, `hostAliases`,
  affinity/schedulingGates, or volumeMount paths); gVisor plus baseline PSA
  provide defense in depth.
- **Auth identities and rate limiting**: the legacy single bearer token is an
  implicit identity with id `default`; optional JSON multi-token config
  assigns per-client ids and per-token per-minute limits (global default
  disabled). Token comparisons are constant-time across all candidates, 401s
  stay generic, and 429s return `Retry-After` plus structured JSON. See
  [Authentication and tokens](#authentication-and-tokens) and
  [Rate limiting](#rate-limiting).
- **Observability**: structured JSON audit logs and Prometheus metrics,
  including auth outcomes and rate-limit counters labelled by `token_id`
  (never token values).
- **Rust stack**: `tokio`, `axum`, official `rmcp` MCP SDK, `kube`
  (`Api::exec`/`AttachParams`), `k8s-openapi`, `rustls` only.

## Architecture

```text
MCP client (for example an agent runtime)
  │  MCP Streamable HTTP: POST /mcp + Authorization: Bearer <token>
  ▼
sandbox-mcp Pod (namespace: sandbox-mcp, non-root, read-only rootfs)
  │  Kubernetes API, scoped Role in sandbox-workloads only:
  │  pods get/list/watch/create/delete, pods/exec create/get, pods/log get;
  │  ClusterRole grants get on its own namespace only (resourceNames)
  ▼
sandbox Pod (namespace: sandbox-workloads)
  - runtimeClassName: gvisor, restartPolicy: Never
  - root inside gVisor, writable ephemeral rootfs (apt/pip/npm work)
  - /workspace emptyDir 4Gi, /tmp emptyDir 1Gi, 2 CPU / 2Gi RAM limits
  - no ServiceAccount token, no PVC/hostPath/Secret, no privileged mode
  - label `sandbox-mcp.io/network: public|none`
  - NetworkPolicy: no ingress; `public` = DNS + public internet only,
    `none` = no egress at all including DNS
```

Requests to `/mcp` require a bearer token (constant-time comparison across
every configured token identity; the legacy single token is id `default`).
Authenticated `/mcp` requests may also be rate-limited per token when
configured; unauthenticated failures are throttled by a separate process-local
bucket (default 60/min). The
control namespace is labeled Pod Security `restricted`; the sandbox namespace
is `baseline` because sandboxes intentionally run as root *inside* gVisor,
with the stricter pod contract enforced by the admission policy.
Deploying to a different namespace requires updating the namespace label
`sandbox-mcp.io/admission-policy=enforced`, the binding's `namespaceSelector`
(which selects that label, not the namespace name), and the ClusterRole
`resourceNames` entry that grants `get` on the server's namespace.

## Quick start

### 1. Prerequisites

- Kubernetes 1.32+ (for `ValidatingAdmissionPolicy` v1 with `paramRef`
  `parameterNotFoundAction`) with the gVisor
  `runsc` runtime available on schedulable nodes. See
  [docs/talos-gvisor.md](docs/talos-gvisor.md) for a Talos Image Factory recipe.
- `kustomize` (v5+) and `kubectl`.
- Rust 1.100.1 (pinned in `rust-toolchain.toml`) for local development.

### 2. Run locally (fake backend, no cluster)

```sh
export SANDBOX_MCP_TOKEN="$(openssl rand -hex 32)"
cargo run -- --backend fake --listen 127.0.0.1:8080 --metrics-listen 127.0.0.1:9090
```

The fake backend has no isolation and is only for local development and tests.
Health check:

```sh
curl -s http://127.0.0.1:8080/readyz
```

### 3. Deploy to Kubernetes

```sh
kubectl apply -f deploy/kustomize/namespaces.yaml

kubectl -n sandbox-mcp create secret generic sandbox-mcp-token \
  --from-literal=token="$(openssl rand -hex 32)"
```

Copy `deploy/overlays/example`, replace the placeholder Kubernetes API CIDR
and image digests (see [deploy/kustomize/README.md](deploy/kustomize/README.md)),
label your MCP client Pods with `sandbox-mcp.io/client: "true"`, then:

```sh
kustomize build deploy/overlays/example | kubectl apply -f -
```

Verify:

```sh
kubectl -n sandbox-mcp rollout status deploy/sandbox-mcp
kubectl -n sandbox-mcp port-forward svc/sandbox-mcp 8080:8080
curl -s http://127.0.0.1:8080/healthz
```

### 4. Configure an MCP client

Point the client at `http://sandbox-mcp.sandbox-mcp.svc.cluster.local:8080/mcp`
(or `http://sandbox-mcp:8080/mcp` from the same namespace) and send
`Authorization: Bearer <token>`. The server implements MCP Streamable HTTP with
session support and accepts both SSE (`text/event-stream`) and plain JSON
responses; it negotiates protocol versions down to `2024-11-05`.

A generic ZeroClaw example with placeholders is in
[docs/zeroclaw.md](docs/zeroclaw.md) and
[examples/zeroclaw-config.toml](examples/zeroclaw-config.toml).

## Configuration reference

All flags have `SANDBOX_MCP_*` environment variable equivalents (shown in the
table). Secrets are never passed as flags; inline multi-token JSON is env-only
(`SANDBOX_MCP_TOKENS`), while a token file path may also use `--tokens-file`.

| Flag | Env var | Default | Notes |
|---|---|---|---|
| `--listen` | `SANDBOX_MCP_LISTEN` | `0.0.0.0:8080` | MCP + `/healthz` + `/readyz` |
| `--metrics-listen` | `SANDBOX_MCP_METRICS_LISTEN` | `0.0.0.0:9090` | Prometheus `/metrics` listener |
| `--backend` | `SANDBOX_MCP_BACKEND` | `kubernetes` | `kubernetes` or `fake` (no isolation) |
| `--token-env` | `SANDBOX_MCP_TOKEN_ENV` | `SANDBOX_MCP_TOKEN` | Name of env var holding the legacy single bearer token (implicit id `default`) |
| `--token-file` | `SANDBOX_MCP_TOKEN_FILE` | unset | File holding the legacy single token; mutually exclusive with the env var |
| — (env only) | `SANDBOX_MCP_TOKENS` | unset | Inline JSON array of multi-token identities; mutually exclusive with all single-token settings and `SANDBOX_MCP_TOKENS_FILE` |
| `--tokens-file` | `SANDBOX_MCP_TOKENS_FILE` | unset | Path to a multi-token JSON file; mutually exclusive with all single-token settings and `SANDBOX_MCP_TOKENS` |
| `--default-rate-limit-per-min` | `SANDBOX_MCP_DEFAULT_RATE_LIMIT_PER_MIN` | `0` | Default per-token limit in requests per minute (`0` disables); a token's `rate_limit_per_min` overrides it |
| `--auth-failure-rate-limit-per-min` | `SANDBOX_MCP_AUTH_FAILURE_RATE_LIMIT_PER_MIN` | `60` | Failed-authentication throttle in failed `/mcp` requests per minute (`0` disables); separate process-local bucket, returns 429 RATE_LIMITED when exceeded |
| `--sandbox-namespace` | `SANDBOX_MCP_SANDBOX_NAMESPACE` | `sandbox-workloads` | Namespace for sandbox Pods |
| `--sandbox-image` | `SANDBOX_MCP_SANDBOX_IMAGE` | `ghcr.io/quangnguyenn98/sandbox-image:0.1.0` | Pin by digest in production |
| `--sandbox-image-pull-policy` | `SANDBOX_MCP_SANDBOX_IMAGE_PULL_POLICY` | `IfNotPresent` | `Always`, `IfNotPresent`, or `Never` |
| `--sandbox-priority-class` | `SANDBOX_MCP_SANDBOX_PRIORITY_CLASS` | `sandbox-workloads-low` | Applied to sandbox Pods |
| `--allowed-hosts` | `SANDBOX_MCP_ALLOWED_HOSTS` | empty | Extra comma-separated `Host` headers accepted on `/mcp`; service DNS names are allowed by default |
| `--idle-ttl-secs` | `SANDBOX_MCP_IDLE_TTL_SECS` | `1800` | Idle destroy (30 min) |
| `--max-lifetime-secs` | `SANDBOX_MCP_MAX_LIFETIME_SECS` | `14400` | Hard max (4 h); also sets `activeDeadlineSeconds`; ceiling 14400 |
| `--cleanup-interval-secs` | `SANDBOX_MCP_CLEANUP_INTERVAL_SECS` | `30` | Background cleanup period |
| `--exec-default-timeout-secs` | `SANDBOX_MCP_EXEC_DEFAULT_TIMEOUT_SECS` | `120` | Default `sandbox_exec` timeout |
| `--exec-max-timeout-secs` | `SANDBOX_MCP_EXEC_MAX_TIMEOUT_SECS` | `600` | Max accepted timeout; ceiling 600 |
| `--max-output-bytes` | `SANDBOX_MCP_MAX_OUTPUT_BYTES` | `262144` | Combined stdout+stderr cap (256 KiB) |
| `--max-file-bytes` | `SANDBOX_MCP_MAX_FILE_BYTES` | `2097152` | Upload/download cap (default 2 MiB; up to 10 MiB) |
| `--max-jobs` | `SANDBOX_MCP_MAX_JOBS` | `8` | Concurrent tracked background jobs per sandbox (1..=64) |
| `--max-sandboxes` | `SANDBOX_MCP_MAX_SANDBOXES` | `1` | Maximum concurrently active sandboxes (1..=16); 1 keeps the single-slot create/reuse contract, >1 always creates new sandboxes up to capacity |
| `--max-request-bytes` | `SANDBOX_MCP_MAX_REQUEST_BYTES` | `8388608` | MCP HTTP request body cap (fits base64 upload) |
| `--create-timeout-secs` | `SANDBOX_MCP_CREATE_TIMEOUT_SECS` | `90` | Wait for sandbox Pod readiness |
| `--cpu-request` / `--cpu-limit` | `SANDBOX_MCP_CPU_REQUEST` / `SANDBOX_MCP_CPU_LIMIT` | `100m` / `2` | Sandbox container resources |
| `--memory-request` / `--memory-limit` | `SANDBOX_MCP_MEMORY_REQUEST` / `SANDBOX_MCP_MEMORY_LIMIT` | `128Mi` / `2Gi` | Sandbox container resources |
| `--workspace-size-limit` | `SANDBOX_MCP_WORKSPACE_SIZE_LIMIT` | `4Gi` | `/workspace` emptyDir |
| `--tmp-size-limit` | `SANDBOX_MCP_TMP_SIZE_LIMIT` | `1Gi` | `/tmp` emptyDir |
| `--ephemeral-storage-request` / `--ephemeral-storage-limit` | `SANDBOX_MCP_EPHEMERAL_STORAGE_REQUEST` / `SANDBOX_MCP_EPHEMERAL_STORAGE_LIMIT` | `6Gi` / `6Gi` | Covers rootfs + emptyDir volumes |

### Authentication and tokens

Token values must be 16–4096 ASCII characters with no whitespace or control
characters; 32 random bytes are recommended. Token values and `Authorization`
headers are never logged. Tokens are read once at startup: rotation requires
restarting the pod (or Deployment rollout). The server fails closed at startup
if configuration is missing, invalid, or ambiguous.

- **Legacy single token (unchanged default)**: configure exactly one of the
  env var named by `SANDBOX_MCP_TOKEN_ENV` (default `SANDBOX_MCP_TOKEN`) or
  `--token-file` / `SANDBOX_MCP_TOKEN_FILE`. It is an implicit identity with id
  `default` and no per-token rate-limit override.
- **Optional multi-token config**: configure exactly one of
  `SANDBOX_MCP_TOKENS` (inline JSON) or `SANDBOX_MCP_TOKENS_FILE` (path to a
  regular file, max 512 KiB). The JSON is an array of up to 64 objects:
  `[{"id":"zeroclaw","token":"<16..4096 chars>","rate_limit_per_min":60}]`.
  `id` must match `[a-z0-9][a-z0-9_-]{0,31}` and be unique; the id `default`
  is reserved and rejected in multi-token config. `token` uses the same
  validation as the single token. `rate_limit_per_min` is optional: omit it to
  use the global default, `0` to disable limiting for that token, or a value
  in `1..=1000000`. Unknown fields are rejected. Empty lists and duplicate ids
  fail startup.
- **Mutually exclusive modes**: using a legacy single-token setting together
  with a multi-token setting fails closed, as does setting both env and file
  forms within either mode.
- Authentication compares the presented token against every configured token
  digest in constant time (no early exit on match). `parse_bearer` trims
  surrounding optional whitespace (OWS) around the presented credential; token
  values themselves still cannot contain whitespace. Under the failed-auth
  throttle threshold, failure returns the same generic `401` with
  `WWW-Authenticate: Bearer realm="sandbox-mcp"` and an empty body, and never
  consumes per-token rate-limit tokens. Beyond the threshold the server returns
  `429` with the structured `RATE_LIMITED` JSON body and `Retry-After >= 1`
  instead of `401`, suppresses the per-request `auth_failed` warning, still
  increments `sandbox_mcp_auth_requests_total{token_id="unknown",outcome="failure"}`,
  and also increments `sandbox_mcp_rate_limited_total{token_id="unknown"}`.
  Token ids (never values) become the request identity used by audit logs and
  metrics.

### Rate limiting

Each token identity has an in-memory token bucket: capacity is the effective
per-minute limit (the burst), refilled continuously at `limit / 60` tokens per
second. The effective limit is the token's `rate_limit_per_min` when present,
otherwise `SANDBOX_MCP_DEFAULT_RATE_LIMIT_PER_MIN` (default `0` = disabled);
`0` disables limiting for that identity. State is per-process in memory and
resets on process restart; with the single-replica design, limits apply to the
running server instance only.

- Limiting counts every HTTP request to `/mcp` (authenticated `initialize`,
  notifications, SSE `GET`/`DELETE`, and every `tools/call`); `/healthz`,
  `/readyz`, and `/metrics` are exempt. Per-token limiting runs after
  successful auth; unauthenticated failures do not consume per-token buckets.
- Failed authentication has a dedicated process-local bucket
  (`SANDBOX_MCP_AUTH_FAILURE_RATE_LIMIT_PER_MIN`, default `60`, `0` disables)
  not tied to any token identity. Valid tokens are authenticated before this
  check and are unaffected by invalid-token floods.
- When limited, the server returns HTTP `429`, an integer
  `Retry-After: <seconds>` header (`>= 1`), `Content-Type: application/json`,
  and body
  `{"error":{"code":"RATE_LIMITED","message":"..."}}`. The MCP handler does not
  run for rejected requests; subsequent allowed requests proceed normally.

HTTP endpoints:

- `POST /mcp` (also `GET`/`DELETE` for MCP stream/session management): bearer
  auth required; Streamable HTTP transport; `401` on auth failure, `429` with
  `Retry-After` when rate-limited.
- `GET /healthz`: liveness, no auth, returns `200 {"status":"ok"}`.
- `GET /readyz`: readiness, no auth, returns `503` while shutting down. Startup
  re-adoption runs before listeners serve it; a failed initial list fails
  startup closed with a non-zero exit.
- `GET /metrics` on the metrics listener: Prometheus text format.

## MCP tool contract

The manager tracks active sandboxes in a map keyed by `sandbox_id`, bounded by
`--max-sandboxes` (`SANDBOX_MCP_MAX_SANDBOXES`, default 1, up to 16). All tools
except `sandbox_create` and `sandbox_list` accept an optional `sandbox_id`:

- When exactly one sandbox is active, an omitted `sandbox_id` operates on it.
  With `max_sandboxes=1`, this preserves the original single-slot contract
  exactly.
- When multiple sandboxes are active, omitting `sandbox_id` on a tool that
  selects a sandbox returns `AMBIGUOUS_SANDBOX` (the message includes the active
  count and active ids; use `sandbox_list` or pass an explicit `sandbox_id`).
- When `sandbox_id` is provided and not active, tools return their structured
  not-found behavior (`SANDBOX_NOT_FOUND` for exec/upload/download/ls/jobs/kill/
  extend/reset, `exists: false` for `sandbox_status`, and idempotent
  `existed: false, destroyed: false` for `sandbox_destroy`).
- When no sandbox is active, tools requiring one return `NO_ACTIVE_SANDBOX`
  (`sandbox_status` reports `exists: false` and `sandbox_destroy` is idempotent).

Tool-level failures are returned as MCP `isError: true` results whose text is
JSON: `{"error":{"code":"...","message":"..."}}`.

| Tool | Arguments | Behavior |
|---|---|---|
| `sandbox_create` | `label?` (string), `network?` (`"public"` \| `"none"`) | With default `max_sandboxes=1`, creates a sandbox if none is active or returns the active one (`created: false`): omitting `network` returns it unchanged, passing the same mode returns it, and a different explicit mode returns `NETWORK_MISMATCH`. With `max_sandboxes>1`, always creates a new sandbox (`created: true`, new `sandbox_id`) up to capacity with its own immutable `label`/`network` (`network` defaults to `public` per create); at capacity returns `SANDBOX_LIMIT` (no eviction or reuse). Returns `sandbox_id`, `created`, `label`, `network`, `created_at`, `idle_ttl_seconds`, `max_lifetime_seconds`, `idle_expires_at`, `max_lifetime_expires_at`, and resource `limits`; when `max_sandboxes > 1` it also includes an optional `hint` reminding the caller to pass `sandbox_id` on later calls (omitted when `max_sandboxes == 1`). |
| `sandbox_exec` | `sandbox_id?`, `command`, `cwd?`, `timeout?`, `env?`, `background?` | Runs `bash -lc <command>` in a fresh shell (filesystem persists). `cwd` defaults to the sandbox's remembered cwd (initially `/workspace`); relative paths resolve against it, absolute paths must stay under `/workspace`, and a successful exec with explicit `cwd` updates the remembered value. `env` adds per-call variables (max 64 vars / 32 KiB total; names match `[A-Za-z_][A-Za-z0-9_]*`; values cannot contain NUL; `HOME`, `TMPDIR`, and `PATH` are reserved and rejected with `INVALID_ARGUMENTS`). Output is capped at 256 KiB combined (stdout+stderr) with a truncation marker; the full combined output is retained at `/workspace/.airlock/exec/<exec_id>.log` only when output exceeds the cap and is returned as relative `log_path`, while small outputs leave no log file. Retained logs are bounded to the newest 20 files and at most 32 MiB total, pruning oldest first and never pruning the current truncated log. Default timeout 120 s, max 600 s; timed-out commands are killed (TERM at deadline, KILL after ~5 s) and classified via the wrapper's timeout sidecar marker, so a command that legitimately exits 124 is not `timed_out` and exit 137 is not inferred as a timeout. Returns `sandbox_id`, `exit_code`, `timed_out`, `duration_ms`, `stdout`, `stderr`, `truncated`, `stdout_bytes`, `stderr_bytes`, and `log_path` only when truncated. With `background: true`, starts a detached `bash -lc <command>` job (same `cwd`/`env`; omitted `timeout` runs until the sandbox is destroyed) and returns `sandbox_id`, `background: true`, `job_id`, `pid`, `log_path` (`/workspace/.airlock/jobs/<job_id>.log`), `command_preview`, `started_at`, and `timeout_seconds`. |
| `sandbox_upload` | `sandbox_id?`, `path`, `content`, `encoding?` | Writes a file under `/workspace`. `path` is relative to `/workspace`; absolute paths, `.`/`..`, empty components, symlink escapes, and non-regular targets are rejected. `encoding` is `text` (default) or `base64`. Default max 2 MiB per file (configurable up to 10 MiB); parent directories are created safely. Returns `sandbox_id`, `path`, `size_bytes`, `encoding`. |
| `sandbox_download` | `sandbox_id?`, `path`, `offset?`, `length?` | Reads a file under `/workspace` (same path limits and symlink rejection). `offset` defaults to 0; `length` is `1..=max_file_bytes` and defaults to reading up to `max_file_bytes` from `offset`. Slices up to the per-call cap are allowed even when the total file is larger; a full download with no `offset`/`length` keeps the `FILE_TOO_LARGE` total-file cap. Offset past the file returns `OUT_OF_RANGE`; offset equal to the file size returns an empty slice. Responses include `offset`, `length`, `total_bytes`, and `eof`. Text files return JSON: `sandbox_id`, `path`, `size_bytes`, `encoding: "text"`, `content`, `offset`, `length`, `total_bytes`, `eof`. Binary files return a metadata text block (`sandbox_id`, `path`, `size_bytes`, `encoding: "base64"`, `mime_type`, `resource_uri`, `offset`, `length`, `total_bytes`, `eof`) plus an MCP embedded resource blob (`type: "resource"`) carrying the returned slice so clients that materialize embedded resources can save it as an attachment without base64 entering the model context. The resource URI stays `sandbox://<sandbox_id>/<path>`. |
| `sandbox_status` | `sandbox_id?` | Read-only. Reports `exists`, pod `phase`, `message`, `label`, `network`, `adopted` (true when re-adopted after a server restart), `created_at`, `idle_seconds`, `idle_ttl_seconds`, idle/max expiry timestamps, `limits`, and `last_exec` (bounded command preview, exit code, duration, timeout, truncation, outcome; null after re-adoption until the next exec). Omit `sandbox_id` when one sandbox is active; with multiple active sandboxes it returns `AMBIGUOUS_SANDBOX`. If the Pod disappeared, reports `exists: false` and clears that active entry. |
| `sandbox_list` | none | Read-only snapshot of all active sandboxes sorted by `created_at` then `sandbox_id`; works with zero, one, or many and never extends idle TTL. Returns `count`, `max_sandboxes`, and `sandboxes` with `sandbox_id`, `label`, `network`, `adopted`, `created_at`, `idle_seconds`, `idle_ttl_seconds`, `idle_expires_at`, `max_lifetime_seconds`, `max_lifetime_expires_at`, `exists`, `phase`, `message`, and `last_exec` summary when present. |
| `sandbox_extend` | `sandbox_id?`, `ttl_secs?` | Explicitly extends the idle TTL and counts as activity without changing the hard max lifetime or workspace. `ttl_secs` defaults to `idle_ttl_seconds` and must be `1..=idle_ttl_seconds` (zero or larger returns `INVALID_ARGUMENTS`); rejected with `SANDBOX_EXPIRED` at/after the max lifetime. Sets `idle_expires_at = min(now + ttl_secs, max_lifetime_expires_at)` and returns `sandbox_id`, `ttl_seconds`, `idle_expires_at`, and `max_lifetime_expires_at`. |
| `sandbox_reset` | `sandbox_id?` | Destructive wipe-only reset: destroys the selected sandbox (explicit reset reason) and creates a fresh empty sandbox with the same `label` and `network`, returning a **new** `sandbox_id` and create-style output (`created: true`, including `network`, plus `hint` when `max_sandboxes > 1`). With multiple active sandboxes pass `sandbox_id` or it returns `AMBIGUOUS_SANDBOX`; other sandboxes are unaffected. `/workspace` is not restored or snapshotted (future work). Returns `NO_ACTIVE_SANDBOX` when no sandbox is active; destroy/create failures are structured errors. |
| `sandbox_destroy` | `sandbox_id?` | Deletes the selected sandbox Pod and all processes, background jobs, and files immediately; other active sandboxes are unaffected. With multiple active sandboxes omitting `sandbox_id` returns `AMBIGUOUS_SANDBOX`. Idempotent: returns `existed: false, destroyed: false` when nothing matches. |
| `sandbox_ls` | `sandbox_id?`, `path?`, `long?` | Lists a directory under `/workspace` (default workspace root). Paths are relative to `/workspace`; absolute paths, traversal, and symlink escapes are rejected. Returns up to 1000 entries with `name` and `type` (`file`, `dir`, `symlink`, `other`) plus `truncated`; `long: true` adds `size`, `mode`, and `mtime`. Recorded jobs live under `.airlock/jobs/` and exec truncation logs under `.airlock/exec/`. |
| `sandbox_jobs` | `sandbox_id?` | Lists persisted background jobs with `job_id`, `pid`, `status` (`running` or `exited`), `exit_code` when finished, `log_path`, bounded `command_preview`, `started_at`, and `timeout_seconds`. Polling counts as sandbox activity. |
| `sandbox_kill` | `sandbox_id?`, `job_id` | Terminates a background job's process group (TERM then KILL). Idempotent: an already-exited job returns a clean result with `killed: false`, and a missing job returns structured `JOB_NOT_FOUND`. |

Execution details:

- Commands run as root inside the gVisor sandbox container, with `HOME=/workspace`,
  `TMPDIR=/tmp`, `DEBIAN_FRONTEND=noninteractive`, and `LANG=C.UTF-8`. Per-call
  `env` variables apply only to that `bash -lc` invocation (or background job)
  and do not persist; `HOME`, `TMPDIR`, and `PATH` cannot be overridden.
- Remembered `cwd` lives in server memory per sandbox, defaults to `/workspace`,
  updates only after a successful exec that supplied an explicit `cwd`, and
  resets on destroy/expiry/restart re-adopt.
- Background jobs start detached via `bash -lc`, record metadata under
  `/workspace/.airlock/jobs/`, write output under the logged path, and are
  capped at `SANDBOX_MCP_MAX_JOBS` concurrent running jobs per sandbox
  (default 8; exceeding returns `JOB_LIMIT`). Background job logs are not
  separately size-bounded (they are bounded only by `max_jobs`, optional
  timeout, and sandbox lifetime/destroy; see `docs/threat-model.md` residual
  risks). Starting/output of background jobs
  does not extend idle TTL; polling `sandbox_jobs` and `sandbox_kill` do count
  as activity. Jobs die with the sandbox.
- Upload/download/list run a small Python helper inside the sandbox that walks
  components from `/workspace` using `O_NOFOLLOW` + directory file descriptors,
  so symlinks created by sandbox code cannot escape the workspace. Download
  slicing stats then reads only the requested byte range.
- State is tracked per sandbox: id, label, immutable network, adopted flag,
  creation/idle/max-lifetime timers, remembered cwd, `last_exec`, background-job
  serialization, in-flight guards, and a cancellation token. Idle TTL resets on
  tool activity for the selected sandbox; `sandbox_extend` resets it to the
  requested `ttl_secs` from now (capped by the hard max lifetime).
  In-flight operations prevent idle expiry but never extend the hard maximum
  lifetime. A background loop destroys expired sandboxes and deletes orphaned
  labeled Pods that do not match any active sandbox id.
- On startup, before `/readyz`, the manager lists managed pods in the sandbox
  namespace and re-adopts up to `max_sandboxes` newest non-terminating
  Pending/Running pods (newest first), preserving each `sandbox_id`, user
  label, and network mode. Each hard max lifetime stays anchored to its pod
  creation time; idle expiry resets to `now + idle_ttl`; remembered cwd resets
  and `last_exec` is null until the next exec on that sandbox. Older excess
  pods, expired pods, malformed labeled pods, and non-Pending/Running pods are
  deleted as orphans; terminating pods are ignored. Initial list failures retry
  with short backoff and then fail startup closed (non-zero exit). Adopted pods
  missing or carrying an invalid `sandbox-mcp.io/network` label default to
  `public`.
- Exec log retention is bounded: only truncated outputs retain
  `.airlock/exec/<exec_id>.log`, and the wrapper prunes to at most the newest
  20 `.airlock/exec/*.log` files and at most 32 MiB total, deleting oldest
  first and never deleting the current truncated log; pruning failures do not
  affect the command exit status or output. Small outputs leave no log file.
`sandbox_exec` timeout classification is deterministic: the wrapper watchdog
writes a sidecar marker only when it actually enforces the deadline (TERM at
deadline, then KILL after about 5 s), the server consults it only for ambiguous
exit 124 (no extra API roundtrip in the common case), a command that
legitimately exits 124 reports `timed_out: false`, exit 137 is never inferred
from duration, and host-side timeout reports `timed_out: true` with
`exit_code: null`. Exec output is drained from the attach streams with a
bounded grace period (up to 5 s) before dropping the attached process so
commands that print a lot and exit immediately do not lose queued frames.
- `sandbox_destroy` and `sandbox_reset` do not wait for long-running exec calls
  or background jobs; the Pod is deleted and exec streams are cancelled,
  killing all jobs and processes with it. Graceful shutdown does **not** delete
  active sandboxes: they are preserved for startup re-adoption (each Pod remains
  bounded by `activeDeadlineSeconds`; explicit destroy/reset still removes
  immediately).

Limits at a glance: up to `max_sandboxes` active sandboxes (default 1, max 16);
2 CPU / 2 GiB RAM per sandbox; 4 GiB `/workspace`,
1 GiB `/tmp`, ~6 GiB ephemeral-storage; exec 120 s default / 600 s max; output
256 KiB returned (full log inside sandbox only when truncated, bounded to
newest 20 logs / 32 MiB); files 2 MiB default
(configurable up to 10 MiB) per call; up to 8 concurrent background jobs per
sandbox; idle TTL 30 min (extendable per call up to the configured idle TTL);
max lifetime 4 h; network mode `public` (default) or `none`.

## Observability

Structured JSON logs go to stdout. Events include `sandbox_created`,
`admission_policy_verified`,
`sandbox_existing`, `sandbox_destroyed`, `sandbox_destroy_failed`,
`sandbox_exec`, `sandbox_exec_error`, `sandbox_upload`, `sandbox_download`,
`sandbox_expired`, `sandbox_extend`, `sandbox_orphans_cleaned`,
`sandbox_adopt_list`, `sandbox_adopted`, `sandbox_adopt_complete`,
`sandbox_adopt_*_deleted`, `sandbox_list`, `sandbox_limit_reached`,
`sandbox_exec_background`,
`sandbox_exec_background_error`, `sandbox_jobs`, `sandbox_kill`, `sandbox_ls`,
`auth_failed`, `auth_success`, `rate_limited`, `mcp_request`. Authentication,
rate-limit, and authenticated HTTP request audit events include `token_id`
(`default` for legacy single-token mode, configured id in multi-token mode;
`auth_failed` has no token id and the failure metric uses `token_id="unknown"`).
Per-request `auth_failed` warnings are suppressed once the failed-auth throttle
is exceeded (throttled failures still increment the failure and rate-limited
metrics).
The HTTP/auth layer logs `token_id` for every authenticated `/mcp` request;
tool-call events emitted inside the manager/backend layer do not currently
carry `token_id` and can be correlated by request time/path, so keep the
`mcp_request`/`auth_success` logs as the per-request identity audit record.
Exec logs record a bounded single-line command preview, exit
code, duration, timeout/truncation flags, output byte counts, and the log path
when truncated — never full command output or file contents. Upload/download
logs record path, size, encoding, and slice offsets/lengths. Job logs record
job id, pid, status, and bounded previews. Token values and `Authorization`
headers are never logged.

Prometheus metrics (on the metrics listener):

| Metric | Type | Labels |
|---|---|---|
| `sandbox_mcp_sandbox_create_total` | counter | `outcome` (`created`, `existing`, `failed`) |
| `sandbox_mcp_sandbox_destroy_total` | counter | `outcome` (`destroyed`, `absent`, `failed`) |
| `sandbox_mcp_active_sandboxes` | gauge | — |
| `sandbox_mcp_sandbox_idle_expires_timestamp_seconds` | gauge | `sandbox_id` (active sandboxes only) |
| `sandbox_mcp_sandbox_age_seconds` | gauge | `sandbox_id` (active sandboxes only) |
| `sandbox_mcp_exec_total` | counter | `outcome` (`success`, `timeout`, `error`) |
| `sandbox_mcp_exec_duration_seconds` | histogram | — |
| `sandbox_mcp_exec_output_bytes` | histogram | — |
| `sandbox_mcp_exec_truncated_total` | counter | — |
| `sandbox_mcp_cleanup_failures_total` | counter | `kind` (`idle_ttl`, `max_lifetime`, `destroy`, `reset`, `orphan`, `shutdown`) |
| `sandbox_mcp_file_transfer_total` | counter | `direction`, `outcome` |
| `sandbox_mcp_file_transfer_bytes_total` | counter | `direction` |
| `sandbox_mcp_auth_requests_total` | counter | `token_id`, `outcome` (`success`, `failure`); failures use `token_id="unknown"` |
| `sandbox_mcp_rate_limited_total` | counter | `token_id` (includes `unknown` for failed authentications throttled by the failed-auth bucket) |
| `sandbox_mcp_build_info` | gauge | — |

## Security caveats

gVisor provides strong syscall isolation but is **not** a full virtual-machine
boundary. Sandboxes intentionally run as root inside gVisor with a writable
ephemeral rootfs so package installation works. This project is designed for a
single-operator or trusted-control-plane deployment; it is not a hardened
multi-tenant sandbox service.

- The admission policy fails closed if `runtimeClassName: gvisor` is missing
  or if pod hardening fields are weakened (host ports, env/secret references,
  image pull secrets, placement overrides, non-default DNS); do not weaken it
  or deploy the server with RBAC that allows creating Pods outside the sandbox
  namespace. The policy enforces a defined subset of Pod fields and does not
  explicitly constrain every field (for example `hostUsers`,
  `shareProcessNamespace`, `hostAliases`, affinity/schedulingGates, or
  volumeMount paths); gVisor plus baseline/restricted PSA are defense in depth,
  while the server constructs only the intended pod shape. The server fails
  closed at startup unless the sandbox namespace carries
  `sandbox-mcp.io/admission-policy=enforced`.
- Sandboxes use network mode `public` by default: public internet egress is
  intentional (for package installs and downloads). Keep the private/metadata
  CIDR exclusions in the public NetworkPolicy, verify your CNI enforces
  NetworkPolicy for gVisor Pods, and use `network: "none"` (no egress at all,
  including DNS) for code that should not reach the network. Network mode is
  immutable for the sandbox lifetime; use `sandbox_reset` (fresh empty
  workspace) to change it.
- Bearer tokens are shared secrets between clients and `sandbox-mcp`; the
  legacy single token is implicit id `default`, and multi-token mode lets you
  give each client its own id and rate limit. Config is read once at startup,
  so rotate tokens by updating the Secret/env/config and restarting the
  Deployment. Anyone with a valid token can run commands in the sandbox, so
  restrict client pods with the NetworkPolicy label and keep tokens in
  Secrets. Rate limiting is in-memory per process and resets on restart; every
  HTTP request to `/mcp` counts, and the failed-auth throttle is a dedicated
  bucket that is not a substitute for NetworkPolicy or cluster-level DoS
  protection.
- Background job logs under `/workspace/.airlock/jobs/` are not size-bounded;
  they are limited only by `max_jobs`, optional job timeouts, and sandbox
  lifetime/destroy (and the sandbox `/workspace` emptyDir sizeLimit). A noisy
  job can consume workspace space until the sandbox is destroyed; do not treat
  job logs as a durable or bounded log store.
- The server is a single-replica design with in-memory sandbox state. Do not
  scale it to multiple replicas. On restart, up to `max_sandboxes` newest
  surviving managed pods are re-adopted and older excess pods are deleted;
  this assumes the configured sandbox namespace is dedicated to this server.
  Raise `SANDBOX_MCP_MAX_SANDBOXES` together with the sandbox Pod quota
  (`pods = max_sandboxes + 1` for terminating headroom) and aggregate
  CPU/memory/ephemeral-storage quota.
- Do not place secrets in a sandbox; treat all code and files inside it as
  untrusted. Per-call `env` values and background job logs/metadata stay inside
  the sandbox workspace and are not written to server logs, but they are
  visible to sandbox processes; do not pass secrets through `env`.

See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md)
for the full model and disclosure process.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
kustomize build deploy/kustomize > /tmp/sandbox-mcp.yaml
kustomize build deploy/overlays/example > /tmp/sandbox-mcp-overlay.yaml
yamllint -c .yamllint.yaml deploy .github
```

Unit tests use the fake backend and need no cluster. The integration test
`tests/zeroclaw_http_compat.rs` drives the real HTTP server with a
ZeroClaw-compatible client (initialize, SSE parsing, session header, tool
calls). The embedded Python file-transfer helper is exercised against a temp
directory when `python3` is available.

Cluster smoke scripts live in `tests/smoke/` and are **not** run by `cargo
test`; review and run them manually against a test cluster:

- `tests/smoke/isolation-egress.sh` creates a temporary sandbox-shaped Pod and
  checks that metadata, private ranges, the Kubernetes API, and ServiceAccount
  tokens are unreachable.
- `tests/smoke/mcp-flow.sh` exercises `/mcp` end-to-end with `curl` and
  `jq` against a running server.
- `tests/smoke/admission.sh` checks that the admission policy accepts a valid
  sandbox-shaped Pod (including scheduler binding and a metadata update) and
  rejects a Pod with each forbidden field, including missing/invalid
  `sandbox-mcp.io/network` labels.
- `tests/smoke/network.sh` creates `network: "none"` and `network: "public"`
  sandboxes through `/mcp` and verifies `none` blocks DNS/public egress while
  `public` allows it.
- `tests/smoke/re-adopt.sh` creates a sandbox, restarts the `sandbox-mcp`
  Deployment, re-initializes the MCP session, and verifies the same sandbox id
  is re-adopted and still usable.
- `tests/smoke/multi-sandbox.sh` runs against a server with
  `SANDBOX_MCP_MAX_SANDBOXES>=2` and verifies multiple sandbox ids,
  `sandbox_list`, `AMBIGUOUS_SANDBOX` for omitted ids, explicit-id exec, partial
  destroy, and `SANDBOX_LIMIT` at capacity.
- `tests/smoke/exec-robustness.sh` verifies immediate large-output drain,
  truncation log retention (small exec leaves no log file), natural exit 124
  and exit 137 classification, and wrapper-enforced timeout classification.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## Repository layout

```text
deploy/kustomize/       generic base manifests (Kustomize only for v1; namespaces, RuntimeClass, RBAC,
                        quota, LimitRange, admission policy, NetworkPolicies,
                        Deployment, Service, optional ServiceMonitor)
deploy/overlays/        example overlay with placeholders for digests/CIDRs
images/sandbox/         pinned multi-language sandbox image
images/sandbox-mcp/     multi-stage Rust build -> distroless image
src/                    MCP server, tool handlers, manager, backend trait + Kubernetes/fake backends
examples/               example MCP client configuration with placeholders
docs/                   threat model, Talos/gVisor setup, backend notes, ZeroClaw setup
tests/                  integration tests and cluster admission/isolation/egress smoke scripts
.github/workflows/      lint, test, audit, secret scan, build, sign, SBOM, publish
```

## License

Apache-2.0. See [LICENSE](LICENSE).
