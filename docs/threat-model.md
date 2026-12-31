# Threat model

This document describes what `sandbox-mcp` protects, what it explicitly does
not protect, and the assumptions a deployment must preserve. It is written for
the v1 Kubernetes gVisor backend.

## Assets

1. **Cluster and node control plane**: Kubernetes API credentials of the
   `sandbox-mcp` ServiceAccount, cluster secrets, and node filesystems.
2. **Caller state**: the MCP client's Pod, filesystem/PVC, configuration, API
   keys, and other credentials.
3. **Other workloads and private networks**: cluster Services, Pod IPs, private
   LAN/VPC ranges, and cloud instance metadata (for example
   `169.254.169.254`).
4. **`sandbox-mcp` bearer token(s) and audit trail**: the single or
   multi-token bearer identities guarding `/mcp`, per-token rate limits, and
   structured logs/metrics.
5. **Cluster availability**: CPU, memory, disk, and scheduling capacity.

## Actors and trust boundaries

- **Untrusted code and data**: anything executed by `sandbox_exec` or fetched
  from the internet/uploaded into the sandbox. Prompt injection can cause the
  model to run arbitrary commands and try to read credentials or reach internal
  services. Treat the sandbox contents as attacker-controlled.
- **MCP client**: trusted to hold a configured bearer token and call the tool surface.
  NetworkPolicy limits `/mcp` ingress to pods labeled
  `sandbox-mcp.io/client: "true"` (plus metrics scraping from the monitoring
  namespace).
- **`sandbox-mcp` server**: trusted control plane. It holds a scoped
  ServiceAccount that can only manage Pods/exec/logs in the sandbox namespace,
  plus a ClusterRole limited to `get` on its own sandbox namespace
  (`resourceNames`) for the startup admission-policy guard.
- **Kubernetes API and admission**: trusted. The ValidatingAdmissionPolicy
  binding selects namespaces labeled `sandbox-mcp.io/admission-policy=enforced`
  and enforces the defined sandbox Pod contract subset fail-closed; the server
  verifies that namespace label at startup and fails closed before serving or
  adopting sandboxes if it is missing or wrong.
- **gVisor (`runsc`)**: the isolation boundary between sandbox syscalls and the
  host kernel. It is a user-space kernel, not a hardware virtual machine.

```text
untrusted code ──syscalls──▶ gVisor runsc ──► host kernel
       │                          │
       │ no creds/PVC/host mount  │ no private network egress
       ▼                          ▼
  sandbox Pod                Kubernetes API (only sandbox-mcp SA,
  (namespace sandbox-workloads)  scoped to sandbox-workloads)
```

## What is enforced

### Pod contract (server + admission policy)

Every Pod in a namespace selected by the admission policy binding
(`sandbox-mcp.io/admission-policy=enforced`) must satisfy the following
enforced subset (`deploy/kustomize/admission-policy.yaml`, fail closed with
`validationActions: [Deny, Audit]`):

- `runtimeClassName: gvisor` (handler `runsc`); missing or `runc` is denied.
- `restartPolicy: Never`, `activeDeadlineSeconds` set and ≤ 14400,
  `terminationGracePeriodSeconds` ≤ 5, `enableServiceLinks: false`.
- `automountServiceAccountToken: false`; only the `default` ServiceAccount name
  is allowed.
- No host namespaces (`hostNetwork`, `hostPID`, `hostIPC` false/absent).
- No `hostPort` on any container port (absent or `0`).
- No `envFrom`, and every `env` entry uses a literal `value` (`valueFrom`
  Secret/ConfigMap/field references are denied).
- No `imagePullSecrets`.
- Default DNS only: `dnsPolicy` absent or `ClusterFirst`, and `dnsConfig`
  absent or empty.
- No placement overrides: `nodeName` must be absent on create and may only
  keep its already-assigned value on update (scheduler binding uses the
  `pods/binding` subresource, which the policy does not match);
  `nodeSelector` absent/empty except the base RuntimeClass's
  `kubernetes.io/os: linux` selector merged by admission; `tolerations`
  absent except the API server's default not-ready/unreachable tolerations
  (up to 300 s each).
- Exactly one container (no init/ephemeral containers), named `sandbox`, using
  the exact image configured in `sandbox-mcp-config`.
- Container `privileged: false`, `allowPrivilegeEscalation: false`,
  seccomp `RuntimeDefault`.
- Capabilities drop `ALL`, adding only the minimal package-manager allowlist
  (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `SETFCAP`, `SETGID`,
  `SETUID`). Dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`, `NET_RAW`,
  `SYS_PTRACE`, `SYS_CHROOT`, `MKNOD`, `NET_BIND_SERVICE`, `SETPCAP`) are
  denied.
- At most two volumes, all `emptyDir` — no hostPath, PVC, Secret, ConfigMap, or
  projected volumes.
- CPU, memory, and ephemeral-storage requests/limits are required; a
  `LimitRange` caps them at 2 CPU / 2 GiB / 6 GiB and a `ResourceQuota` limits
  the namespace to 2 Pods and aggregate caps.
- Required labels identify the sandbox and the managing server, and include
  `sandbox-mcp.io/network` with value `public` or `none` (missing or other
  values are denied).

The policy matches Pod `CREATE` and `UPDATE` so forbidden fields cannot be
added after creation; subresources such as `pods/binding`, `pods/status`, and
`pods/exec` are not matched. The API server's RuntimeClass and
DefaultTolerationSeconds mutating admission plugins run before validation, so
the policy allowlists only the base RuntimeClass nodeSelector and the default
tolerations they inject.

The policy does not explicitly constrain every Pod field (for example
`hostUsers`, `shareProcessNamespace`, `hostAliases`, affinity/schedulingGates,
and volumeMount paths are not checked by the policy expressions). gVisor plus
baseline/restricted Pod Security admission are defense in depth, and the server
constructs only the intended Pod shape; do not treat the policy as a complete
Pod API allowlist.

Fail-closed coverage guard: the `sandbox-workloads` Namespace carries
`sandbox-mcp.io/admission-policy: "enforced"`; the binding's
`matchResources.namespaceSelector` selects that label (there is no hardcoded
namespace name in `matchConditions`). At startup `KubernetesGvisorBackend::new`
reads the configured namespace and verifies it exists with
`sandbox-mcp.io/admission-policy=enforced`; a missing namespace, missing or
wrong label, or API failure (for example Forbidden) exits non-zero before
adopting sandboxes or serving. Deploying to another namespace therefore
requires updating the namespace label, the binding selector, and the ClusterRole
`resourceNames` entry that grants `get` on the namespace.

The server constructs this spec in `src/backend/kubernetes.rs` and unit tests
assert every field. `HOME=/workspace` and `TMPDIR=/tmp`; `/workspace` is a 4 GiB
`emptyDir`, `/tmp` a 1 GiB `emptyDir`. The container rootfs is writable but
ephemeral (inside the sandbox Pod).

### Credentials and data boundary

- The sandbox Pod has no ServiceAccount token projected, no PVC, and no mounts
  from the caller or host.
- The sandbox starts empty. Files cross the boundary only through
  `sandbox_upload` / `sandbox_download`, limited to a configurable per-file bytes
  cap (default 2 MiB) with paths
  relative to `/workspace` (absolute paths, `.`/`..`, empty components,
  backslashes, control characters rejected). Inside the sandbox, a Python
  helper walks path components with `O_NOFOLLOW` and directory file descriptors
  so symlinks created by sandbox code cannot read or write outside `/workspace`.
- Command output returned to the model is capped at 256 KiB combined with a
  truncation marker. The full combined output is retained inside the sandbox
  at `/workspace/.airlock/exec/<exec_id>.log` only when the output exceeds the
  capture limit (small outputs leave no log file), and is returned only as a
  workspace-relative `log_path` the caller can bound-download. Retained exec
  logs are bounded to the newest 20 `.airlock/exec/*.log` files and at most
  32 MiB total (oldest pruned first, never pruning the current truncated log;
  pruning failures do not alter command status/output). Server logs contain
  bounded command previews and metadata, never full output or file contents.
- Per-call `env` for `sandbox_exec` is validated (max 64 vars / 32 KiB total,
  safe names, no NUL) and cannot override `HOME`, `TMPDIR`, or `PATH`. Values
  persist only for that invocation (or background job) and stay inside the
  sandbox. Remembered `cwd` is in-memory server state per sandbox and resets on
  destroy/expiry/re-adopt; every path is re-validated under `/workspace`.
- Background jobs write metadata and logs under `/workspace/.airlock/jobs/`
  inside the sandbox, are capped at `SANDBOX_MCP_MAX_JOBS` concurrent running
  jobs (default 8, max 64), support optional runtime timeouts, are killed with
  the Pod, and do not extend idle TTL. Background job log files are not
  separately size-bounded; they are limited only by `max_jobs`, optional
  timeouts, sandbox lifetime/destroy, and the `/workspace` emptyDir sizeLimit
  (see residual risks). Polling `sandbox_jobs` counts as tool
  activity; `sandbox_kill` terminates the job process group with TERM then KILL.
- `sandbox_ls` lists at most 1000 entries per call using `O_NOFOLLOW` directory
  descriptors, rejecting absolute paths, traversal, and symlink escapes.
  `sandbox_download` slicing bounds each call to `max_file_bytes` and rejects
  out-of-range offsets while keeping the total-file cap for full downloads.

### Network

- Sandbox Pods carry an immutable `sandbox-mcp.io/network` label chosen at
  create time via `sandbox_create.network` (`public` default, or `none`). The
  admission policy requires the label to be present and one of those two
  values. With `max_sandboxes=1`, a conflicting create against the active
  sandbox returns `NETWORK_MISMATCH`; with `max_sandboxes>1`, the requested
  mode applies to the new sandbox and remains immutable for its lifetime.
- `network: public` Sandbox Pods: **no ingress**; egress only DNS (CoreDNS in
  `kube-system`) and public IPv4 internet with `169.254.0.0/16`
  (metadata/link-local), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and
  `100.64.0.0/10` excluded. Public internet access is intentional (package
  installs, downloads).
- `network: none` Sandbox Pods: **no ingress and no egress at all, including
  DNS**. The `sandbox-workloads-none` NetworkPolicy selects
  `sandbox-mcp.io/network: none` with empty `ingress` and `egress` rules. Use
  this mode for untrusted code that should not reach the network.
- `sandbox-mcp`: ingress only on 8080 from pods labeled
  `sandbox-mcp.io/client: "true"` and on 9090 from the monitoring namespace;
  egress only DNS and the configured Kubernetes API endpoint.
- A bearer token is required on every `/mcp` request and compared in constant
  time over SHA-256 digests against every configured token without early exit
  on match. `parse_bearer` trims surrounding optional whitespace (OWS) around
  the presented credential; token values themselves cannot contain whitespace.
  Under the failed-auth throttle threshold, missing/invalid tokens get a
  generic `401`; beyond it, failed auth gets the structured `429` described
  below; token values and `Authorization` headers are never logged. The server
  fails closed on missing,
  invalid, duplicate, oversized, or mutually exclusive single/multi-token
  configuration. Legacy single-token config is the implicit identity `default`;
  multi-token JSON assigns validated unique ids (`default` reserved) and
  optional per-token rate limits. Token config is read once at startup, so
  rotation requires a restart. Audit logs and metrics carry `token_id`, never
  token values; HTTP/auth logs are the per-request identity record (tool-call
  manager logs do not carry `token_id`).
- Optional per-token token-bucket rate limiting counts every HTTP request to
  `/mcp` (initialize, notifications, SSE GET/DELETE, and every `tools/call`)
  and applies after successful auth; `/healthz`, `/readyz`, and `/metrics` are
  exempt and unauthenticated failures do not consume per-token tokens. Buckets
  are in process memory per replica with capacity equal to the per-minute limit
  and continuous refill at `limit / 60` per second; state resets on restart.
  Limited requests return `429` with `Retry-After` (`>= 1` second) and
  structured JSON `RATE_LIMITED` before the MCP handler runs.
- Failed authentication has its own process-local bucket
  (`SANDBOX_MCP_AUTH_FAILURE_RATE_LIMIT_PER_MIN`, default 60, range 0..=1000000,
  0 disables) independent of every token identity. Authentication still runs in
  constant time first, so valid tokens are unaffected by invalid-token floods
  and use their own buckets. Failures beyond the threshold return `429` with
  `Retry-After >= 1` and the same `RATE_LIMITED` JSON body instead of `401`,
  suppress per-request `auth_failed` warnings to avoid log flooding, always
  increment `sandbox_mcp_auth_requests_total{token_id="unknown",outcome="failure"}`,
  and also increment `sandbox_mcp_rate_limited_total{token_id="unknown"}`.
  This bounds failure/auth log noise and bad-token request bursts but is not a
  global DoS defense (for example unauthenticated request floods are also
  handled at NetworkPolicy/ingress/cluster level).

### Lifecycle and resource bounds

- Active sandboxes are tracked in a map keyed by `sandbox_id` and bounded by
  `SANDBOX_MCP_MAX_SANDBOXES` (`--max-sandboxes`, default 1, range 1..=16).
  Each sandbox keeps independent id, label, immutable network, adopted flag,
  creation/idle/max-lifetime timers, remembered cwd, `last_exec`, background
  job serialization, in-flight guards, and cancellation state. With
  `max_sandboxes=1`, `sandbox_create` keeps the single-slot contract (returns
  the existing sandbox with `created=false`; omitted network returns it; a
  conflicting explicit network returns `NETWORK_MISMATCH`). With
  `max_sandboxes>1`, `sandbox_create` always creates a new sandbox up to
  capacity (`created=true`, new id) and returns `SANDBOX_LIMIT` at capacity
  without evicting or reusing a live sandbox.
- Selecting a sandbox: when exactly one sandbox is active, an omitted
  `sandbox_id` targets it. When multiple sandboxes are active, tools that
  accept `sandbox_id` return structured `AMBIGUOUS_SANDBOX` if it is omitted
  (the message includes the active count and active ids hint); an explicit id
  that is not active keeps existing not-found/idempotent behavior, and no
  active sandbox yields `NO_ACTIVE_SANDBOX` for operations that require one.
  `sandbox_list` is a read-only snapshot of all active sandboxes (`sandbox_id`,
  label, network, adopted, creation/idle/max-lifetime timestamps, pod
  existence/phase, and `last_exec`) sorted deterministically by creation time
  and id; it never extends idle TTL. When `max_sandboxes > 1`,
  `sandbox_create` and `sandbox_reset` include an additive optional `hint`
  reminding the caller to pass `sandbox_id` on subsequent calls (omitted when
  `max_sandboxes == 1`).
- Idle TTL (default 30 min) and hard maximum lifetime (default 4 h), with a
  background loop plus a check before every operation. In-flight operations
  pause idle expiry but not the max lifetime. `sandbox_extend` explicitly sets
  the idle deadline to `min(now + ttl_secs, max_lifetime_expires_at)` with
  `ttl_secs` bounded by `1..=idle_ttl_seconds`; it counts as activity and
  never extends the hard max lifetime. `sandbox_status` remains read-only.
- `sandbox_reset` destroys the selected sandbox (log reason `reset`) and
  creates a fresh empty sandbox with the same label and network mode and a new
  `sandbox_id`; other active sandboxes are unaffected, and omitting
  `sandbox_id` with multiple sandboxes active returns `AMBIGUOUS_SANDBOX`. It
  is wipe-only: `/workspace` is not snapshotted or restored (future work).
  Destroy/create failures are structured errors; with no active sandbox it
  returns `NO_ACTIVE_SANDBOX`.
- `sandbox_exec` timeout default 120 s, max 600 s. A wrapper watchdog enforces
  the deadline: it writes a sidecar timeout marker only when it actually fires,
  sends TERM to the command process group, then KILL after about 5 s. The
  server classifies `timed_out` deterministically: host-side timeout reports
  `timed_out: true` with `exit_code: null`; wrapper-enforced timeout is
  confirmed by consulting the marker only for ambiguous exit 124 (no extra API
  roundtrip in the common case); a command that legitimately exits 124 is not
  `timed_out`, and exit 137 is never inferred as a timeout. Output streams are
  drained with a bounded grace period (up to 5 s) before the attached process
  is dropped so commands that print a lot and exit immediately do not lose
  queued frames; the host exec stream is dropped if the remote stream hangs.
  Fresh `bash -lc` shell per call; filesystem persists. Background
  jobs accept the same timeout bound (omitted means run until sandbox destroy),
  are tracked per sandbox under the concurrent job cap, and die with that
  sandbox.
- Explicit `sandbox_destroy` and `sandbox_reset` delete the selected Pods;
  graceful shutdown preserves active Pods so the next server process re-adopts
  them (each Pod remains bounded by `activeDeadlineSeconds`). Orphaned labeled
  Pods that do not match any active sandbox id are removed by the cleanup loop.
  Background cleanup and idle/max-lifetime expiry apply per sandbox;
  `sandbox_mcp_active_sandboxes` reflects the active count and per-sandbox
  metric labels are added and removed as sandboxes are created, destroyed, or
  expired.
- Startup re-adoption runs before `/readyz` is served. The server lists
  managed pods (`app.kubernetes.io/managed-by=sandbox-mcp`) in the sandbox
  namespace and adopts up to `max_sandboxes` newest non-terminating
  Pending/Running pods (newest by creation time first), preserving each
  original `sandbox_id`, user label, and network mode (missing/invalid network
  label defaults to `public`). Each hard max lifetime stays anchored to its pod
  creation time; idle expiry resets to `now + idle_ttl`; `last_exec` is null
  and remembered cwd resets until the next exec on that sandbox. Older excess
  pods, expired pods, malformed labeled pods, and non-Pending/Running pods are
  deleted as orphans; terminating pods are ignored. Initial list failures
  retry with short backoff and then fail startup closed (non-zero exit).
  Background orphan cleanup receives all adopted sandbox ids and does not
  delete them.
- `sandbox-mcp` itself runs non-root (uid 65532), read-only rootfs, dropped
  capabilities, seccomp `RuntimeDefault`, and a low priority class (`-100`,
  no preemption) applies to sandboxes so they cannot displace production.
- The sandbox namespace is assumed to be dedicated to this single-replica
  server: re-adoption treats labeled pending/running pods there as its own and
  deletes older/excess or malformed labeled pods. Do not share the sandbox
  namespace with another sandbox-mcp instance. The sandbox ResourceQuota must
  allow `max_sandboxes + 1` pods (one terminating headroom), with aggregate
  CPU, memory, and ephemeral-storage scaled for that many sandboxes.

## Residual risks and non-goals

- **gVisor is not a VM.** A gVisor or kernel vulnerability could allow escape
  to the host. Full kernel-escape containment is a non-goal for v1; gVisor is
  preferred over `runc` for syscall isolation, not as a hardware boundary.
- **Root inside the sandbox is intentional.** It is scoped to the ephemeral
  gVisor container; package managers need it. The sandbox can still attack its
  own container (e.g. remove its own tools) — that only affects the sandbox.
- **Public egress abuse.** `network: public` is the default, so untrusted code
  can download arbitrary content, scan or attack public hosts, or exfiltrate
  data the user gave it (for example files uploaded into the sandbox). Do not
  upload secrets. Request `network: "none"` for offline work, and rate-limit or
  firewall egress at the cluster edge if needed.
- **CNI enforcement.** NetworkPolicy correctness depends on the CNI (and on
  `kube-network-policies`/Cilium/etc. enforcing policy for gVisor Pods). Verify
  with `tests/smoke/isolation-egress.sh` on your cluster. IPv6 egress is not
  allowed in the base policy; add explicit IPv6 rules for dual-stack clusters.
- **Node sysctl tradeoff.** On Talos, the gVisor extension requires relaxing
  `user.max_user_namespaces` from the KSPP default `0` to a non-zero value (see
  `docs/talos-gvisor.md`). This weakens one host hardening default.
- **Single-operator design.** By default one shared bearer token (implicit id
  `default`), an in-memory active sandbox map bounded by `max_sandboxes`
  (default 1), and a single replica are intentional simplifications. Optional
  multi-token identities and per-token rate limits label callers and bound
  request bursts, but they do not isolate sandboxes per token or add
  per-conversation sandbox keying, per-user quotas, or multi-tenant isolation.
  Rate-limit state (including the failed-auth bucket) is per process and resets
  on restart. Raising
  `max_sandboxes` increases concurrency and resource exposure up to the
  configured limit, and scaling the Deployment horizontally can create more
  active sandboxes than configured and gives each replica its own rate-limit
  buckets.
- **Background jobs and env values.** Background commands and per-call env
  values are visible to sandbox processes and survive only inside the sandbox
  workspace; a detached job can continue consuming sandbox CPU/memory until its
  optional timeout or sandbox destroy. Background job logs under
  `/workspace/.airlock/jobs/` are not size-bounded or TTL-pruned individually:
  they are limited only by `max_jobs`, optional job timeouts, sandbox
  lifetime/destroy, and the `/workspace` emptyDir sizeLimit, so a noisy job can
  consume workspace space (or fill the emptyDir) until the sandbox is
  destroyed. Treat job output and env values as
  untrusted sandbox data and avoid passing secrets through `env`.
- **Admission policy field coverage.** The ValidatingAdmissionPolicy enforces
  the listed subset of Pod fields, not every Pod API field; fields such as
  `hostUsers`, `shareProcessNamespace`, `hostAliases`,
  affinity/schedulingGates, and volumeMount paths are not explicitly
  constrained by policy expressions. gVisor isolation, baseline/restricted Pod
  Security admission, and the server constructing only the intended Pod shape
  are defense in depth; protect who can create Pods in the sandbox namespace.
- **Token theft.** Anyone who can read a token Secret or the client config can
  run code in the sandbox with that token's identity and rate limit. Prefer
  per-client multi-token identities where possible, rotate exposed tokens by
  updating the Secret/env/config and restarting the pod, and restrict which
  pods can reach `/mcp`.
- **Admission policy config coupling.** The allowed sandbox image comes from the
  `sandbox-mcp-config` ConfigMap. Anyone who can edit that ConfigMap in the
  control namespace can change the allowed image; protect that namespace's
  write access (and the `sandbox-mcp` ServiceAccount has no ConfigMap write
  permissions). The policy also allowlists the base RuntimeClass
  `scheduling.nodeSelector` (`kubernetes.io/os: linux`) and the default
  not-ready/unreachable tolerations; changing the RuntimeClass selector or the
  API server's default toleration seconds requires updating the policy.
- **Availability.** Sandbox workloads share the node with other workloads;
  limits, quota, low priority, `max_sandboxes`, and per-sandbox lifecycle bound
  but do not eliminate resource contention (for example node disk pressure
  from ephemeral-storage or node-level kernel CPU usage).

## Deployment assumptions to preserve

1. The ValidatingAdmissionPolicy and Binding are installed and not disabled,
   the sandbox namespace carries `sandbox-mcp.io/admission-policy=enforced`,
   and the binding's `namespaceSelector` selects that label (the server fails
   closed at startup if the namespace label is missing/wrong or unreadable);
   `runtimeClassName: gvisor` maps to a real `runsc` RuntimeClass on every
   schedulable node. Restrict nodes through the RuntimeClass
   `scheduling.nodeSelector` (the base uses `kubernetes.io/os: linux`); a Pod
   `nodeSelector` is rejected, and changing the RuntimeClass selector requires
   updating the admission policy allowlist.
2. The `sandbox-mcp` Role stays scoped to the sandbox namespace and does not
   gain `pods/attach`, `create pods` outside it, Secrets, or cluster-wide
   permissions beyond the ClusterRole `get` on its own sandbox namespace
   (`resourceNames`). Deploying to another namespace requires updating the
   namespace label, binding selector, and ClusterRole `resourceNames`.
3. The sandbox NetworkPolicies are enforced by the CNI: `public` selects
   `sandbox-mcp.io/network: public` with the private/metadata exclusions kept,
   and `none` selects `sandbox-mcp.io/network: none` with empty ingress and
   egress. Add IPv6 exclusions to the public policy if the cluster is
   dual-stack, and keep the admission policy's network-label check in place.
4. Bearer token Secret(s) or multi-token config are stored securely, read once
   at startup, and rotated by updating config and restarting the Deployment;
   the NetworkPolicy client label is only granted to intended callers.
5. `sandbox-mcp` runs a single replica with a read-only rootfs and non-root
   identity; do not grant it additional privileges or mount secrets beyond the
   token configuration. Rate-limit settings are per replica/process only.
