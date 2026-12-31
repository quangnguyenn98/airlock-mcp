# Kubernetes manifests (Kustomize)

The base renders with Kustomize. Kustomize only is supported for v1 (no Helm
chart is included):

```sh
kustomize build deploy/kustomize > /tmp/sandbox-mcp.yaml
```

Before applying, configure the values below. `deploy/overlays/example`
is a template overlay for them.

## Required configuration

| What | Where | Notes |
|---|---|---|
| Bearer token Secret | `sandbox-mcp/sandbox-mcp-token`, key `token` | Create out of band, never commit. At least 16 ASCII characters, no whitespace; 32 random bytes recommended. The server fails closed without it. This legacy single-token path is implicit id `default`; for optional multi-token identities/per-token limits, overlay the Deployment to use `SANDBOX_MCP_TOKENS_FILE` (mounted JSON Secret) or `SANDBOX_MCP_TOKENS` (inline JSON) instead, mutually exclusive with the single-token env/file. Config is read once at startup; rotation requires a pod restart. |
| Optional rate limiting | `ConfigMap/sandbox-mcp-config` (`SANDBOX_MCP_DEFAULT_RATE_LIMIT_PER_MIN`, `SANDBOX_MCP_AUTH_FAILURE_RATE_LIMIT_PER_MIN`) | Default per-token limit `0` disables. When >0, every HTTP request to `/mcp` (initialize, notifications, SSE GET/DELETE, every tools/call) uses a per-token token bucket (burst = limit, refill limit/60 per second); multi-token JSON may override per token (`0` disables that token). Failed authentication has a separate process-local bucket (default `60` failures/min, `0` disables) that returns `429` + `Retry-After` + JSON `RATE_LIMITED` instead of `401` when exceeded, without affecting valid tokens. State is per-process in memory, resets on restart; limited requests get `429` + `Retry-After` + JSON `RATE_LIMITED`. |
| Admission-policy namespace label | `Namespace/sandbox-workloads` (`sandbox-mcp.io/admission-policy: "enforced"`), binding selector, ClusterRole `resourceNames` | The server verifies the configured sandbox namespace exists and carries `sandbox-mcp.io/admission-policy=enforced` at startup and fails closed otherwise. Deploying to a different namespace requires updating the namespace label, the binding `namespaceSelector` (which selects that label), and the ClusterRole `resourceNames` granting `get` on the namespace. |
| Kubernetes API egress CIDR | `NetworkPolicy/sandbox-mcp` egress rule | The base contains the RFC 5737 placeholder `192.0.2.0/24`. Replace it with your API server endpoint or service VIP. |
| Image digests | `Deployment/sandbox-mcp` and `ConfigMap/sandbox-mcp-config` (`SANDBOX_MCP_SANDBOX_IMAGE`) | Pin both by digest for reproducible, tamper-evident releases. |
| MCP client ingress | Pod label `sandbox-mcp.io/client: "true"` | The NetworkPolicy allows port 8080 from any namespace's pods carrying this label. |
| Monitoring ingress (optional) | Namespace label `kubernetes.io/metadata.name: monitoring` | Allows scraping port 9090. Change the selector if Prometheus runs elsewhere. |

## What the base creates

- **Namespaces**: `sandbox-mcp` (control plane, Pod Security `restricted`) and
  `sandbox-workloads` (sandboxes, Pod Security `baseline`, label
  `sandbox-mcp.io/admission-policy: "enforced"`).
  `baseline` is intentional: sandboxes run as root *inside* gVisor with a
  writable rootfs and explicit capabilities so `apt-get`/`pip`/`npm` work.
  `restricted` would reject that. The admission policy below is stricter than
  both profiles and fails closed; it enforces a defined subset of Pod fields
  and does not explicitly constrain every field (for example `hostUsers`,
  `shareProcessNamespace`, `hostAliases`, affinity/schedulingGates, or
  volumeMount paths), so gVisor and Pod Security admission provide defense in
  depth. The server refuses to start unless the configured sandbox namespace
  exists and carries `sandbox-mcp.io/admission-policy=enforced`.
- **RuntimeClass `gvisor`** with handler `runsc`. See `docs/talos-gvisor.md`.
- **PriorityClass `sandbox-workloads-low`** (`value: -100`,
  `preemptionPolicy: Never`) so sandboxes cannot preempt production pods.
- **ServiceAccount/Role/RoleBinding** scoped to `sandbox-workloads` only:
  pods get/list/watch/create/delete, pods/exec create/get, pods/log get.
  **ClusterRole/ClusterRoleBinding** `sandbox-mcp-namespace-reader` grants only
  `get` on `namespaces` with `resourceNames: ["sandbox-workloads"]` (namespaces
  are cluster-scoped so a namespaced Role cannot grant this; the server reads
  its sandbox namespace at startup for the admission-policy guard).
- **ResourceQuota** for the default `SANDBOX_MCP_MAX_SANDBOXES=1`: `pods: "2"`
  (`max_sandboxes + 1` for terminating headroom) and aggregate CPU, memory, and
  ephemeral-storage caps aligned with `(max_sandboxes + 1)` sandbox pods, plus
  **LimitRange** (default/max 2 CPU, 2 GiB memory, 6 GiB ephemeral-storage).
  For `max_sandboxes > 1`, scale the quota together with the ConfigMap value;
  see the optional `deploy/overlays/example/patch-max-sandboxes.yaml` example.
- **ValidatingAdmissionPolicy + Binding** (fail closed, `validationActions:
  [Deny, Audit]`) on Pod `CREATE` and `UPDATE` for namespaces matching
  `sandbox-mcp.io/admission-policy=enforced` via the binding's
  `namespaceSelector` (the policy has no hardcoded namespace
  `matchConditions`; `Audit` records denials/probes without admitting
  anything). It requires `runtimeClassName: gvisor`,
  `automountServiceAccountToken: false`,
  `enableServiceLinks: false`, no host namespaces, no `hostPort`, no
  `envFrom` or `env[].valueFrom` references, no `imagePullSecrets`, no
  privileged containers, seccomp `RuntimeDefault`, drop `ALL` capabilities with
  at most the minimal package-manager allowlist, only `emptyDir` volumes, the
  exact sandbox image from `sandbox-mcp-config`, required labels, and resource
  requests/limits, including label `sandbox-mcp.io/network` set to `public` or
  `none` (the server sets it from `sandbox_create.network`). DNS must stay
  default (`dnsPolicy` absent or `ClusterFirst`,
  `dnsConfig` absent/empty) and placement overrides are denied: `nodeName` is
  absent on create and may only keep its assigned value on update (scheduler
  binding uses `pods/binding`, not matched by the policy), `nodeSelector` is
  empty except the base RuntimeClass's `kubernetes.io/os: linux`, and
  `tolerations` is empty except the API server's default not-ready/unreachable
  tolerations. The allowed image is read from the `sandbox-mcp-config`
  ConfigMap via `paramRef`, so server config and admission cannot drift; if the
  ConfigMap is missing the binding denies.
- **Deployment `sandbox-mcp`**: one replica (`Recreate` strategy), non-root uid
  65532, read-only rootfs, dropped capabilities, seccomp `RuntimeDefault`,
  50m/128Mi requests, 500m/256Mi limits, HTTP probes on `/healthz`/`/readyz`.
  The base image tag `ghcr.io/quangnguyenn98/sandbox-mcp:0.7.2` tracks the
  `Cargo.toml` package version (checked by `ci/hygiene-check.sh`); overlays
  must pin the server image by digest for reproducible deployments.
- **Service `sandbox-mcp`** (ClusterIP): port 8080 (`http`) and 9090
  (`metrics`).
- **NetworkPolicies**:
  - `sandbox-mcp`: ingress only from pods labeled
    `sandbox-mcp.io/client: "true"` on 8080 and from namespace `monitoring` on
    9090; egress only DNS and the Kubernetes API CIDR.
  - `sandbox-workloads`: selects `app.kubernetes.io/name: sandbox-mcp-sandbox`
    and `sandbox-mcp.io/network: public`; no ingress; egress only DNS plus public
    IPv4 excluding `169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`,
    `192.168.0.0/16`, and `100.64.0.0/10`. Add an IPv6 rule on dual-stack
    clusters.
  - `sandbox-workloads-none`: selects `app.kubernetes.io/name:
    sandbox-mcp-sandbox` and `sandbox-mcp.io/network: none` with `ingress: []`
    and `egress: []` (no egress at all, including DNS). Use
    `sandbox_create` with `network: "none"` for network-isolated sandboxes.

## Notes and caveats

- **Single replica only.** The active sandbox map (`SANDBOX_MCP_MAX_SANDBOXES`,
  default 1, max 16), per-sandbox TTL timers, auth token config (read once at
  startup; rotate by restarting), and per-token rate-limit buckets are in
  process memory. Scaling
  the Deployment above one replica multiplies the number of active sandboxes;
  the ResourceQuota allows `max_sandboxes + 1` pods only to give headroom for a
  terminating pod during replacement/destroy. On restart, the server re-adopts
  up to `max_sandboxes` newest surviving labeled Pending/Running sandbox pods
  (preserving each id, label, network label, and pod-creation-anchored hard
  lifetime) and deletes older excess, expired, or malformed labeled pods; keep
  the `sandbox-workloads` namespace dedicated to this server.
- **Kubelet probes vs. ingress NetworkPolicy.** Some CNIs evaluate node-originated
  probe traffic against NetworkPolicy. If `/healthz` probes fail after applying,
  add an ingress rule on port 8080 allowing your node CIDR.
- **gVisor on all schedulable nodes.** `RuntimeClass/gvisor` selects
  `kubernetes.io/os: linux` through its `scheduling.nodeSelector`, which the
  admission policy allows. To restrict sandbox Pods to nodes with the `runsc`
  handler on a mixed cluster, change the RuntimeClass
  `scheduling.nodeSelector` (not a Pod `nodeSelector`, which is denied) and
  update the admission policy's nodeSelector allowlist to match.
- **Namespace renames.** Manifests hardcode `sandbox-mcp` and
  `sandbox-workloads`; a downstream overlay that needs different names should
  rewrite namespaces/references consistently and update: the namespace label
  `sandbox-mcp.io/admission-policy=enforced` on the sandbox namespace, the
  binding `namespaceSelector` (already label-based), the ClusterRole
  `resourceNames` granting `get` on the server's namespace, and `paramRef`
  (plus the Role/RoleBinding namespace and ConfigMap references). The server
  fails closed at startup if the namespace is not labeled enforced.
- **ServiceMonitor** is optional because the CRD is not present in every
  cluster: add `deploy/kustomize/optional/monitoring` from an overlay when
  Prometheus Operator is installed.
