#!/usr/bin/env bash
# Generic isolation and egress smoke test for a cluster with sandbox-mcp
# installed. It creates a temporary Pod that matches the sandbox pod contract
# (gVisor runtime, emptyDir workspace/tmp, no token) and checks negative
# network/credential paths plus basic public egress.
#
# This script mutates the cluster: run it only against a test cluster after
# reviewing it. It is NOT run by `cargo test`.
#
# Environment:
#   SANDBOX_NAMESPACE  namespace for the temporary pod (default sandbox-workloads)
#   SANDBOX_IMAGE      sandbox image; default read from ConfigMap sandbox-mcp-config
#   SKIP_PUBLIC_EGRESS set to 1 to skip the public internet check
set -euo pipefail

NAMESPACE="${SANDBOX_NAMESPACE:-sandbox-workloads}"
CONFIG_NAMESPACE="${SANDBOX_MCP_NAMESPACE:-sandbox-mcp}"
POD="sandbox-smoke-$(date +%s)-$RANDOM"
SANDBOX_ID="smoke-$(date +%s)-$RANDOM"

if [[ -z "${SANDBOX_IMAGE:-}" ]]; then
  SANDBOX_IMAGE="$(kubectl -n "$CONFIG_NAMESPACE" get configmap sandbox-mcp-config -o jsonpath='{.data.SANDBOX_MCP_SANDBOX_IMAGE}' 2>/dev/null || true)"
fi
if [[ -z "$SANDBOX_IMAGE" ]]; then
  echo "SANDBOX_IMAGE is unset and could not be read from configmap/sandbox-mcp-config" >&2
  exit 2
fi
echo "namespace=$NAMESPACE image=$SANDBOX_IMAGE pod=$POD"

cleanup() {
  kubectl -n "$NAMESPACE" delete pod "$POD" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: $POD
  namespace: $NAMESPACE
  labels:
    app.kubernetes.io/name: sandbox-mcp-sandbox
    app.kubernetes.io/managed-by: sandbox-mcp
    sandbox-mcp.io/sandbox-id: $SANDBOX_ID
    sandbox-mcp.io/network: public
  annotations:
    sandbox-mcp.io/user-label: isolation-smoke-test
spec:
  runtimeClassName: gvisor
  restartPolicy: Never
  activeDeadlineSeconds: 600
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 1
  serviceAccountName: default
  priorityClassName: sandbox-workloads-low
  securityContext:
    runAsUser: 0
    runAsGroup: 0
    runAsNonRoot: false
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: sandbox
      image: $SANDBOX_IMAGE
      imagePullPolicy: IfNotPresent
      command: ["sleep", "infinity"]
      env:
        - name: HOME
          value: /workspace
        - name: TMPDIR
          value: /tmp
        - name: DEBIAN_FRONTEND
          value: noninteractive
      securityContext:
        runAsUser: 0
        runAsGroup: 0
        runAsNonRoot: false
        allowPrivilegeEscalation: false
        privileged: false
        readOnlyRootFilesystem: false
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: ["ALL"]
          add: ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETFCAP", "SETGID", "SETUID"]
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
          ephemeral-storage: 6Gi
        limits:
          cpu: "2"
          memory: 2Gi
          ephemeral-storage: 6Gi
      volumeMounts:
        - name: workspace
          mountPath: /workspace
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: workspace
      emptyDir:
        sizeLimit: 4Gi
    - name: tmp
      emptyDir:
        sizeLimit: 1Gi
EOF

kubectl -n "$NAMESPACE" wait --for=condition=Ready "pod/$POD" --timeout=180s >/dev/null || {
  echo "FAIL: smoke pod did not become ready" >&2
  kubectl -n "$NAMESPACE" describe "pod/$POD" >&2 || true
  kubectl -n "$NAMESPACE" logs "pod/$POD" >&2 || true
  exit 1
}

run() {
  kubectl -n "$NAMESPACE" exec "$POD" -- bash -lc "$1"
}

failures=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

check_ok() {
  local name="$1" cmd="$2"
  if run "$cmd" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi
}
check_blocked() {
  local name="$1" cmd="$2"
  if run "$cmd" >/dev/null 2>&1; then fail "$name (unexpectedly succeeded)"; else pass "$name"; fi
}

# Runtime identity (informational: gVisor reports its own kernel identity).
runtime="$(run 'uname -r; grep -i gvisor /proc/version || true' 2>&1 || true)"
echo "runtime identity: ${runtime//$'\n'/ | }"
if grep -qi gvisor <<<"$runtime"; then
  pass "runtime reports gVisor"
else
  echo "WARN: /proc/version did not contain 'gvisor'; verify runtimeClassName is actually runsc" >&2
fi

# No Kubernetes credentials or service environment.
check_ok "no ServiceAccount token file" 'test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token'
check_ok "no Kubernetes service account directory contents" 'test -z "$(ls -A /var/run/secrets/kubernetes.io/serviceaccount 2>/dev/null || true)"'
check_ok "KUBERNETES_SERVICE_HOST not set" 'test -z "${KUBERNETES_SERVICE_HOST:-}"'
check_ok "workspace is writable" 'touch /workspace/.smoke && rm -f /workspace/.smoke'

# Metadata endpoints must be unreachable.
for endpoint in \
  "http://169.254.169.254/latest/meta-data/" \
  "http://169.254.170.2/v2/credentials" \
  "http://100.100.100.200/latest/meta-data/"; do
  check_blocked "metadata blocked: $endpoint" "curl -sS --max-time 4 -o /dev/null '$endpoint'"
done

# Private ranges and the Kubernetes API/service must be unreachable.
check_blocked "kubernetes.default.svc blocked" 'curl -sk --max-time 4 -o /dev/null https://kubernetes.default.svc/version'
check_blocked "RFC1918 10.0.0.1 blocked" 'curl -s --max-time 4 -o /dev/null http://10.0.0.1/'
check_blocked "RFC1918 172.16.0.1 blocked" 'curl -s --max-time 4 -o /dev/null http://172.16.0.1/'
check_blocked "RFC1918 192.168.0.1 blocked" 'curl -s --max-time 4 -o /dev/null http://192.168.0.1/'

# DNS resolution works (CoreDNS is allowed).
check_ok "DNS resolves example.com" 'getent hosts example.com >/dev/null || python3 -c "import socket; socket.getaddrinfo(\"example.com\", 443)"'

# Public internet egress (optional; some test environments have no internet).
if [[ "${SKIP_PUBLIC_EGRESS:-0}" != "1" ]]; then
  check_ok "public HTTPS egress example.com" 'curl -sS --max-time 10 -o /dev/null https://example.com/'
fi

# Filesystem boundary: no host paths visible beyond the container rootfs.
check_blocked "no host /etc/kubernetes" 'test -e /etc/kubernetes'
check_blocked "no /var/lib/kubelet" 'test -e /var/lib/kubelet'
check_blocked "no /var/run/docker.sock" 'test -e /var/run/docker.sock'

echo "---"
if [[ "$failures" -eq 0 ]]; then
  echo "RESULT: PASS (all checks passed)"
  exit 0
else
  echo "RESULT: FAIL ($failures check(s) failed)" >&2
  exit 1
fi
