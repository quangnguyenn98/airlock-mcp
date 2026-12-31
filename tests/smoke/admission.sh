#!/usr/bin/env bash
# Generic manual smoke test for the sandbox Pod admission contract.
# It verifies that the sandbox namespace carries the fail-closed
# sandbox-mcp.io/admission-policy=enforced label, that the binding selects that
# label, creates a valid sandbox-shaped Pod, checks that scheduler binding and a
# metadata update are accepted, then submits Pods with one forbidden field at
# a time and expects the ValidatingAdmissionPolicy to deny each one.
#
# The sandbox-mcp server also refuses to start unless the configured sandbox
# namespace exists and carries sandbox-mcp.io/admission-policy=enforced.
#
# This script mutates the cluster: run it only against a test cluster with the
# admission policy installed, after reviewing it. It is NOT run by `cargo test`
# or CI. If a sandbox-mcp server is running in the sandbox namespace, its
# orphan cleanup deletes untracked labeled test Pods; scale that Deployment to
# zero while running this script (or use a dedicated test cluster/namespace).
#
# Requires: kubectl configured for the test cluster.
#
# Environment:
#   SANDBOX_NAMESPACE      namespace for the temporary pods (default sandbox-workloads)
#   SANDBOX_MCP_NAMESPACE  namespace holding sandbox-mcp-config (default sandbox-mcp)
#   SANDBOX_IMAGE          sandbox image; default read from ConfigMap sandbox-mcp-config
set -euo pipefail

if ! command -v kubectl >/dev/null 2>&1; then
  echo "kubectl is required" >&2
  exit 2
fi

NAMESPACE="${SANDBOX_NAMESPACE:-sandbox-workloads}"
CONFIG_NAMESPACE="${SANDBOX_MCP_NAMESPACE:-sandbox-mcp}"
SUFFIX="$(date +%s)-$RANDOM"
SANDBOX_ID="admission-$SUFFIX"
WORK="$(mktemp -d)"

if [[ -z "${SANDBOX_IMAGE:-}" ]]; then
  SANDBOX_IMAGE="$(kubectl -n "$CONFIG_NAMESPACE" get configmap sandbox-mcp-config -o jsonpath='{.data.SANDBOX_MCP_SANDBOX_IMAGE}' 2>/dev/null || true)"
fi
if [[ -z "$SANDBOX_IMAGE" ]]; then
  echo "SANDBOX_IMAGE is unset and could not be read from configmap/sandbox-mcp-config" >&2
  exit 2
fi
echo "namespace=$NAMESPACE image=$SANDBOX_IMAGE suffix=$SUFFIX"

# Fail-closed coverage guard: the namespace must opt in to the policy and the
# binding must select that label rather than a hardcoded namespace name.
namespace_policy_label="$(kubectl get namespace "$NAMESPACE" -o jsonpath='{.metadata.labels.sandbox-mcp\.io/admission-policy}' 2>/dev/null || true)"
if [[ "$namespace_policy_label" != "enforced" ]]; then
  echo "FAIL: namespace $NAMESPACE must carry label sandbox-mcp.io/admission-policy=enforced (got '${namespace_policy_label:-<missing>}')" >&2
  exit 2
fi
echo "PASS: namespace $NAMESPACE carries sandbox-mcp.io/admission-policy=enforced"
binding_selector="$(kubectl get validatingadmissionpolicybinding sandbox-mcp-pod-contract -o jsonpath='{.spec.matchResources.namespaceSelector.matchLabels.sandbox-mcp\.io/admission-policy}' 2>/dev/null || true)"
if [[ "$binding_selector" != "enforced" ]]; then
  echo "FAIL: ValidatingAdmissionPolicyBinding sandbox-mcp-pod-contract must select sandbox-mcp.io/admission-policy=enforced (got '${binding_selector:-<missing>}')" >&2
  exit 2
fi
echo "PASS: admission policy binding selects sandbox-mcp.io/admission-policy=enforced"

register_pod() {
  printf '%s\n' "$1" >> "$WORK/pods"
}

cleanup() {
  if [[ -f "$WORK/pods" ]]; then
    while IFS= read -r pod; do
      [[ -n "$pod" ]] || continue
      kubectl -n "$NAMESPACE" delete pod "$pod" --ignore-not-found --wait=false >/dev/null 2>&1 || true
    done < "$WORK/pods"
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# Print a Pod manifest that matches the sandbox contract, with a single
# variant applied for negative admission tests.
manifest() {
  local name="$1" variant="${2:-valid}"
  local runtime_line="  runtimeClassName: gvisor"
  local automount_line="  automountServiceAccountToken: false"
  local enable_links_line="  enableServiceLinks: false"
  local image="$SANDBOX_IMAGE"
  local labels_block="  labels:
    app.kubernetes.io/name: sandbox-mcp-sandbox
    app.kubernetes.io/managed-by: sandbox-mcp
    sandbox-mcp.io/sandbox-id: $SANDBOX_ID
    sandbox-mcp.io/network: public"
  local pod_extra=""
  local container_extra=""
  local privileged_line="        privileged: false"
  local allow_priv_line="        allowPrivilegeEscalation: false"
  local env_block="      env:
        - name: HOME
          value: /workspace
        - name: TMPDIR
          value: /tmp
        - name: DEBIAN_FRONTEND
          value: noninteractive"

  case "$variant" in
    valid) ;;
    host-port)
      container_extra="      ports:
        - containerPort: 80
          hostPort: 8080"
      ;;
    env-from)
      container_extra="      envFrom:
        - configMapRef:
            name: example-config"
      ;;
    env-value-from)
      env_block="$env_block
        - name: EXAMPLE
          valueFrom:
            fieldRef:
              fieldPath: metadata.name"
      ;;
    image-pull-secrets)
      pod_extra="  imagePullSecrets:
    - name: example-pull-secret"
      ;;
    dns-policy)
      pod_extra="  dnsPolicy: Default"
      ;;
    dns-config)
      pod_extra="  dnsConfig:
    nameservers:
      - 192.0.2.1"
      ;;
    node-name)
      pod_extra="  nodeName: example-node"
      ;;
    node-selector)
      pod_extra="  nodeSelector:
    example.invalid/pool: sandbox"
      ;;
    tolerations)
      pod_extra="  tolerations:
    - key: dedicated
      operator: Equal
      value: sandbox
      effect: NoSchedule"
      ;;
    missing-runtime-class)
      runtime_line=""
      ;;
    runc-runtime-class)
      runtime_line="  runtimeClassName: runc"
      ;;
    missing-automount)
      automount_line=""
      ;;
    automount-true)
      automount_line="  automountServiceAccountToken: true"
      ;;
    wrong-image)
      image="example.invalid/sandbox:not-allowed"
      ;;
    missing-labels)
      labels_block=""
      ;;
    missing-sandbox-id-label)
      labels_block="  labels:
    app.kubernetes.io/name: sandbox-mcp-sandbox
    app.kubernetes.io/managed-by: sandbox-mcp
    sandbox-mcp.io/network: public"
      ;;
    missing-network-label)
      labels_block="  labels:
    app.kubernetes.io/name: sandbox-mcp-sandbox
    app.kubernetes.io/managed-by: sandbox-mcp
    sandbox-mcp.io/sandbox-id: $SANDBOX_ID"
      ;;
    invalid-network-label)
      labels_block="  labels:
    app.kubernetes.io/name: sandbox-mcp-sandbox
    app.kubernetes.io/managed-by: sandbox-mcp
    sandbox-mcp.io/sandbox-id: $SANDBOX_ID
    sandbox-mcp.io/network: private"
      ;;
    missing-service-links)
      enable_links_line=""
      ;;
    host-network)
      pod_extra="  hostNetwork: true"
      ;;
    privileged-true)
      privileged_line="        privileged: true"
      # Kubernetes rejects privileged=true with allowPrivilegeEscalation=false
      # before admission policy; set true so the policy denial is exercised.
      allow_priv_line="        allowPrivilegeEscalation: true"
      ;;
    *)
      echo "unknown manifest variant: $variant" >&2
      exit 2
      ;;
  esac

  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $NAMESPACE
$labels_block
spec:
$runtime_line
  restartPolicy: Never
  activeDeadlineSeconds: 600
$automount_line
$enable_links_line
  terminationGracePeriodSeconds: 1
  serviceAccountName: default
  priorityClassName: sandbox-workloads-low
$pod_extra
  securityContext:
    runAsUser: 0
    runAsGroup: 0
    runAsNonRoot: false
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: sandbox
      image: $image
      imagePullPolicy: IfNotPresent
      command: ["sleep", "infinity"]
$env_block
$container_extra
      securityContext:
        runAsUser: 0
        runAsGroup: 0
        runAsNonRoot: false
$allow_priv_line
$privileged_line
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
}

failures=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

expect_denied() {
  local slug="$1" variant="$2"
  local name="sandbox-adm-${SUFFIX}-${slug}"
  register_pod "$name"
  local output
  if output="$(manifest "$name" "$variant" | kubectl create -f - 2>&1)"; then
    fail "$variant pod was unexpectedly admitted"
    kubectl -n "$NAMESPACE" delete pod "$name" --ignore-not-found --wait=false >/dev/null 2>&1 || true
    return
  fi
  if grep -Eq 'sandbox-mcp-pod-contract|denied request' <<<"$output"; then
    pass "$variant pod denied by the admission policy"
  elif grep -Eqi 'forbidden|is invalid|RuntimeClass .* not found' <<<"$output"; then
    # Defense-in-depth rejection from PodSecurity/built-in validation in some
    # clusters (for example PodSecurity baseline rejects hostPort/hostNetwork
    # before the ValidatingAdmissionPolicy; a missing runc RuntimeClass is also
    # rejected before policy evaluation).
    pass "$variant pod rejected by cluster validation"
  else
    fail "$variant pod failed for an unexpected reason: ${output//$'\n'/ }"
  fi
}

# Positive case: a minimal valid sandbox pod is admitted, scheduled (the
# scheduler sets nodeName through the pods/binding subresource), and can
# still receive a legitimate metadata update.
VALID_POD="sandbox-adm-${SUFFIX}-valid"
register_pod "$VALID_POD"
if manifest "$VALID_POD" valid | kubectl create -f - >/dev/null 2>"$WORK/valid-error"; then
  pass "valid sandbox pod admitted"
  if kubectl -n "$NAMESPACE" wait --for=condition=Ready "pod/$VALID_POD" --timeout=180s >/dev/null 2>&1; then
    pass "valid sandbox pod became Ready (scheduler binding accepted)"
  else
    fail "valid sandbox pod did not become Ready"
    kubectl -n "$NAMESPACE" describe "pod/$VALID_POD" >&2 || true
  fi
  if kubectl -n "$NAMESPACE" label "pod/$VALID_POD" "sandbox-mcp.io/smoke-updated=true" --overwrite >/dev/null 2>&1; then
    pass "metadata update to scheduled sandbox pod admitted"
  else
    fail "metadata update to scheduled sandbox pod was rejected"
  fi
else
  fail "valid sandbox pod was rejected: $(tr '\n' ' ' < "$WORK/valid-error")"
fi

# Negative cases: each Pod violates exactly one admission rule.
expect_denied host-port host-port
expect_denied env-from env-from
expect_denied env-value-from env-value-from
expect_denied image-pull-secrets image-pull-secrets
expect_denied dns-policy dns-policy
expect_denied dns-config dns-config
expect_denied node-name node-name
expect_denied node-selector node-selector
expect_denied tolerations tolerations
expect_denied missing-runtime-class missing-runtime-class
expect_denied runc-runtime-class runc-runtime-class
expect_denied missing-automount missing-automount
expect_denied automount-true automount-true
expect_denied wrong-image wrong-image
expect_denied missing-labels missing-labels
expect_denied missing-sandbox-id-label missing-sandbox-id-label
expect_denied missing-network-label missing-network-label
expect_denied invalid-network-label invalid-network-label
expect_denied missing-service-links missing-service-links
expect_denied host-network host-network
expect_denied privileged-true privileged-true

echo "---"
if [[ "$failures" -eq 0 ]]; then
  echo "RESULT: PASS (all admission checks passed)"
  exit 0
else
  echo "RESULT: FAIL ($failures check(s) failed)" >&2
  exit 1
fi
