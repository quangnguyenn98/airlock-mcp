#!/usr/bin/env bash
# Generic manual smoke test for startup sandbox re-adoption.
# It creates a real sandbox through the MCP server, writes a marker file,
# restarts the sandbox-mcp Deployment, re-initializes the MCP session, and
# verifies the same sandbox_id still works: sandbox_status reports
# exists=true, adopted=true, the original label/network/created_at, and
# last_exec=null until the next exec; sandbox_exec still sees the marker file.
#
# This script mutates the cluster: it creates and destroys a sandbox and
# restarts the sandbox-mcp Deployment. Run it only against a test cluster
# after reviewing it. It is NOT run by `cargo test` or CI.
#
# Requires: kubectl, curl, python3.
#
# Environment:
#   SANDBOX_MCP_TOKEN             required bearer token
#   SANDBOX_MCP_NAMESPACE         namespace of the deployment (default sandbox-mcp)
#   SANDBOX_MCP_DEPLOYMENT        deployment name (default sandbox-mcp)
#   SANDBOX_MCP_SERVICE           service name for port-forward (default sandbox-mcp)
#   SANDBOX_MCP_LOCAL_PORT        local port for the managed port-forward (default 18080)
#   SANDBOX_MCP_URL               optional external MCP URL; when set, no
#                                 kubectl port-forward is managed and the URL
#                                 must stay reachable across the restart
#                                 (default managed: http://127.0.0.1:<local port>/mcp)
#   SANDBOX_MCP_ROLLOUT_TIMEOUT   rollout wait timeout (default 180s)
set -euo pipefail

NAMESPACE="${SANDBOX_MCP_NAMESPACE:-sandbox-mcp}"
DEPLOYMENT="${SANDBOX_MCP_DEPLOYMENT:-sandbox-mcp}"
SERVICE="${SANDBOX_MCP_SERVICE:-sandbox-mcp}"
LOCAL_PORT="${SANDBOX_MCP_LOCAL_PORT:-18080}"
EXTERNAL_URL="${SANDBOX_MCP_URL:-}"
ROLLOUT_TIMEOUT="${SANDBOX_MCP_ROLLOUT_TIMEOUT:-180s}"
TOKEN="${SANDBOX_MCP_TOKEN:?set SANDBOX_MCP_TOKEN to the bearer token}"
WORK="$(mktemp -d)"

if [[ -z "$EXTERNAL_URL" ]]; then
  command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required when SANDBOX_MCP_URL is unset" >&2; exit 2; }
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 2; }

URL=""
BASE_URL=""
SESSION=""
PORT_FORWARD_PID=""
SANDBOX_ID=""

SSE_PARSER='
import json, sys
raw = sys.stdin.read()
data_lines = []
events = []
for line in raw.splitlines():
    line = line.rstrip("\r")
    if not line:
        if data_lines:
            events.append("\n".join(data_lines)); data_lines = []
        continue
    if line.startswith(":"):
        continue
    if line.startswith("data:"):
        data_lines.append(line[5:].lstrip(" "))
if data_lines:
    events.append("\n".join(data_lines))
for event in events:
    event = event.strip()
    if not event:
        continue
    try:
        value = json.loads(event)
    except Exception:
        continue
    if isinstance(value, dict) and "method" not in value:
        print(json.dumps(value))
        sys.exit(0)
sys.stderr.write("no JSON-RPC response in body: " + raw)
sys.exit(1)
'

post_rpc() {
  local body="$1" session="${2:-}" out_prefix="$3"
  local args=(-sS -D "${out_prefix}.headers" -o "${out_prefix}.body" -w '%{http_code}'
    -X POST "$URL"
    -H 'Content-Type: application/json'
    -H 'Accept: application/json, text/event-stream'
    -H "Authorization: Bearer ${TOKEN}"
    --data "$body")
  if [[ -n "$session" ]]; then
    args+=(-H "Mcp-Session-Id: $session")
  fi
  curl "${args[@]}"
}

call_tool() {
  local id="$1" name="$2" args="$3" prefix="$4"
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"jsonrpc":"2.0","id":int(sys.argv[1]),"method":"tools/call","params":{"name":sys.argv[2],"arguments":json.loads(sys.argv[3])}}))' "$id" "$name" "$args")"
  local status
  status="$(post_rpc "$body" "$SESSION" "$prefix")"
  [[ "$status" == "200" ]] || { echo "FAIL: tools/call $name HTTP $status: $(cat "$prefix.body")" >&2; return 1; }
  local response
  response="$(python3 -c "$SSE_PARSER" < "$prefix.body")"
  python3 -c '
import json, sys
d = json.loads(sys.argv[1])
result = d["result"]
text = result["content"][0]["text"]
payload = json.loads(text)
if result.get("isError"):
    sys.stderr.write("tool error: " + text + "\n")
    sys.exit(1)
print(json.dumps(payload))
' "$response"
}

stop_port_forward() {
  if [[ -n "$PORT_FORWARD_PID" ]]; then
    kill "$PORT_FORWARD_PID" >/dev/null 2>&1 || true
    wait "$PORT_FORWARD_PID" >/dev/null 2>&1 || true
    PORT_FORWARD_PID=""
  fi
}

wait_ready() {
  local attempts=0
  local base="$1"
  while [[ "$attempts" -lt 60 ]]; do
    if curl -fsS --max-time 3 "$base/readyz" >/dev/null 2>&1; then
      return 0
    fi
    attempts=$((attempts + 1))
    sleep 1
  done
  return 1
}

start_endpoint() {
  if [[ -n "$EXTERNAL_URL" ]]; then
    URL="$EXTERNAL_URL"
    BASE_URL="${URL%/mcp}"
    return 0
  fi
  URL="http://127.0.0.1:${LOCAL_PORT}/mcp"
  BASE_URL="http://127.0.0.1:${LOCAL_PORT}"
  stop_port_forward
  kubectl -n "$NAMESPACE" port-forward "svc/$SERVICE" "${LOCAL_PORT}:8080" >"$WORK/port-forward.log" 2>&1 &
  PORT_FORWARD_PID=$!
  if ! wait_ready "$BASE_URL"; then
    echo "FAIL: sandbox-mcp did not become ready via port-forward" >&2
    cat "$WORK/port-forward.log" >&2 || true
    return 1
  fi
}

init_session() {
  local init_body='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"sandbox-mcp-readopt-smoke","version":"0.1.0"}}}'
  local status
  status="$(post_rpc "$init_body" "" "$WORK/init")"
  [[ "$status" == "200" ]] || { echo "FAIL: initialize HTTP $status: $(cat "$WORK/init.body")" >&2; return 1; }
  SESSION="$(awk 'BEGIN{IGNORECASE=1} /^mcp-session-id:/ {gsub("\r",""); print $2}' "$WORK/init.headers" | tail -n1)"
  [[ -n "$SESSION" ]] || { echo "FAIL: no Mcp-Session-Id header" >&2; return 1; }
  status="$(post_rpc '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' "$SESSION" "$WORK/notify")"
  [[ "$status" == "202" || "$status" == "200" || "$status" == "204" ]] || { echo "FAIL: notifications/initialized HTTP $status" >&2; return 1; }
}

cleanup() {
  if [[ -n "$SANDBOX_ID" && -n "$SESSION" ]]; then
    call_tool 99 sandbox_destroy "{\"sandbox_id\":\"$SANDBOX_ID\"}" "$WORK/cleanup" >/dev/null 2>&1 || true
  fi
  stop_port_forward
  rm -rf "$WORK"
}
trap cleanup EXIT

start_endpoint
init_session

created="$(call_tool 2 sandbox_create '{"label":"readopt-smoke","network":"none"}' "$WORK/create")"
SANDBOX_ID="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["created"] is True and d["network"]=="none", d; print(d["sandbox_id"])' "$created")"
CREATED_AT="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["created_at"])' "$created")"
echo "PASS: sandbox_create ($SANDBOX_ID)"

call_tool 3 sandbox_upload "{\"sandbox_id\":\"$SANDBOX_ID\",\"path\":\"readopt-marker.txt\",\"content\":\"survived-restart\"}" "$WORK/upload" >/dev/null
before="$(call_tool 4 sandbox_exec "{\"sandbox_id\":\"$SANDBOX_ID\",\"command\":\"cat readopt-marker.txt\",\"timeout\":15}" "$WORK/exec-before")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["exit_code"]==0 and "survived-restart" in d["stdout"], d' "$before"
status_before="$(call_tool 5 sandbox_status "{\"sandbox_id\":\"$SANDBOX_ID\"}" "$WORK/status-before")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["exists"] is True and d["adopted"] is False and d["last_exec"]["exit_code"]==0, d' "$status_before"
echo "PASS: sandbox works before restart"

echo "restarting deployment/$DEPLOYMENT in namespace $NAMESPACE..."
kubectl -n "$NAMESPACE" rollout restart "deployment/$DEPLOYMENT" >/dev/null
kubectl -n "$NAMESPACE" rollout status "deployment/$DEPLOYMENT" --timeout="$ROLLOUT_TIMEOUT" >/dev/null
start_endpoint
init_session
echo "PASS: sandbox-mcp restarted and new MCP session initialized"

status_after="$(call_tool 6 sandbox_status "{\"sandbox_id\":\"$SANDBOX_ID\"}" "$WORK/status-after")"
python3 -c '
import json, re, sys
from datetime import datetime
d = json.loads(sys.argv[1])
expected_id, expected_created = sys.argv[2], sys.argv[3]
def parse(s):
    s = s.replace("Z", "+00:00")
    s = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), s)
    return datetime.fromisoformat(s)
assert d["exists"] is True, d
assert d["sandbox_id"] == expected_id, d
assert d["network"] == "none", d
assert d["label"] == "readopt-smoke", d
assert d["adopted"] is True, d
assert abs((parse(d["created_at"]) - parse(expected_created)).total_seconds()) < 60.0, (d, expected_created)
assert d["last_exec"] is None, d
' "$status_after" "$SANDBOX_ID" "$CREATED_AT"
echo "PASS: sandbox_status shows re-adopted sandbox with same id/label/network/created_at and last_exec=null"

after_exec="$(call_tool 7 sandbox_exec "{\"sandbox_id\":\"$SANDBOX_ID\",\"command\":\"cat readopt-marker.txt\",\"timeout\":15}" "$WORK/exec-after")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["exit_code"]==0 and "survived-restart" in d["stdout"], d' "$after_exec"
echo "PASS: client can still exec by original sandbox_id"

status_exec="$(call_tool 8 sandbox_status "{\"sandbox_id\":\"$SANDBOX_ID\"}" "$WORK/status-exec")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["adopted"] is True and d["last_exec"]["exit_code"]==0, d' "$status_exec"
echo "PASS: status shows adopted=true and next last_exec recorded"

destroyed="$(call_tool 9 sandbox_destroy "{\"sandbox_id\":\"$SANDBOX_ID\"}" "$WORK/destroy")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["destroyed"] is True, d' "$destroyed"
SANDBOX_ID=""
echo "PASS: sandbox_destroy"
echo "RESULT: PASS"
