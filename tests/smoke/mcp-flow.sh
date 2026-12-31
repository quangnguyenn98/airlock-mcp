#!/usr/bin/env bash
# Generic end-to-end MCP smoke test against a running sandbox-mcp deployment.
# Requires: curl, python3. It creates and destroys a real sandbox, so run it
# against a test environment. NOT run by `cargo test`.
#
# Environment:
#   SANDBOX_MCP_URL    default http://127.0.0.1:8080/mcp (e.g. via port-forward)
#   SANDBOX_MCP_TOKEN  required bearer token
#
# Example:
#   kubectl -n sandbox-mcp port-forward svc/sandbox-mcp 8080:8080 &
#   SANDBOX_MCP_TOKEN=... ./tests/smoke/mcp-flow.sh
set -euo pipefail

URL="${SANDBOX_MCP_URL:-http://127.0.0.1:8080/mcp}"
TOKEN="${SANDBOX_MCP_TOKEN:?set SANDBOX_MCP_TOKEN to the bearer token}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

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

# 1. initialize
init_body='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"sandbox-mcp-smoke","version":"0.1.0"}}}'
status="$(post_rpc "$init_body" "" "$WORK/init")"
[[ "$status" == "200" ]] || { echo "FAIL: initialize HTTP $status: $(cat "$WORK/init.body")" >&2; exit 1; }
session="$(awk 'BEGIN{IGNORECASE=1} /^mcp-session-id:/ {gsub("\r",""); print $2}' "$WORK/init.headers" | tail -n1)"
[[ -n "$session" ]] || { echo "FAIL: no Mcp-Session-Id header" >&2; exit 1; }
init_json="$(python3 -c "$SSE_PARSER" < "$WORK/init.body")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["result"]["protocolVersion"]=="2024-11-05", d' "$init_json"
echo "PASS: initialize (session $session)"

# 2. notifications/initialized
status="$(post_rpc '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' "$session" "$WORK/notify")"
[[ "$status" == "202" || "$status" == "200" || "$status" == "204" ]] || { echo "FAIL: notifications/initialized HTTP $status" >&2; exit 1; }
echo "PASS: notifications/initialized"

# 3. tools/list
status="$(post_rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' "$session" "$WORK/list")"
[[ "$status" == "200" ]] || { echo "FAIL: tools/list HTTP $status" >&2; exit 1; }
list_json="$(python3 -c "$SSE_PARSER" < "$WORK/list.body")"
python3 -c 'import json,sys; names=sorted(t["name"] for t in json.loads(sys.argv[1])["result"]["tools"]); expected=sorted(["sandbox_create","sandbox_exec","sandbox_upload","sandbox_download","sandbox_status","sandbox_extend","sandbox_reset","sandbox_destroy","sandbox_ls","sandbox_jobs","sandbox_kill"]); assert names==expected, names' "$list_json"
echo "PASS: tools/list"

call_tool() {
  local id="$1" name="$2" args="$3" prefix="$4"
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"jsonrpc":"2.0","id":int(sys.argv[1]),"method":"tools/call","params":{"name":sys.argv[2],"arguments":json.loads(sys.argv[3])}}))' "$id" "$name" "$args")"
  local status
  status="$(post_rpc "$body" "$session" "$prefix")"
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

# 4. create
created="$(call_tool 3 sandbox_create '{}' "$WORK/create")"
sandbox_id="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["sandbox_id"])' "$created")"
echo "PASS: sandbox_create ($sandbox_id)"

cleanup_sandbox() {
  call_tool 20 sandbox_destroy '{}' "$WORK/destroy" >/dev/null 2>&1 || true
}
trap 'cleanup_sandbox; rm -rf "$WORK"' EXIT

# 5. exec
exec_out="$(call_tool 4 sandbox_exec '{"command":"echo smoke-ok && pwd","cwd":"/workspace","timeout":30}' "$WORK/exec")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["exit_code"]==0, d; assert "smoke-ok" in d["stdout"] and "/workspace" in d["stdout"], d' "$exec_out"
echo "PASS: sandbox_exec"

# 6. upload text + download
call_tool 5 sandbox_upload '{"path":"dir/smoke.txt","content":"hello smoke\n"}' "$WORK/upload" >/dev/null
downloaded="$(call_tool 6 sandbox_download '{"path":"dir/smoke.txt"}' "$WORK/download")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["encoding"]=="text" and d["content"]=="hello smoke\n", d' "$downloaded"
echo "PASS: sandbox_upload/sandbox_download"

# 7. path escape rejected as a tool error (HTTP 200 + isError true)
set +e
call_tool 7 sandbox_download '{"path":"../etc/passwd"}' "$WORK/escape" >/dev/null 2>&1
escape_rc=$?
set -e
[[ "$escape_rc" -ne 0 ]] || { echo "FAIL: traversal download unexpectedly succeeded" >&2; exit 1; }
echo "PASS: path traversal rejected"

# 8. status
status_out="$(call_tool 8 sandbox_status '{}' "$WORK/status")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["exists"] is True and d["last_exec"]["exit_code"]==0, d' "$status_out"
echo "PASS: sandbox_status"

# 9. destroy + idempotency
destroyed="$(call_tool 9 sandbox_destroy '{}' "$WORK/destroy")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["destroyed"] is True, d' "$destroyed"
destroyed_again="$(call_tool 10 sandbox_destroy '{}' "$WORK/destroy2")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["destroyed"] is False, d' "$destroyed_again"
echo "PASS: sandbox_destroy (idempotent)"
echo "RESULT: PASS"
