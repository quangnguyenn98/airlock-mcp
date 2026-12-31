#!/usr/bin/env bash
# Generic manual smoke test for exec output draining, truncation log retention,
# and unambiguous timeout classification.
#
# It verifies against a running sandbox-mcp server that:
#   - a command that prints a large amount and exits immediately still returns
#     full output up to the configured cap with truncated=true (websocket drain),
#   - a truncated exec retains a downloadable full log while a small exec
#     leaves no log file in /workspace/.airlock/exec,
#   - `bash -c 'exit 124'` reports exit_code=124 and timed_out=false,
#   - `bash -c 'exit 137'` reports exit_code=137 and timed_out=false,
#   - a command killed by the wrapper deadline reports timed_out=true with the
#     existing stderr timeout marker.
#
# This script mutates the server: it creates and destroys a real sandbox
# through the MCP endpoint. Run it only against a test environment after
# reviewing it. It is NOT run by `cargo test` or CI.
#
# Requires: curl, python3.
#
# Environment:
#   SANDBOX_MCP_URL          default http://127.0.0.1:8080/mcp (via port-forward)
#   SANDBOX_MCP_TOKEN        required bearer token
#   SANDBOX_MCP_MAX_OUTPUT_BYTES  server max_output_bytes (default 262144)
#
# Example:
#   kubectl -n sandbox-mcp port-forward svc/sandbox-mcp 8080:8080 &
#   SANDBOX_MCP_TOKEN=... ./tests/smoke/exec-robustness.sh
set -euo pipefail

URL="${SANDBOX_MCP_URL:-http://127.0.0.1:8080/mcp}"
TOKEN="${SANDBOX_MCP_TOKEN:?set SANDBOX_MCP_TOKEN to the bearer token}"
MAX_OUTPUT_BYTES="${SANDBOX_MCP_MAX_OUTPUT_BYTES:-262144}"
WORK="$(mktemp -d)"
SESSION=""
SANDBOX_ID=""
RPC_ID=0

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

call_tool_result() {
  local id="$1" name="$2" args="$3" prefix="$4"
  local body status response
  body="$(python3 -c 'import json,sys; print(json.dumps({"jsonrpc":"2.0","id":int(sys.argv[1]),"method":"tools/call","params":{"name":sys.argv[2],"arguments":json.loads(sys.argv[3])}}))' "$id" "$name" "$args")"
  status="$(post_rpc "$body" "$SESSION" "$prefix")"
  [[ "$status" == "200" ]] || { echo "FAIL: tools/call $name HTTP $status: $(cat "$prefix.body")" >&2; return 1; }
  response="$(python3 -c "$SSE_PARSER" < "$prefix.body")"
  python3 -c '
import json, sys
d = json.loads(sys.argv[1])
result = d["result"]
text = result["content"][0]["text"]
payload = json.loads(text)
print(json.dumps({"is_error": bool(result.get("isError")), "payload": payload}))
' "$response"
}

call_tool() {
  local id="$1" name="$2" args="$3" prefix="$4"
  local result
  result="$(call_tool_result "$id" "$name" "$args" "$prefix")"
  python3 -c '
import json, sys
r = json.loads(sys.argv[1])
if r["is_error"]:
    sys.stderr.write("tool error: " + json.dumps(r["payload"]) + "\n")
    sys.exit(1)
print(json.dumps(r["payload"]))
' "$result"
}

cleanup() {
  if [[ -n "$SESSION" && -n "$SANDBOX_ID" ]]; then
    RPC_ID=$((RPC_ID + 1))
    call_tool "$RPC_ID" sandbox_destroy "{\"sandbox_id\":\"$SANDBOX_ID\"}" "$WORK/cleanup" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# initialize + notifications/initialized
RPC_ID=$((RPC_ID + 1))
init_body="{\"jsonrpc\":\"2.0\",\"id\":${RPC_ID},\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"sandbox-mcp-exec-smoke\",\"version\":\"0.1.0\"}}}"
status="$(post_rpc "$init_body" "" "$WORK/init")"
[[ "$status" == "200" ]] || { echo "FAIL: initialize HTTP $status: $(cat "$WORK/init.body")" >&2; exit 1; }
SESSION="$(awk 'BEGIN{IGNORECASE=1} /^mcp-session-id:/ {gsub("\r",""); print $2}' "$WORK/init.headers" | tail -n1)"
[[ -n "$SESSION" ]] || { echo "FAIL: no Mcp-Session-Id header" >&2; exit 1; }
status="$(post_rpc '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' "$SESSION" "$WORK/notify")"
[[ "$status" == "202" || "$status" == "200" || "$status" == "204" ]] || { echo "FAIL: notifications/initialized HTTP $status" >&2; exit 1; }
echo "PASS: initialize"

# Create a sandbox for this script and destroy it on exit.
RPC_ID=$((RPC_ID + 1))
created="$(call_tool "$RPC_ID" sandbox_create '{"label":"exec-robustness-smoke"}' "$WORK/create")"
SANDBOX_ID="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["sandbox_id"])' "$created")"
if [[ -z "$SANDBOX_ID" ]]; then
  echo "FAIL: sandbox_create returned no sandbox_id" >&2
  exit 1
fi
echo "PASS: sandbox_create ($SANDBOX_ID, max_output_bytes=$MAX_OUTPUT_BYTES)"

# 1. Immediate large-output exit: late frames must be drained up to the cap.
LARGE_TOTAL=$((MAX_OUTPUT_BYTES + 4096))
large_cmd="python3 -c \"import sys; sys.stdout.write('x' * $LARGE_TOTAL)\""
large_args="$(python3 -c 'import json,sys; print(json.dumps({"sandbox_id":sys.argv[1],"command":sys.argv[2],"timeout":30}))' "$SANDBOX_ID" "$large_cmd")"
RPC_ID=$((RPC_ID + 1))
large_out="$(call_tool "$RPC_ID" sandbox_exec "$large_args" "$WORK/exec-large")"
LOG_PATH="$(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
limit = int(sys.argv[2])
assert d["exit_code"] == 0, d
assert d["timed_out"] is False, d
assert d["truncated"] is True, d
assert len(d["stdout"]) >= limit, (len(d["stdout"]), limit)
assert d.get("log_path"), d
print(d["log_path"])
' "$large_out" "$MAX_OUTPUT_BYTES")"
echo "PASS: immediate large-output exit returned full output up to cap (log_path=$LOG_PATH)"

# 2. The retained truncated log is downloadable in full.
download_args="$(python3 -c 'import json,sys; print(json.dumps({"sandbox_id":sys.argv[1],"path":sys.argv[2]}))' "$SANDBOX_ID" "$LOG_PATH")"
RPC_ID=$((RPC_ID + 1))
downloaded="$(call_tool "$RPC_ID" sandbox_download "$download_args" "$WORK/download-log")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["size_bytes"] >= int(sys.argv[2]), d["size_bytes"]
assert len(d["content"]) >= int(sys.argv[2]), len(d["content"])
' "$downloaded" "$LARGE_TOTAL"
echo "PASS: truncated exec log is downloadable in full"

# 3. A small exec leaves no log file in /workspace/.airlock/exec.
RPC_ID=$((RPC_ID + 1))
before_ls="$(call_tool "$RPC_ID" sandbox_ls '{"path":".airlock/exec"}' "$WORK/ls-before")"
before_count="$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])["entries"]))' "$before_ls")"
small_args="$(python3 -c 'import json,sys; print(json.dumps({"sandbox_id":sys.argv[1],"command":"echo small","timeout":15}))' "$SANDBOX_ID")"
RPC_ID=$((RPC_ID + 1))
small_out="$(call_tool "$RPC_ID" sandbox_exec "$small_args" "$WORK/exec-small")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["exit_code"] == 0, d
assert d["truncated"] is False, d
assert d.get("log_path") is None, d
' "$small_out"
RPC_ID=$((RPC_ID + 1))
after_ls="$(call_tool "$RPC_ID" sandbox_ls '{"path":".airlock/exec"}' "$WORK/ls-after")"
python3 -c '
import json, sys
before = json.loads(sys.argv[1])["entries"]
after = json.loads(sys.argv[2])["entries"]
assert len(after) == len(before), (before, after)
' "$before_ls" "$after_ls"
echo "PASS: small exec leaves no exec log file and truncated log remains"

# 4. Natural exit 124 is not classified as a timeout.
exit124_args="$(python3 -c 'import json,sys; print(json.dumps({"sandbox_id":sys.argv[1],"command":"bash -c '\''exit 124'\''","timeout":15}))' "$SANDBOX_ID")"
RPC_ID=$((RPC_ID + 1))
exit124_out="$(call_tool "$RPC_ID" sandbox_exec "$exit124_args" "$WORK/exec-124")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["exit_code"] == 124, d
assert d["timed_out"] is False, d
' "$exit124_out"
echo "PASS: natural exit 124 reports timed_out=false"

# 5. Exit 137 (for example OOM/SIGKILL) is not classified as a timeout.
exit137_args="$(python3 -c 'import json,sys; print(json.dumps({"sandbox_id":sys.argv[1],"command":"bash -c '\''exit 137'\''","timeout":15}))' "$SANDBOX_ID")"
RPC_ID=$((RPC_ID + 1))
exit137_out="$(call_tool "$RPC_ID" sandbox_exec "$exit137_args" "$WORK/exec-137")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["exit_code"] == 137, d
assert d["timed_out"] is False, d
' "$exit137_out"
echo "PASS: exit 137 reports timed_out=false"

# 6. Wrapper-enforced deadline reports timed_out=true with the stderr marker.
sleep_args="$(python3 -c 'import json,sys; print(json.dumps({"sandbox_id":sys.argv[1],"command":"sleep 30","timeout":1}))' "$SANDBOX_ID")"
RPC_ID=$((RPC_ID + 1))
sleep_out="$(call_tool "$RPC_ID" sandbox_exec "$sleep_args" "$WORK/exec-timeout")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["timed_out"] is True, d
assert d["exit_code"] == 124, d
assert "[command timed out after 1s]" in d["stderr"], d
assert "x" not in d["stdout"], d
' "$sleep_out"
echo "PASS: sleep with short timeout reports timed_out=true"

echo "RESULT: PASS"
