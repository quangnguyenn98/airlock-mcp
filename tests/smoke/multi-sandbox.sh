#!/usr/bin/env bash
# Generic manual smoke test for multi-sandbox concurrency.
#
# It verifies against a running server configured with
# SANDBOX_MCP_MAX_SANDBOXES>=2 that:
#   - creating two sandboxes returns distinct ids,
#   - sandbox_list returns both with max_sandboxes >= 2,
#   - omitted sandbox_id on exec/status returns AMBIGUOUS_SANDBOX,
#   - exec/destroy with an explicit sandbox_id works,
#   - destroying one sandbox leaves the other active,
#   - creating past max_sandboxes returns SANDBOX_LIMIT.
#
# This script mutates the cluster/test server: it creates and destroys real
# sandboxes through the MCP endpoint. Run it only against a test environment
# after reviewing it. It is NOT run by `cargo test` or CI.
#
# Requires: curl, python3.
#
# Environment:
#   SANDBOX_MCP_URL    default http://127.0.0.1:8080/mcp (e.g. via port-forward)
#   SANDBOX_MCP_TOKEN  required bearer token
#
# Example (server configured with SANDBOX_MCP_MAX_SANDBOXES=2 or higher):
#   kubectl -n sandbox-mcp port-forward svc/sandbox-mcp 8080:8080 &
#   SANDBOX_MCP_TOKEN=... ./tests/smoke/multi-sandbox.sh
set -euo pipefail

URL="${SANDBOX_MCP_URL:-http://127.0.0.1:8080/mcp}"
TOKEN="${SANDBOX_MCP_TOKEN:?set SANDBOX_MCP_TOKEN to the bearer token}"
WORK="$(mktemp -d)"
SESSION=""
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

call_tool_error() {
  local id="$1" name="$2" args="$3" prefix="$4"
  local result
  result="$(call_tool_result "$id" "$name" "$args" "$prefix")"
  python3 -c '
import json, sys
r = json.loads(sys.argv[1])
if not r["is_error"]:
    sys.stderr.write("expected tool error but got: " + json.dumps(r["payload"]) + "\n")
    sys.exit(1)
print(json.dumps(r["payload"]))
' "$result"
}

track_id() {
  printf '%s\n' "$1" >> "$WORK/ids"
}

cleanup() {
  if [[ -n "$SESSION" && -f "$WORK/ids" ]]; then
    while IFS= read -r id; do
      [[ -n "$id" ]] || continue
      RPC_ID=$((RPC_ID + 1))
      call_tool "$RPC_ID" sandbox_destroy "{\"sandbox_id\":\"$id\"}" "$WORK/cleanup" >/dev/null 2>&1 || true
    done < "$WORK/ids"
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# initialize + notifications/initialized
RPC_ID=$((RPC_ID + 1))
init_body="{\"jsonrpc\":\"2.0\",\"id\":${RPC_ID},\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"sandbox-mcp-multi-smoke\",\"version\":\"0.1.0\"}}}"
status="$(post_rpc "$init_body" "" "$WORK/init")"
[[ "$status" == "200" ]] || { echo "FAIL: initialize HTTP $status: $(cat "$WORK/init.body")" >&2; exit 1; }
SESSION="$(awk 'BEGIN{IGNORECASE=1} /^mcp-session-id:/ {gsub("\r",""); print $2}' "$WORK/init.headers" | tail -n1)"
[[ -n "$SESSION" ]] || { echo "FAIL: no Mcp-Session-Id header" >&2; exit 1; }
status="$(post_rpc '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' "$SESSION" "$WORK/notify")"
[[ "$status" == "202" || "$status" == "200" || "$status" == "204" ]] || { echo "FAIL: notifications/initialized HTTP $status" >&2; exit 1; }
echo "PASS: initialize"

# Read the configured capacity from sandbox_list.
RPC_ID=$((RPC_ID + 1))
initial="$(call_tool "$RPC_ID" sandbox_list '{}' "$WORK/list-initial")"
initial_count="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["count"])' "$initial")"
max_sandboxes="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["max_sandboxes"])' "$initial")"
if [[ "$max_sandboxes" -lt 2 ]]; then
  echo "FAIL: server max_sandboxes=$max_sandboxes; configure SANDBOX_MCP_MAX_SANDBOXES>=2" >&2
  exit 2
fi
available=$((max_sandboxes - initial_count))
if [[ "$available" -lt 2 ]]; then
  echo "FAIL: need at least 2 free sandbox slots (max_sandboxes=$max_sandboxes, active=$initial_count)" >&2
  exit 1
fi
if [[ "$initial_count" -gt 0 ]]; then
  echo "WARN: $initial_count pre-existing active sandbox(es) present; testing around them" >&2
fi
echo "server max_sandboxes=$max_sandboxes initial_active=$initial_count"

# Create two sandboxes and verify distinct ids.
RPC_ID=$((RPC_ID + 1))
created1="$(call_tool "$RPC_ID" sandbox_create '{"label":"multi-smoke-1"}' "$WORK/create1")"
id1="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["created"] is True and d["label"]=="multi-smoke-1", d; print(d["sandbox_id"])' "$created1")"
track_id "$id1"
RPC_ID=$((RPC_ID + 1))
created2="$(call_tool "$RPC_ID" sandbox_create '{"label":"multi-smoke-2"}' "$WORK/create2")"
id2="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["created"] is True and d["label"]=="multi-smoke-2", d; print(d["sandbox_id"])' "$created2")"
track_id "$id2"
[[ "$id1" != "$id2" ]] || { echo "FAIL: sandbox_create returned duplicate id $id1" >&2; exit 1; }
echo "PASS: sandbox_create created two distinct sandboxes ($id1, $id2)"

# List must contain both sandboxes.
RPC_ID=$((RPC_ID + 1))
listed="$(call_tool "$RPC_ID" sandbox_list '{}' "$WORK/list-two")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
id1, id2 = sys.argv[2], sys.argv[3]
assert d["max_sandboxes"] >= 2, d
entries = {entry["sandbox_id"]: entry for entry in d["sandboxes"]}
assert id1 in entries and id2 in entries, entries
assert entries[id1]["label"] == "multi-smoke-1", entries[id1]
assert entries[id2]["label"] == "multi-smoke-2", entries[id2]
assert entries[id1]["exists"] is True and entries[id2]["exists"] is True, entries
assert d["count"] == len(d["sandboxes"]), d
' "$listed" "$id1" "$id2"
echo "PASS: sandbox_list returns both sandboxes"

# Omitted sandbox_id on exec/status must be ambiguous while multiple exist.
RPC_ID=$((RPC_ID + 1))
ambiguous_exec="$(call_tool_error "$RPC_ID" sandbox_exec '{"command":"echo ambiguous","timeout":15}' "$WORK/amb-exec")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
err = d["error"]
assert err["code"] == "AMBIGUOUS_SANDBOX", d
msg = err["message"]
assert sys.argv[2] in msg and sys.argv[3] in msg, msg
' "$ambiguous_exec" "$id1" "$id2"
RPC_ID=$((RPC_ID + 1))
ambiguous_status="$(call_tool_error "$RPC_ID" sandbox_status '{}' "$WORK/amb-status")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["error"]["code"]=="AMBIGUOUS_SANDBOX", d' "$ambiguous_status"
echo "PASS: omitted sandbox_id returns AMBIGUOUS_SANDBOX on exec/status"

# Explicit sandbox_id exec works.
RPC_ID=$((RPC_ID + 1))
exec1="$(call_tool "$RPC_ID" sandbox_exec "{\"sandbox_id\":\"$id1\",\"command\":\"echo multi-smoke-ok\",\"timeout\":15}" "$WORK/exec1")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["sandbox_id"] == sys.argv[2], d
assert d["exit_code"] == 0, d
assert "multi-smoke-ok" in d["stdout"], d
' "$exec1" "$id1"
echo "PASS: explicit sandbox_id exec works"

# Fill remaining capacity, then verify SANDBOX_LIMIT on one more create.
fill_index=0
while true; do
  RPC_ID=$((RPC_ID + 1))
  current="$(call_tool "$RPC_ID" sandbox_list '{}' "$WORK/list-fill-$fill_index")"
  count="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["count"])' "$current")"
  if [[ "$count" -ge "$max_sandboxes" ]]; then
    break
  fi
  fill_index=$((fill_index + 1))
  RPC_ID=$((RPC_ID + 1))
  filled="$(call_tool "$RPC_ID" sandbox_create "{\"label\":\"multi-smoke-fill-$fill_index\"}" "$WORK/create-fill-$fill_index")"
  filled_id="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["created"] is True, d; print(d["sandbox_id"])' "$filled")"
  track_id "$filled_id"
  [[ "$fill_index" -le 16 ]] || { echo "FAIL: capacity fill loop did not converge" >&2; exit 1; }
done
RPC_ID=$((RPC_ID + 1))
limit_err="$(call_tool_error "$RPC_ID" sandbox_create '{"label":"multi-smoke-over-limit"}' "$WORK/create-limit")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["error"]["code"]=="SANDBOX_LIMIT", d' "$limit_err"
echo "PASS: sandbox_create returns SANDBOX_LIMIT at max_sandboxes=$max_sandboxes"

# Destroy one explicit sandbox; the other must remain.
RPC_ID=$((RPC_ID + 1))
destroyed="$(call_tool "$RPC_ID" sandbox_destroy "{\"sandbox_id\":\"$id1\"}" "$WORK/destroy1")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["sandbox_id"] == sys.argv[2], d
assert d["existed"] is True and d["destroyed"] is True, d
' "$destroyed" "$id1"
RPC_ID=$((RPC_ID + 1))
after_destroy="$(call_tool "$RPC_ID" sandbox_list '{}' "$WORK/list-after-destroy")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
id1, id2 = sys.argv[2], sys.argv[3]
ids = [entry["sandbox_id"] for entry in d["sandboxes"]]
assert id1 not in ids, ids
assert id2 in ids, ids
assert d["count"] == len(ids), d
' "$after_destroy" "$id1" "$id2"
RPC_ID=$((RPC_ID + 1))
exec2="$(call_tool "$RPC_ID" sandbox_exec "{\"sandbox_id\":\"$id2\",\"command\":\"echo survivor-ok\",\"timeout\":15}" "$WORK/exec2")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["sandbox_id"] == sys.argv[2] and d["exit_code"] == 0, d
assert "survivor-ok" in d["stdout"], d
' "$exec2" "$id2"
echo "PASS: destroying one sandbox leaves the other usable"

echo "RESULT: PASS"
