#!/usr/bin/env bash
# Generic manual smoke test for per-sandbox network modes.
# It creates a real `network: "none"` sandbox through the MCP server and checks
# that public internet and DNS egress fail, then destroys it and creates a
# `network: "public"` sandbox and checks DNS plus public internet egress work.
#
# This script mutates the cluster (it creates and destroys sandboxes through a
# running sandbox-mcp deployment). Run it only against a test cluster after
# reviewing it. It is NOT run by `cargo test` or CI.
#
# Requires: curl, python3 (used by the embedded MCP client and inside the
# sandbox image), and an MCP endpoint reachable after creation.
#
# Environment:
#   SANDBOX_MCP_URL    default http://127.0.0.1:8080/mcp (e.g. via port-forward)
#   SANDBOX_MCP_TOKEN  required bearer token
#   SKIP_PUBLIC_EGRESS set to 1 to skip the public HTTPS egress check (DNS is
#                      still checked in public mode)
#
# Example:
#   kubectl -n sandbox-mcp port-forward svc/sandbox-mcp 8080:8080 &
#   SANDBOX_MCP_TOKEN=... ./tests/smoke/network.sh
set -euo pipefail

URL="${SANDBOX_MCP_URL:-http://127.0.0.1:8080/mcp}"
TOKEN="${SANDBOX_MCP_TOKEN:?set SANDBOX_MCP_TOKEN to the bearer token}"
WORK="$(mktemp -d)"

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

session=""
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

cleanup() {
  if [[ -n "$session" ]]; then
    call_tool 99 sandbox_destroy '{}' "$WORK/cleanup" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# initialize + notifications/initialized
init_body='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"sandbox-mcp-network-smoke","version":"0.1.0"}}}'
status="$(post_rpc "$init_body" "" "$WORK/init")"
[[ "$status" == "200" ]] || { echo "FAIL: initialize HTTP $status: $(cat "$WORK/init.body")" >&2; exit 1; }
session="$(awk 'BEGIN{IGNORECASE=1} /^mcp-session-id:/ {gsub("\r",""); print $2}' "$WORK/init.headers" | tail -n1)"
[[ -n "$session" ]] || { echo "FAIL: no Mcp-Session-Id header" >&2; exit 1; }
status="$(post_rpc '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' "$session" "$WORK/notify")"
[[ "$status" == "202" || "$status" == "200" || "$status" == "204" ]] || { echo "FAIL: notifications/initialized HTTP $status" >&2; exit 1; }

failures=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

run_cmd() {
  local id="$1" command="$2" prefix="$3"
  local args
  args="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1], "timeout": 15}))' "$command")"
  call_tool "$id" sandbox_exec "$args" "$prefix"
}

check_exit() {
  local id="$1" expected="$2" name="$3" command="$4"
  local out code
  if ! out="$(run_cmd "$id" "$command" "$WORK/exec-$id")"; then
    fail "$name (sandbox_exec failed)"
    return
  fi
  code="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("exit_code"))' "$out")"
  if [[ "$expected" == "zero" && "$code" == "0" ]]; then
    pass "$name"
  elif [[ "$expected" == "nonzero" && "$code" != "0" ]]; then
    pass "$name"
  else
    fail "$name (exit_code=$code)"
  fi
}

# 1. network: none must block DNS and public internet egress.
none_created="$(call_tool 2 sandbox_create '{"label":"network-none-smoke","network":"none"}' "$WORK/create-none")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["created"] is True and d["network"]=="none", d' "$none_created"
echo "PASS: sandbox_create network=none"
check_exit 3 nonzero "none: DNS lookup blocked" 'python3 -c "import socket; socket.getaddrinfo(\"example.com\", 443)"'
check_exit 4 nonzero "none: public HTTPS blocked" 'curl -sS --max-time 5 -o /dev/null https://example.com/'
check_exit 5 nonzero "none: direct public IP blocked" 'curl -sS --max-time 5 -o /dev/null http://1.1.1.1/'

destroyed="$(call_tool 6 sandbox_destroy '{}' "$WORK/destroy-none")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["destroyed"] is True, d' "$destroyed"
echo "PASS: sandbox_destroy network=none"

# 2. network: public must allow DNS and (optionally checked) public internet.
public_created="$(call_tool 7 sandbox_create '{"label":"network-public-smoke","network":"public"}' "$WORK/create-public")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["created"] is True and d["network"]=="public", d' "$public_created"
echo "PASS: sandbox_create network=public"
check_exit 8 zero "public: DNS resolves example.com" 'python3 -c "import socket; socket.getaddrinfo(\"example.com\", 443)"'
if [[ "${SKIP_PUBLIC_EGRESS:-0}" != "1" ]]; then
  check_exit 9 zero "public: HTTPS egress example.com" 'curl -sS --max-time 10 -o /dev/null https://example.com/'
fi
destroyed="$(call_tool 10 sandbox_destroy '{}' "$WORK/destroy-public")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["destroyed"] is True, d' "$destroyed"
echo "PASS: sandbox_destroy network=public"

echo "---"
if [[ "$failures" -eq 0 ]]; then
  echo "RESULT: PASS (all network mode checks passed)"
  exit 0
else
  echo "RESULT: FAIL ($failures check(s) failed)" >&2
  exit 1
fi
