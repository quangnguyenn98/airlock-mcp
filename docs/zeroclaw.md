# Using sandbox-mcp with ZeroClaw (generic example)

ZeroClaw is one MCP client known to work with `sandbox-mcp`'s Streamable HTTP
endpoint. This page is an unaffiliated example; confirm field names and limits
against the ZeroClaw version you run.

## What was verified

With ZeroClaw v0.9.1's `transport = "http"` client:

- Client requests are JSON-RPC POSTs with
  `Accept: application/json, text/event-stream` and `Content-Type:
  application/json`.
- `initialize` negotiates protocol version `2024-11-05`. `rmcp`'s Streamable
  HTTP server in legacy-session mode returns a `Mcp-Session-Id` response
  header and `text/event-stream` (SSE) framing. The client reads
  `Mcp-Session-Id`, sends it on later requests, and parses the first JSON-RPC
  message event from the SSE stream.
- `notifications/initialized` is sent without an `id`; the server answers `202
  Accepted` with an empty body, which the client accepts.
- If a session is stale (server restart or session timeout), the server answers
  `404` and the client resets its session and re-initializes.
- MCP session ids are connection-level, not per conversation, so all sessions
  share the server's active sandbox map. `SANDBOX_MCP_MAX_SANDBOXES` defaults
  to `1` (single active sandbox; `sandbox_create` returns it with
  `created=false`); values `2..=16` let each `sandbox_create` add a new sandbox
  up to capacity (`SANDBOX_LIMIT` when full). When one sandbox is active,
  tools may omit `sandbox_id`; when multiple are active, always pass
  `sandbox_id` (omitting it returns `AMBIGUOUS_SANDBOX` with the active count
  and ids), use `sandbox_list` to enumerate active sandboxes, and destroy
  sandboxes when tasks finish. Across a server restart the client can
  re-initialize its MCP session and keep using the same `sandbox_id`;
  `sandbox_status` reports `adopted: true` for a re-adopted sandbox
  (`last_exec` is null until the next exec), and up to `max_sandboxes` newest
  surviving sandboxes are re-adopted.
- `sandbox_create` accepts `network: "public"` (default; DNS and public
  internet with private/metadata ranges blocked) or `network: "none"` (no
  egress at all, including DNS). The mode is immutable for the sandbox
  lifetime; `sandbox_reset` creates a fresh empty sandbox with the same label
  and network mode, and `sandbox_extend` explicitly extends the idle TTL.
- Tool names registered in ZeroClaw are `<server_name>__<tool_name>`, for
  example `sandbox_personal__sandbox_exec` (separator is `__`).
- The client's `max_response_bytes` caps the response body. Binary
  `sandbox_download` results return an MCP embedded resource blob (base64 on the
  wire, ~4/3 of the file size plus JSON metadata). With the default 2 MiB file
  cap, `4194304` (4 MiB) is sufficient. ZeroClaw v0.9.1 materializes embedded
  resource blobs into the workspace as attachments (up to 10 MiB per file and
  aggregate) without putting base64 into the model context; to transfer files up
  to 10 MiB, raise `SANDBOX_MCP_MAX_FILE_BYTES` and `SANDBOX_MCP_MAX_REQUEST_BYTES`
  to fit base64 and set `max_response_bytes = 16777216` (16 MiB).
- ZeroClaw validates `tool_timeout_secs` with a maximum of **600 seconds**.
  `sandbox_exec` itself allows up to 600 s, so a command that runs the full
  600 s can hit the client timeout before the server replies. Either keep
  commands at roughly 590 s or less, or lower
  `SANDBOX_MCP_EXEC_MAX_TIMEOUT_SECS` (for example to 570) so the server
  always returns before the client gives up.

## Client-side path guard

ZeroClaw's host path guard scans the entire `sandbox_exec` `command` string
before sending it, so absolute paths such as `/workspace/...`, `/usr/bin/...`,
or `/proc/...` in a command are blocked client-side even though they would be
valid inside the sandbox. Use relative paths and a working directory under
`/workspace` instead: set the `cwd` argument to a relative path such as `"src"`
(or `cd` to a relative directory) and run `ls`, `./script.sh`, and similar
relative commands rather than `ls /workspace/src`.

## Example configuration (placeholders only)

Add a server definition, a bundle that grants it, and a grant on your agent.
Keep the token out of git: inject it with your secret templating mechanism or
an environment substitution step. `headers` is treated as secret by ZeroClaw.

```toml
[[mcp.servers]]
name = "sandbox_personal"          # tools appear as sandbox_personal__sandbox_*
transport = "http"
url = "http://sandbox-mcp:8080/mcp" # or http://sandbox-mcp.<namespace>.svc.cluster.local:8080/mcp
tool_timeout_secs = 600            # client maximum; see note above
max_response_bytes = 4194304       # 4 MiB: fits a 2 MiB binary download as an embedded resource (raise for larger caps)

[mcp.servers.headers]
Authorization = "Bearer {{ .sandbox_mcp_token }}"   # replace with your templating/secret mechanism

[mcp_bundles.personal_sandbox]
servers = ["sandbox_personal"]

[agents.default]
# Keep your existing bundles; add personal_sandbox.
mcp_bundles = ["personal_sandbox"]
```

Tool names you may want in a risk profile's `auto_approve` list (confirm the
schema for your ZeroClaw version):

```toml
[risk_profiles.default]
auto_approve = [
  "sandbox_personal__sandbox_create",
  "sandbox_personal__sandbox_exec",
  "sandbox_personal__sandbox_upload",
  "sandbox_personal__sandbox_download",
  "sandbox_personal__sandbox_status",
  "sandbox_personal__sandbox_list",
  "sandbox_personal__sandbox_extend",
  "sandbox_personal__sandbox_reset",
  "sandbox_personal__sandbox_destroy",
]
```

A full placeholder file is in
[examples/zeroclaw-config.toml](../examples/zeroclaw-config.toml).

## Network and auth checklist

- Create the `sandbox-mcp-token` Secret in the `sandbox-mcp` namespace (key
  `token`) and inject the same value into the ZeroClaw config template. This
  single-token setup is unchanged and authenticates as implicit id `default`.
  For per-client identities/limits, configure `SANDBOX_MCP_TOKENS_FILE` or
  `SANDBOX_MCP_TOKENS` instead (mutually exclusive with `SANDBOX_MCP_TOKEN`)
  and give ZeroClaw its token from that JSON; rotation requires a server pod
  restart. If the server returns `429` with `Retry-After`, the client should
  back off and retry after the indicated seconds.
- Label the ZeroClaw Pod with `sandbox-mcp.io/client: "true"` so the
  `sandbox-mcp` NetworkPolicy allows ingress on port 8080.
- Keep the sandbox-mcp Service ClusterIP; do not expose it outside the
  cluster. It is HTTP inside the cluster and relies on NetworkPolicy plus the
  bearer token.
- Granting `sandbox_exec` auto-approval lets the model run arbitrary commands
  by design. The sandbox has no credentials or private network access, but the
  default `network: "public"` mode does have public internet access. Pass
  `network: "none"` on `sandbox_create` when the task should have no network
  egress (including DNS). Review your risk profile and agent policy;
  `sandbox_reset` is destructive and starts an empty workspace.
- ZeroClaw's own workspace/PVC is never mounted into the sandbox; move files
  explicitly with `sandbox_upload` / `sandbox_download`.

## Generic MCP client example

Any MCP Streamable HTTP client that supports custom headers works:

```json
{
  "mcpServers": {
    "sandbox": {
      "type": "http",
      "url": "http://sandbox-mcp.sandbox-mcp.svc.cluster.local:8080/mcp",
      "headers": {
        "Authorization": "Bearer <SANDBOX_MCP_TOKEN>"
      }
    }
  }
}
```

The server name is chosen by the client; the tools are always
`sandbox_create`, `sandbox_exec`, `sandbox_upload`, `sandbox_download`,
`sandbox_status`, `sandbox_list`, `sandbox_extend`, `sandbox_reset`,
`sandbox_destroy`, `sandbox_ls`, `sandbox_jobs`, and `sandbox_kill`.
