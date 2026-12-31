//! Compatibility test mirroring `ZeroClaw` v0.9.1's `transport = "http"` client:
//! JSON-RPC POSTs with `Accept: application/json, text/event-stream`, SSE
//! response parsing, `Mcp-Session-Id` propagation, notification handling, and
//! protocol version `2024-11-05` negotiation.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use sandbox_mcp::auth::{BearerToken, TokenSet};
use sandbox_mcp::backend::{
    ExecResult, ExistingSandbox, NetworkMode, ResourceLimits, fake::FakeBackend,
};
use sandbox_mcp::manager::{ManagerConfig, SandboxManager};
use sandbox_mcp::metrics::Metrics;
use sandbox_mcp::rate_limit::RateLimiter;
use sandbox_mcp::server::{build_router_with_auth, metrics_router};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const TOKEN: &str = "integration-test-token-0123456789";

struct TestServer {
    base_url: String,
    metrics_url: String,
    backend: Arc<FakeBackend>,
    metrics: Arc<Metrics>,
    handle: tokio::task::JoinHandle<()>,
    metrics_handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
        self.metrics_handle.abort();
    }
}

async fn spawn_server() -> TestServer {
    spawn_server_with(Arc::new(FakeBackend::new()), false).await
}

async fn spawn_server_with(backend: Arc<FakeBackend>, adopt: bool) -> TestServer {
    spawn_server_with_config(backend, adopt, 1).await
}

async fn spawn_server_with_config(
    backend: Arc<FakeBackend>,
    adopt: bool,
    max_sandboxes: usize,
) -> TestServer {
    let tokens = TokenSet::single(BearerToken::new(TOKEN).unwrap());
    let limits = tokens.effective_limits(0);
    spawn_server_with_auth(backend, adopt, max_sandboxes, tokens, &limits).await
}

async fn spawn_server_with_auth(
    backend: Arc<FakeBackend>,
    adopt: bool,
    max_sandboxes: usize,
    tokens: TokenSet,
    rate_limits: &[u32],
) -> TestServer {
    spawn_server_with_auth_limits(
        backend,
        adopt,
        max_sandboxes,
        tokens,
        rate_limits,
        sandbox_mcp::auth::DEFAULT_AUTH_FAILURE_RATE_LIMIT_PER_MIN,
    )
    .await
}

async fn spawn_server_with_auth_limits(
    backend: Arc<FakeBackend>,
    adopt: bool,
    max_sandboxes: usize,
    tokens: TokenSet,
    rate_limits: &[u32],
    auth_failure_limit: u32,
) -> TestServer {
    let config = ManagerConfig {
        idle_ttl: Duration::from_mins(30),
        max_lifetime: Duration::from_hours(4),
        cleanup_interval: Duration::from_secs(30),
        exec_default_timeout: Duration::from_secs(120),
        exec_max_timeout: Duration::from_secs(600),
        max_output_bytes: 262_144,
        max_file_bytes: 2 * 1024 * 1024,
        max_jobs: 8,
        max_sandboxes,
        limits: ResourceLimits::default(),
    };
    let metrics = Arc::new(Metrics::new().unwrap());
    let manager = SandboxManager::new(Arc::clone(&backend) as _, config, Arc::clone(&metrics));
    if adopt {
        manager.adopt_existing().await.unwrap();
    }
    let app = build_router_with_auth(
        manager,
        Arc::new(tokens),
        Arc::new(RateLimiter::with_auth_failure_limit(
            rate_limits,
            auth_failure_limit,
        )),
        Arc::clone(&metrics),
        Arc::new(AtomicBool::new(true)),
        vec!["localhost".into(), "127.0.0.1".into()],
        8 * 1024 * 1024,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let metrics_app = metrics_router(Arc::clone(&metrics));
    let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let metrics_handle = tokio::spawn(async move {
        let _ = axum::serve(metrics_listener, metrics_app).await;
    });
    TestServer {
        base_url: format!("http://{addr}"),
        metrics_url: format!("http://{metrics_addr}/metrics"),
        backend,
        metrics,
        handle,
        metrics_handle,
    }
}

/// Extract the first JSON-RPC response (an object without a `method` field)
/// from an SSE body, like `ZeroClaw`'s `read_first_jsonrpc_from_sse_response`.
fn first_jsonrpc_from_sse(body: &str) -> Value {
    let mut current_data: Vec<&str> = Vec::new();
    let mut events: Vec<Vec<&str>> = Vec::new();
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if !current_data.is_empty() {
                events.push(std::mem::take(&mut current_data));
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            current_data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if !current_data.is_empty() {
        events.push(current_data);
    }
    for data in events {
        let joined = data.join("\n");
        let trimmed = joined.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(trimmed)
            && value.get("method").is_none()
        {
            return value;
        }
    }
    panic!("no JSON-RPC response found in SSE body: {body}");
}

async fn parse_response(
    response: reqwest::Response,
) -> (StatusCode, reqwest::header::HeaderMap, String) {
    let status = response.status();
    let headers = response.headers().clone();
    let body = tokio::time::timeout(Duration::from_secs(10), response.text())
        .await
        .expect("response body timed out")
        .unwrap();
    (status, headers, body)
}

async fn post(
    client: &Client,
    url: &str,
    body: &Value,
    session: Option<&str>,
    token: Option<&str>,
) -> (StatusCode, reqwest::header::HeaderMap, String) {
    let mut request = client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body.to_string());
    if let Some(session) = session {
        request = request.header("Mcp-Session-Id", session);
    }
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    parse_response(request.send().await.unwrap()).await
}

async fn tool_call(
    client: &Client,
    url: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: Value,
) -> (bool, Value) {
    let (status, _, body) = post(
        client,
        url,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        }),
        Some(session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "tool call {name}: {body}");
    let response = first_jsonrpc_from_sse(&body);
    let result = &response["result"];
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"].as_str().expect("text content");
    let payload: Value = serde_json::from_str(text).expect("tool content is JSON");
    (is_error, payload)
}

#[tokio::test]
async fn zeroclaw_http_transport_handshake_and_tool_flow() {
    let server = spawn_server().await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);

    // 1. initialize with protocol version 2024-11-05 exactly like ZeroClaw.
    let (status, headers, body) = post(
        &client,
        &url,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"resources": {}, "prompts": {}},
                "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
            }
        }),
        None,
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream")),
        "expected SSE framing for legacy protocol"
    );
    let session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    let response = first_jsonrpc_from_sse(&body);
    assert_eq!(response["id"], 1);
    assert_eq!(response["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(response["result"]["serverInfo"]["name"], "sandbox-mcp");
    assert!(response["result"]["capabilities"]["tools"].is_object());

    // 2. notifications/initialized: no id, expects 2xx and ignores body.
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    // 3. tools/list over the established session.
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response = first_jsonrpc_from_sse(&body);
    assert_eq!(response["id"], 2);
    let tools = response["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "sandbox_create",
            "sandbox_exec",
            "sandbox_upload",
            "sandbox_download",
            "sandbox_status",
            "sandbox_extend",
            "sandbox_reset",
            "sandbox_destroy",
            "sandbox_ls",
            "sandbox_jobs",
            "sandbox_kill",
            "sandbox_list"
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
    }
    let reset_tool = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_reset")
        .unwrap();
    assert_eq!(reset_tool["annotations"]["destructiveHint"], true);
    assert_eq!(reset_tool["annotations"]["idempotentHint"], false);
    let extend_tool = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_extend")
        .unwrap();
    assert_eq!(extend_tool["annotations"]["destructiveHint"], false);
    assert_ne!(extend_tool["annotations"]["readOnlyHint"], true);
    let list_tool = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_list")
        .unwrap();
    assert_eq!(list_tool["annotations"]["readOnlyHint"], true);
    assert_ne!(list_tool["annotations"]["destructiveHint"], true);
    let create_tool = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_create")
        .unwrap();
    assert_eq!(
        create_tool["inputSchema"]["$defs"]["NetworkMode"]["oneOf"][0]["const"],
        "public"
    );
    assert_eq!(
        create_tool["inputSchema"]["$defs"]["NetworkMode"]["oneOf"][1]["const"],
        "none"
    );

    // 4. create.
    let (is_error, created) = tool_call(
        &client,
        &url,
        &session,
        3,
        "sandbox_create",
        json!({"label": "compat"}),
    )
    .await;
    assert!(!is_error);
    let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();
    assert!(created["created"].as_bool().unwrap());
    assert_eq!(created["label"], "compat");
    assert_eq!(created["network"], "public");

    // create again returns active sandbox.
    let (is_error, existing) =
        tool_call(&client, &url, &session, 4, "sandbox_create", json!({})).await;
    assert!(!is_error);
    assert_eq!(existing["created"], false);
    assert_eq!(existing["sandbox_id"], sandbox_id);
    assert_eq!(existing["network"], "public");
    let (is_error, mismatch) = tool_call(
        &client,
        &url,
        &session,
        41,
        "sandbox_create",
        json!({"network": "none"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(mismatch["error"]["code"], "NETWORK_MISMATCH");
    let (is_error, invalid_network) = tool_call(
        &client,
        &url,
        &session,
        42,
        "sandbox_create",
        json!({"network": "private"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(invalid_network["error"]["code"], "INVALID_ARGUMENTS");

    // 5. upload base64, exec, download, status.
    let (is_error, uploaded) = tool_call(
        &client,
        &url,
        &session,
        5,
        "sandbox_upload",
        json!({"sandbox_id": sandbox_id, "path": "src/hello.txt", "content": "aGVsbG8gd29ybGQ=", "encoding": "base64"}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(uploaded["size_bytes"], 11);

    server.backend.push_exec_result(Ok(ExecResult {
        exit_code: Some(0),
        stdout: b"hello world\n".to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        duration: Duration::from_millis(12),
    }));
    let (is_error, executed) = tool_call(
        &client,
        &url,
        &session,
        6,
        "sandbox_exec",
        json!({"command": "cat src/hello.txt", "cwd": "/workspace/src", "timeout": 30}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(executed["exit_code"], 0);
    assert_eq!(executed["stdout"], "hello world\n");
    assert_eq!(executed["timed_out"], false);
    let recorded = server.backend.last_exec().unwrap();
    assert_eq!(recorded.cwd, "/workspace/src");
    assert_eq!(recorded.timeout_secs, 30);

    let (is_error, downloaded) = tool_call(
        &client,
        &url,
        &session,
        7,
        "sandbox_download",
        json!({"path": "src/hello.txt"}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(downloaded["encoding"], "text");
    assert_eq!(downloaded["content"], "hello world");

    // Binary downloads return metadata text plus an MCP embedded resource blob.
    let binary = b"\x00\x00\x00\x18ftypmp42";
    server
        .backend
        .put_file(&sandbox_id, "clips/demo.mp4", binary);
    let (status, _, body) = post(
        &client,
        &url,
        &json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {"name": "sandbox_download", "arguments": {"path": "clips/demo.mp4"}}
        }),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response = first_jsonrpc_from_sse(&body);
    let content = &response["result"]["content"];
    assert_eq!(content[0]["type"], "text");
    let metadata: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["encoding"], "base64");
    assert_eq!(metadata["mime_type"], "video/mp4");
    assert_eq!(metadata["size_bytes"], binary.len());
    assert!(metadata.get("content").is_none());
    assert_eq!(content[1]["type"], "resource");
    assert_eq!(content[1]["resource"]["mimeType"], "video/mp4");
    assert_eq!(
        content[1]["resource"]["uri"],
        format!("sandbox://{sandbox_id}/clips/demo.mp4")
    );
    assert_eq!(content[1]["resource"]["blob"], "AAAAGGZ0eXBtcDQy");

    let (is_error, status_out) =
        tool_call(&client, &url, &session, 8, "sandbox_status", json!({})).await;
    assert!(!is_error);
    assert_eq!(status_out["exists"], true);
    assert_eq!(status_out["last_exec"]["exit_code"], 0);

    // 6. destroy and check idempotency.
    let (is_error, destroyed) =
        tool_call(&client, &url, &session, 9, "sandbox_destroy", json!({})).await;
    assert!(!is_error);
    assert_eq!(destroyed["destroyed"], true);
    let (is_error, destroyed_again) =
        tool_call(&client, &url, &session, 10, "sandbox_destroy", json!({})).await;
    assert!(!is_error);
    assert_eq!(destroyed_again["destroyed"], false);

    // Tool-level errors: HTTP 200 + isError true content text with structured error.
    let (is_error, error_payload) = tool_call(
        &client,
        &url,
        &session,
        11,
        "sandbox_exec",
        json!({"command": "echo hi"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(error_payload["error"]["code"], "NO_ACTIVE_SANDBOX");

    // Invalid arguments are tool-level errors with a structured code.
    let (is_error, error_payload) = tool_call(
        &client,
        &url,
        &session,
        12,
        "sandbox_exec",
        json!({"command": "echo hi", "timeout": 9999}),
    )
    .await;
    assert!(is_error);
    assert_eq!(error_payload["error"]["code"], "INVALID_ARGUMENTS");
}

#[tokio::test]
async fn v040_exec_ergonomics_jobs_slicing_ls_and_metrics() {
    let server = spawn_server().await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);

    let (status, headers, body) = post(
        &client,
        &url,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
            }
        }),
        None,
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    let (is_error, created) = tool_call(
        &client,
        &url,
        &session,
        2,
        "sandbox_create",
        json!({"label": "v040"}),
    )
    .await;
    assert!(!is_error);
    let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();

    // env and remembered cwd.
    server.backend.push_exec_result(Ok(ExecResult {
        exit_code: Some(0),
        stdout: b"one\n".to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        duration: Duration::from_millis(3),
    }));
    let (is_error, executed) = tool_call(
        &client,
        &url,
        &session,
        3,
        "sandbox_exec",
        json!({"command": "pwd", "cwd": "work", "env": {"FOO": "bar"}, "timeout": 10}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(executed["stdout"], "one\n");
    let recorded = server.backend.last_exec().unwrap();
    assert_eq!(recorded.cwd, "/workspace/work");
    assert_eq!(recorded.env.get("FOO").map(String::as_str), Some("bar"));

    let (is_error, _) = tool_call(
        &client,
        &url,
        &session,
        4,
        "sandbox_exec",
        json!({"command": "pwd"}),
    )
    .await;
    assert!(!is_error);
    let recorded = server.backend.last_exec().unwrap();
    assert_eq!(recorded.cwd, "/workspace/work");
    assert!(recorded.env.is_empty());

    let (is_error, reserved) = tool_call(
        &client,
        &url,
        &session,
        5,
        "sandbox_exec",
        json!({"command": "true", "env": {"HOME": "/tmp"}}),
    )
    .await;
    assert!(is_error);
    assert_eq!(reserved["error"]["code"], "INVALID_ARGUMENTS");

    // Truncation persists the full combined output inside the sandbox.
    let big = vec![b'x'; 262_144 + 10];
    server.backend.push_exec_result(Ok(ExecResult {
        exit_code: Some(0),
        stdout: big.clone(),
        stderr: b"ERR".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        duration: Duration::from_millis(5),
    }));
    let (is_error, truncated) = tool_call(
        &client,
        &url,
        &session,
        6,
        "sandbox_exec",
        json!({"command": "yes x | head -c 300000"}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(truncated["truncated"], true);
    let log_path = truncated["log_path"].as_str().expect("log_path").to_owned();
    assert!(log_path.starts_with(".airlock/exec/"), "{log_path}");
    let (is_error, full_log) = tool_call(
        &client,
        &url,
        &session,
        7,
        "sandbox_download",
        json!({"path": log_path}),
    )
    .await;
    assert!(!is_error);
    let full_content = full_log["content"].as_str().unwrap();
    assert_eq!(full_content.len(), big.len() + 3);
    assert!(full_content.ends_with("ERR"));
    assert_eq!(full_log["total_bytes"], (big.len() + 3) as u64);
    assert_eq!(full_log["eof"], true);

    // Background jobs: start, list, metadata, kill, idempotency, missing.
    let (is_error, started) = tool_call(
        &client,
        &url,
        &session,
        8,
        "sandbox_exec",
        json!({
            "command": "sleep 100",
            "cwd": "work",
            "env": {"JOB_ENV": "yes"},
            "timeout": 30,
            "background": true
        }),
    )
    .await;
    assert!(!is_error, "{started}");
    assert_eq!(started["background"], true);
    assert_eq!(started["sandbox_id"], sandbox_id);
    let job_id = started["job_id"].as_str().unwrap().to_owned();
    assert!(started["pid"].as_u64().unwrap() >= 1000);
    assert_eq!(
        started["log_path"],
        format!("/workspace/.airlock/jobs/{job_id}.log")
    );
    assert!(started["started_at"].as_str().is_some());
    assert_eq!(started["timeout_seconds"], 30);

    let (is_error, jobs) = tool_call(&client, &url, &session, 9, "sandbox_jobs", json!({})).await;
    assert!(!is_error);
    let list = jobs["jobs"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["job_id"], job_id.as_str());
    assert_eq!(list[0]["status"], "running");
    assert_eq!(list[0]["pid"], started["pid"]);
    assert_eq!(list[0]["log_path"], started["log_path"]);
    assert_eq!(list[0]["command_preview"], "sleep 100");
    assert_eq!(list[0]["timeout_seconds"], 30);
    assert!(list[0]["started_at"].as_str().is_some());

    let (is_error, metadata) = tool_call(
        &client,
        &url,
        &session,
        10,
        "sandbox_download",
        json!({"path": format!(".airlock/jobs/{job_id}.json")}),
    )
    .await;
    assert!(!is_error);
    let metadata_json: Value = serde_json::from_str(metadata["content"].as_str().unwrap()).unwrap();
    assert_eq!(metadata_json["job_id"], job_id.as_str());
    assert_eq!(metadata_json["timeout_seconds"], 30);

    let (is_error, killed) = tool_call(
        &client,
        &url,
        &session,
        11,
        "sandbox_kill",
        json!({"job_id": job_id}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(killed["killed"], true);
    assert_eq!(killed["status"], "killed");
    let (is_error, killed_again) = tool_call(
        &client,
        &url,
        &session,
        12,
        "sandbox_kill",
        json!({"job_id": job_id}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(killed_again["killed"], false);
    assert_eq!(killed_again["status"], "already_exited");
    let (is_error, missing) = tool_call(
        &client,
        &url,
        &session,
        13,
        "sandbox_kill",
        json!({"job_id": "job-missing"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(missing["error"]["code"], "JOB_NOT_FOUND");

    let (is_error, started_no_timeout) = tool_call(
        &client,
        &url,
        &session,
        14,
        "sandbox_exec",
        json!({"command": "sleep 200", "background": true}),
    )
    .await;
    assert!(!is_error);
    assert!(started_no_timeout["timeout_seconds"].is_null());
    assert_ne!(started_no_timeout["job_id"], job_id.as_str());
    let (is_error, jobs) = tool_call(&client, &url, &session, 15, "sandbox_jobs", json!({})).await;
    assert!(!is_error);
    assert_eq!(jobs["jobs"].as_array().unwrap().len(), 2);
    assert_eq!(jobs["jobs"][0]["status"], "exited");

    // Download slicing for text and binary files.
    let (is_error, uploaded) = tool_call(
        &client,
        &url,
        &session,
        16,
        "sandbox_upload",
        json!({"path": "slice.txt", "content": "0123456789"}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(uploaded["size_bytes"], 10);

    let (is_error, slice) = tool_call(
        &client,
        &url,
        &session,
        17,
        "sandbox_download",
        json!({"path": "slice.txt", "offset": 2, "length": 3}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(slice["encoding"], "text");
    assert_eq!(slice["content"], "234");
    assert_eq!(slice["offset"], 2);
    assert_eq!(slice["length"], 3);
    assert_eq!(slice["size_bytes"], 3);
    assert_eq!(slice["total_bytes"], 10);
    assert_eq!(slice["eof"], false);

    let (is_error, tail) = tool_call(
        &client,
        &url,
        &session,
        18,
        "sandbox_download",
        json!({"path": "slice.txt", "offset": 8}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(tail["content"], "89");
    assert_eq!(tail["eof"], true);

    let (is_error, empty_tail) = tool_call(
        &client,
        &url,
        &session,
        19,
        "sandbox_download",
        json!({"path": "slice.txt", "offset": 10}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(empty_tail["content"], "");
    assert_eq!(empty_tail["length"], 0);
    assert_eq!(empty_tail["eof"], true);

    let (is_error, out_of_range) = tool_call(
        &client,
        &url,
        &session,
        20,
        "sandbox_download",
        json!({"path": "slice.txt", "offset": 11}),
    )
    .await;
    assert!(is_error);
    assert_eq!(out_of_range["error"]["code"], "OUT_OF_RANGE");

    let (is_error, bad_length) = tool_call(
        &client,
        &url,
        &session,
        21,
        "sandbox_download",
        json!({"path": "slice.txt", "length": 0}),
    )
    .await;
    assert!(is_error);
    assert_eq!(bad_length["error"]["code"], "INVALID_ARGUMENTS");

    let (is_error, full) = tool_call(
        &client,
        &url,
        &session,
        22,
        "sandbox_download",
        json!({"path": "slice.txt"}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(full["content"], "0123456789");
    assert_eq!(full["offset"], 0);
    assert_eq!(full["length"], 10);
    assert_eq!(full["total_bytes"], 10);
    assert_eq!(full["eof"], true);

    let binary = b"\x00\x01\x02\x03\x04\x05";
    server.backend.put_file(&sandbox_id, "bin.dat", binary);
    let (is_error, binary_slice) = tool_call(
        &client,
        &url,
        &session,
        23,
        "sandbox_download",
        json!({"path": "bin.dat", "offset": 2, "length": 3}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(binary_slice["encoding"], "base64");
    assert_eq!(binary_slice["offset"], 2);
    assert_eq!(binary_slice["length"], 3);
    assert_eq!(binary_slice["size_bytes"], 3);
    assert_eq!(binary_slice["total_bytes"], 6);
    assert_eq!(binary_slice["eof"], false);
    assert_eq!(
        binary_slice["resource_uri"],
        format!("sandbox://{sandbox_id}/bin.dat")
    );
    assert!(binary_slice.get("content").is_none());

    let (status, _, body) = post(
        &client,
        &url,
        &json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": {
                "name": "sandbox_download",
                "arguments": {"path": "bin.dat", "offset": 2, "length": 3}
            }
        }),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response = first_jsonrpc_from_sse(&body);
    let content = &response["result"]["content"];
    let metadata: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["offset"], 2);
    assert_eq!(metadata["length"], 3);
    assert_eq!(metadata["total_bytes"], 6);
    assert_eq!(metadata["eof"], false);
    assert_eq!(
        content[1]["resource"]["uri"],
        format!("sandbox://{sandbox_id}/bin.dat")
    );
    assert_eq!(content[1]["resource"]["blob"], "AgME");

    // sandbox_ls short/long and path validation.
    let (is_error, _) = tool_call(
        &client,
        &url,
        &session,
        25,
        "sandbox_upload",
        json!({"path": "lsdir/a.txt", "content": "abc"}),
    )
    .await;
    assert!(!is_error);
    let (is_error, _) = tool_call(
        &client,
        &url,
        &session,
        26,
        "sandbox_upload",
        json!({"path": "lsdir/sub/b.txt", "content": "abcd"}),
    )
    .await;
    assert!(!is_error);
    let (is_error, listing) = tool_call(
        &client,
        &url,
        &session,
        27,
        "sandbox_ls",
        json!({"path": "lsdir"}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(listing["path"], "lsdir");
    assert_eq!(listing["truncated"], false);
    let entries = listing["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["name"], "a.txt");
    assert_eq!(entries[0]["type"], "file");
    assert!(entries[0].get("size").is_none());
    assert_eq!(entries[1]["name"], "sub");
    assert_eq!(entries[1]["type"], "dir");

    let (is_error, long) = tool_call(
        &client,
        &url,
        &session,
        28,
        "sandbox_ls",
        json!({"path": "lsdir", "long": true}),
    )
    .await;
    assert!(!is_error);
    let long_entries = long["entries"].as_array().unwrap();
    assert_eq!(long_entries[0]["size"], 3);
    assert!(long_entries[0]["mode"].as_str().is_some());
    assert!(long_entries[0]["mtime"].as_str().is_some());

    let (is_error, absolute) = tool_call(
        &client,
        &url,
        &session,
        29,
        "sandbox_ls",
        json!({"path": "/workspace"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(absolute["error"]["code"], "INVALID_PATH");
    let (is_error, traversal) = tool_call(
        &client,
        &url,
        &session,
        30,
        "sandbox_ls",
        json!({"path": "../etc"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(traversal["error"]["code"], "INVALID_PATH");
    let (is_error, missing_dir) = tool_call(
        &client,
        &url,
        &session,
        31,
        "sandbox_ls",
        json!({"path": "nope"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(missing_dir["error"]["code"], "FILE_NOT_FOUND");

    // Metrics include sandbox gauges and exec output/truncation metrics.
    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains(&format!(
            "sandbox_mcp_sandbox_idle_expires_timestamp_seconds{{sandbox_id=\"{sandbox_id}\"}}"
        )),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains(&format!(
            "sandbox_mcp_sandbox_age_seconds{{sandbox_id=\"{sandbox_id}\"}}"
        )),
        "{metrics_text}"
    );
    assert!(metrics_text.contains("sandbox_mcp_exec_output_bytes_count"));
    assert!(metrics_text.contains("sandbox_mcp_exec_truncated_total 1"));
    assert!(metrics_text.contains("sandbox_mcp_active_sandboxes 1"));

    let (is_error, destroyed) =
        tool_call(&client, &url, &session, 32, "sandbox_destroy", json!({})).await;
    assert!(!is_error);
    assert_eq!(destroyed["destroyed"], true);
    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        !metrics_text.contains(&format!("sandbox_id=\"{sandbox_id}\"")),
        "{metrics_text}"
    );
    assert!(metrics_text.contains("sandbox_mcp_active_sandboxes 0"));
    let (is_error, no_jobs) =
        tool_call(&client, &url, &session, 33, "sandbox_jobs", json!({})).await;
    assert!(is_error);
    assert_eq!(no_jobs["error"]["code"], "NO_ACTIVE_SANDBOX");
}

async fn initialize_session(client: &Client, url: &str) -> String {
    let (status, headers, body) = post(
        client,
        url,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
            }
        }),
        None,
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    let (status, _, body) = post(
        client,
        url,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    session
}

#[tokio::test]
async fn v050_network_reset_and_extend_tools() {
    let server = spawn_server().await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let session = initialize_session(&client, &url).await;

    let (is_error, created) = tool_call(
        &client,
        &url,
        &session,
        2,
        "sandbox_create",
        json!({"label": "isolated", "network": "none"}),
    )
    .await;
    assert!(!is_error, "{created}");
    assert_eq!(created["created"], true);
    assert_eq!(created["label"], "isolated");
    assert_eq!(created["network"], "none");
    let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();
    assert_eq!(
        server.backend.network(&sandbox_id),
        Some(sandbox_mcp::backend::NetworkMode::None)
    );

    let (is_error, existing) =
        tool_call(&client, &url, &session, 3, "sandbox_create", json!({})).await;
    assert!(!is_error);
    assert_eq!(existing["created"], false);
    assert_eq!(existing["network"], "none");
    let (is_error, mismatch) = tool_call(
        &client,
        &url,
        &session,
        4,
        "sandbox_create",
        json!({"network": "public"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(mismatch["error"]["code"], "NETWORK_MISMATCH");

    // Reset with no active sandbox returns NO_ACTIVE_SANDBOX after destroy.
    let (is_error, extended) = tool_call(
        &client,
        &url,
        &session,
        5,
        "sandbox_extend",
        json!({"ttl_secs": 120}),
    )
    .await;
    assert!(!is_error, "{extended}");
    assert_eq!(extended["sandbox_id"], sandbox_id);
    assert_eq!(extended["ttl_seconds"], 120);
    assert!(extended["idle_expires_at"].as_str().is_some());
    assert!(extended["max_lifetime_expires_at"].as_str().is_some());
    let (is_error, default_extended) =
        tool_call(&client, &url, &session, 6, "sandbox_extend", json!({})).await;
    assert!(!is_error);
    assert_eq!(default_extended["ttl_seconds"], 1800);
    let (is_error, too_large) = tool_call(
        &client,
        &url,
        &session,
        7,
        "sandbox_extend",
        json!({"ttl_secs": 1801}),
    )
    .await;
    assert!(is_error);
    assert_eq!(too_large["error"]["code"], "INVALID_ARGUMENTS");
    let (is_error, zero) = tool_call(
        &client,
        &url,
        &session,
        8,
        "sandbox_extend",
        json!({"ttl_secs": 0}),
    )
    .await;
    assert!(is_error);
    assert_eq!(zero["error"]["code"], "INVALID_ARGUMENTS");

    let (is_error, status_out) =
        tool_call(&client, &url, &session, 9, "sandbox_status", json!({})).await;
    assert!(!is_error);
    assert_eq!(status_out["network"], "none");
    assert_eq!(status_out["adopted"], false);

    server.backend.put_file(&sandbox_id, "old.txt", b"stale");
    let (is_error, reset) = tool_call(
        &client,
        &url,
        &session,
        10,
        "sandbox_reset",
        json!({"sandbox_id": sandbox_id}),
    )
    .await;
    assert!(!is_error, "{reset}");
    assert_eq!(reset["created"], true);
    assert_eq!(reset["label"], "isolated");
    assert_eq!(reset["network"], "none");
    let fresh_id = reset["sandbox_id"].as_str().unwrap().to_owned();
    assert_ne!(fresh_id, sandbox_id);
    assert!(!server.backend.has_sandbox(&sandbox_id));
    assert_eq!(
        server.backend.network(&fresh_id),
        Some(sandbox_mcp::backend::NetworkMode::None)
    );
    let (is_error, old_status) = tool_call(
        &client,
        &url,
        &session,
        11,
        "sandbox_status",
        json!({"sandbox_id": sandbox_id}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(old_status["exists"], false);
    let (is_error, missing_file) = tool_call(
        &client,
        &url,
        &session,
        12,
        "sandbox_download",
        json!({"path": "old.txt"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(missing_file["error"]["code"], "FILE_NOT_FOUND");

    let (is_error, destroyed) = tool_call(
        &client,
        &url,
        &session,
        13,
        "sandbox_reset",
        json!({"sandbox_id": "sbx-wrong"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(destroyed["error"]["code"], "SANDBOX_NOT_FOUND");
    let (is_error, destroyed) =
        tool_call(&client, &url, &session, 14, "sandbox_destroy", json!({})).await;
    assert!(!is_error);
    assert_eq!(destroyed["destroyed"], true);
    let (is_error, no_reset) =
        tool_call(&client, &url, &session, 15, "sandbox_reset", json!({})).await;
    assert!(is_error);
    assert_eq!(no_reset["error"]["code"], "NO_ACTIVE_SANDBOX");
}

#[tokio::test]
async fn v050_readopt_preserves_sandbox_across_server_restart() {
    let backend = Arc::new(FakeBackend::new());
    let first = spawn_server_with(Arc::clone(&backend), false).await;
    let client = Client::new();
    let first_url = format!("{}/mcp", first.base_url);
    let first_session = initialize_session(&client, &first_url).await;

    let (is_error, created) = tool_call(
        &client,
        &first_url,
        &first_session,
        2,
        "sandbox_create",
        json!({"label": "persist", "network": "none"}),
    )
    .await;
    assert!(!is_error, "{created}");
    let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();
    let created_at = created["created_at"].as_str().unwrap().to_owned();
    let (is_error, _) = tool_call(
        &client,
        &first_url,
        &first_session,
        3,
        "sandbox_upload",
        json!({"path": "marker.txt", "content": "survives"}),
    )
    .await;
    assert!(!is_error);
    drop(first);

    let second = spawn_server_with(Arc::clone(&backend), true).await;
    let second_url = format!("{}/mcp", second.base_url);
    let second_session = initialize_session(&client, &second_url).await;
    let (is_error, status_out) = tool_call(
        &client,
        &second_url,
        &second_session,
        4,
        "sandbox_status",
        json!({"sandbox_id": sandbox_id}),
    )
    .await;
    assert!(!is_error, "{status_out}");
    assert_eq!(status_out["exists"], true);
    assert_eq!(status_out["sandbox_id"], sandbox_id);
    assert_eq!(status_out["label"], "persist");
    assert_eq!(status_out["network"], "none");
    assert_eq!(status_out["adopted"], true);
    assert_eq!(status_out["created_at"], created_at);
    assert!(status_out["last_exec"].is_null());

    let (is_error, downloaded) = tool_call(
        &client,
        &second_url,
        &second_session,
        5,
        "sandbox_download",
        json!({"sandbox_id": sandbox_id, "path": "marker.txt"}),
    )
    .await;
    assert!(!is_error, "{downloaded}");
    assert_eq!(downloaded["content"], "survives");
    let (is_error, executed) = tool_call(
        &client,
        &second_url,
        &second_session,
        6,
        "sandbox_exec",
        json!({"sandbox_id": sandbox_id, "command": "cat marker.txt"}),
    )
    .await;
    assert!(!is_error, "{executed}");
    assert_eq!(executed["exit_code"], 0);
    let (is_error, status_after) = tool_call(
        &client,
        &second_url,
        &second_session,
        7,
        "sandbox_status",
        json!({}),
    )
    .await;
    assert!(!is_error);
    assert_eq!(status_after["adopted"], true);
    assert_eq!(status_after["last_exec"]["exit_code"], 0);
}

#[tokio::test]
async fn auth_and_session_errors_match_client_expectations() {
    let server = spawn_server().await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
        }
    });

    // Missing token -> 401 with WWW-Authenticate.
    let (status, headers, _) = post(&client, &url, &initialize, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key("www-authenticate"));

    // Wrong token -> 401.
    let (status, _, _) = post(
        &client,
        &url,
        &initialize,
        None,
        Some("wrong-token-value-1234"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid token -> session.
    let (status, headers, _) = post(&client, &url, &initialize, None, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    let session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();

    // Missing session on a non-initialize request -> 400.
    let (status, _, _) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        None,
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Stale session -> 404 (ZeroClaw resets and re-initializes on 404/410).
    let (status, _, _) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
        Some("00000000-0000-4000-8000-000000000000"),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Wrong media type / Accept headers are rejected.
    let response = client
        .post(&url)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(initialize.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);

    // Unknown tool name is a JSON-RPC error (protocol error), not a crash.
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = first_jsonrpc_from_sse(&body);
    assert!(response.get("error").is_some(), "{body}");
}

#[tokio::test]
async fn v060_single_sandbox_list_and_create_regression() {
    let server = spawn_server().await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let session = initialize_session(&client, &url).await;

    let (is_error, empty) = tool_call(&client, &url, &session, 2, "sandbox_list", json!({})).await;
    assert!(!is_error, "{empty}");
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["max_sandboxes"], 1);
    assert_eq!(empty["sandboxes"], json!([]));

    let (is_error, created) = tool_call(
        &client,
        &url,
        &session,
        3,
        "sandbox_create",
        json!({"label": "solo"}),
    )
    .await;
    assert!(!is_error, "{created}");
    let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();
    assert_eq!(created["created"], true);

    let (is_error, existing) =
        tool_call(&client, &url, &session, 4, "sandbox_create", json!({})).await;
    assert!(!is_error, "{existing}");
    assert_eq!(existing["created"], false);
    assert_eq!(existing["sandbox_id"], sandbox_id);

    let (is_error, mismatch) = tool_call(
        &client,
        &url,
        &session,
        5,
        "sandbox_create",
        json!({"network": "none"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(mismatch["error"]["code"], "NETWORK_MISMATCH");

    let (is_error, listed) = tool_call(&client, &url, &session, 6, "sandbox_list", json!({})).await;
    assert!(!is_error, "{listed}");
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["max_sandboxes"], 1);
    let entries = listed["sandboxes"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["sandbox_id"], sandbox_id);
    assert_eq!(entries[0]["label"], "solo");
    assert_eq!(entries[0]["network"], "public");
    assert_eq!(entries[0]["adopted"], false);
    assert_eq!(entries[0]["exists"], true);
    assert_eq!(entries[0]["phase"], "Running");
    assert_eq!(entries[0]["idle_ttl_seconds"], 1800);
    assert_eq!(entries[0]["max_lifetime_seconds"], 14_400);
    assert!(entries[0]["created_at"].as_str().is_some());
    assert!(entries[0]["idle_expires_at"].as_str().is_some());
    assert!(entries[0]["max_lifetime_expires_at"].as_str().is_some());
    assert!(entries[0].get("last_exec").is_none());

    // With max_sandboxes=1, omitted sandbox_id still works for status/destroy.
    let (is_error, status) =
        tool_call(&client, &url, &session, 7, "sandbox_status", json!({})).await;
    assert!(!is_error, "{status}");
    assert_eq!(status["sandbox_id"], sandbox_id);
    let (is_error, destroyed) =
        tool_call(&client, &url, &session, 8, "sandbox_destroy", json!({})).await;
    assert!(!is_error, "{destroyed}");
    assert_eq!(destroyed["destroyed"], true);
}

#[tokio::test]
async fn v060_multi_sandbox_list_ambiguity_limit_and_destroy() {
    let backend = Arc::new(FakeBackend::new());
    let server = spawn_server_with_config(Arc::clone(&backend), false, 2).await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let session = initialize_session(&client, &url).await;

    let (is_error, empty) = tool_call(&client, &url, &session, 2, "sandbox_list", json!({})).await;
    assert!(!is_error, "{empty}");
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["max_sandboxes"], 2);

    let (is_error, first) = tool_call(
        &client,
        &url,
        &session,
        3,
        "sandbox_create",
        json!({"label": "one", "network": "none"}),
    )
    .await;
    assert!(!is_error, "{first}");
    assert_eq!(first["created"], true);
    let id1 = first["sandbox_id"].as_str().unwrap().to_owned();
    assert_eq!(first["network"], "none");
    let hint = first["hint"].as_str().expect("multi-sandbox hint");
    assert!(hint.contains("sandbox_id"), "{hint}");
    assert_eq!(
        backend.network(&id1),
        Some(sandbox_mcp::backend::NetworkMode::None)
    );

    let (is_error, second) = tool_call(
        &client,
        &url,
        &session,
        4,
        "sandbox_create",
        json!({"label": "two"}),
    )
    .await;
    assert!(!is_error, "{second}");
    assert_eq!(second["created"], true);
    let id2 = second["sandbox_id"].as_str().unwrap().to_owned();
    assert_ne!(id1, id2);
    assert_eq!(second["network"], "public");
    assert_eq!(
        backend.network(&id2),
        Some(sandbox_mcp::backend::NetworkMode::Public)
    );

    let (is_error, limit) =
        tool_call(&client, &url, &session, 5, "sandbox_create", json!({})).await;
    assert!(is_error);
    assert_eq!(limit["error"]["code"], "SANDBOX_LIMIT");
    assert!(limit["error"]["message"].as_str().unwrap().contains('2'));
    assert_eq!(backend.create_calls(), 2);

    let (is_error, listed) = tool_call(&client, &url, &session, 6, "sandbox_list", json!({})).await;
    assert!(!is_error, "{listed}");
    assert_eq!(listed["count"], 2);
    assert_eq!(listed["max_sandboxes"], 2);
    let entries = listed["sandboxes"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let entry_ids: Vec<&str> = entries
        .iter()
        .map(|entry| entry["sandbox_id"].as_str().unwrap())
        .collect();
    assert!(entry_ids.contains(&id1.as_str()));
    assert!(entry_ids.contains(&id2.as_str()));
    // Entries are deterministically sorted by (created_at, sandbox_id).
    for pair in entries.windows(2) {
        let a = (
            pair[0]["created_at"].as_str().unwrap(),
            pair[0]["sandbox_id"].as_str().unwrap(),
        );
        let b = (
            pair[1]["created_at"].as_str().unwrap(),
            pair[1]["sandbox_id"].as_str().unwrap(),
        );
        assert!(a < b, "{a:?} should sort before {b:?}");
    }
    let one = entries
        .iter()
        .find(|entry| entry["sandbox_id"] == id1.as_str())
        .unwrap();
    assert_eq!(one["label"], "one");
    assert_eq!(one["network"], "none");
    assert_eq!(one["adopted"], false);
    assert_eq!(one["exists"], true);
    assert_eq!(one["phase"], "Running");
    assert!(one["last_exec"].is_null());
    let two = entries
        .iter()
        .find(|entry| entry["sandbox_id"] == id2.as_str())
        .unwrap();
    assert_eq!(two["label"], "two");
    assert_eq!(two["network"], "public");

    // With multiple active sandboxes, omitted sandbox_id is ambiguous.
    let (is_error, ambiguous_exec) = tool_call(
        &client,
        &url,
        &session,
        7,
        "sandbox_exec",
        json!({"command": "echo hi"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(ambiguous_exec["error"]["code"], "AMBIGUOUS_SANDBOX");
    let message = ambiguous_exec["error"]["message"].as_str().unwrap();
    assert!(message.contains(&id1), "{message}");
    assert!(message.contains(&id2), "{message}");
    assert!(message.contains('2'), "{message}");

    let (is_error, ambiguous_status) =
        tool_call(&client, &url, &session, 8, "sandbox_status", json!({})).await;
    assert!(is_error);
    assert_eq!(ambiguous_status["error"]["code"], "AMBIGUOUS_SANDBOX");
    let (is_error, ambiguous_destroy) =
        tool_call(&client, &url, &session, 9, "sandbox_destroy", json!({})).await;
    assert!(is_error);
    assert_eq!(ambiguous_destroy["error"]["code"], "AMBIGUOUS_SANDBOX");
    assert_eq!(backend.destroy_calls(), 0);

    // Explicit sandbox_id works for exec, upload, download, and status.
    backend.push_exec_result(Ok(ExecResult {
        exit_code: Some(0),
        stdout: b"one\n".to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        duration: Duration::from_millis(2),
    }));
    let (is_error, executed) = tool_call(
        &client,
        &url,
        &session,
        10,
        "sandbox_exec",
        json!({"sandbox_id": id1, "command": "echo one", "cwd": "work"}),
    )
    .await;
    assert!(!is_error, "{executed}");
    assert_eq!(executed["sandbox_id"], id1);
    assert_eq!(executed["stdout"], "one\n");

    let (is_error, uploaded) = tool_call(
        &client,
        &url,
        &session,
        11,
        "sandbox_upload",
        json!({"sandbox_id": id1, "path": "marker.txt", "content": "one"}),
    )
    .await;
    assert!(!is_error, "{uploaded}");
    let (is_error, downloaded) = tool_call(
        &client,
        &url,
        &session,
        12,
        "sandbox_download",
        json!({"sandbox_id": id1, "path": "marker.txt"}),
    )
    .await;
    assert!(!is_error, "{downloaded}");
    assert_eq!(downloaded["content"], "one");
    let (is_error, missing) = tool_call(
        &client,
        &url,
        &session,
        13,
        "sandbox_download",
        json!({"sandbox_id": id2, "path": "marker.txt"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(missing["error"]["code"], "FILE_NOT_FOUND");

    let (is_error, status_one) = tool_call(
        &client,
        &url,
        &session,
        14,
        "sandbox_status",
        json!({"sandbox_id": id1}),
    )
    .await;
    assert!(!is_error, "{status_one}");
    assert_eq!(status_one["sandbox_id"], id1);
    assert_eq!(status_one["last_exec"]["exit_code"], 0);
    let (is_error, status_two) = tool_call(
        &client,
        &url,
        &session,
        15,
        "sandbox_status",
        json!({"sandbox_id": id2}),
    )
    .await;
    assert!(!is_error, "{status_two}");
    assert!(status_two["last_exec"].is_null());

    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains("sandbox_mcp_active_sandboxes 2"),
        "{metrics_text}"
    );
    assert!(metrics_text.contains(&format!("sandbox_id=\"{id1}\"")));
    assert!(metrics_text.contains(&format!("sandbox_id=\"{id2}\"")));

    let (is_error, destroyed) = tool_call(
        &client,
        &url,
        &session,
        16,
        "sandbox_destroy",
        json!({"sandbox_id": id1}),
    )
    .await;
    assert!(!is_error, "{destroyed}");
    assert_eq!(destroyed["sandbox_id"], id1);
    assert_eq!(destroyed["existed"], true);
    assert_eq!(destroyed["destroyed"], true);
    assert!(!backend.has_sandbox(&id1));
    assert!(backend.has_sandbox(&id2));

    let (is_error, listed) =
        tool_call(&client, &url, &session, 17, "sandbox_list", json!({})).await;
    assert!(!is_error, "{listed}");
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["sandboxes"][0]["sandbox_id"], id2);

    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains("sandbox_mcp_active_sandboxes 1"),
        "{metrics_text}"
    );
    assert!(!metrics_text.contains(&format!("sandbox_id=\"{id1}\"")));
    assert!(metrics_text.contains(&format!("sandbox_id=\"{id2}\"")));

    // With one sandbox left, omitted sandbox_id works again on the survivor.
    let (is_error, survivor_exec) = tool_call(
        &client,
        &url,
        &session,
        18,
        "sandbox_exec",
        json!({"command": "echo survivor"}),
    )
    .await;
    assert!(!is_error, "{survivor_exec}");
    assert_eq!(survivor_exec["sandbox_id"], id2);
    let (is_error, destroyed_last) =
        tool_call(&client, &url, &session, 19, "sandbox_destroy", json!({})).await;
    assert!(!is_error, "{destroyed_last}");
    assert_eq!(destroyed_last["sandbox_id"], id2);
    assert_eq!(destroyed_last["destroyed"], true);
    let (is_error, none) = tool_call(
        &client,
        &url,
        &session,
        20,
        "sandbox_exec",
        json!({"command": "true"}),
    )
    .await;
    assert!(is_error);
    assert_eq!(none["error"]["code"], "NO_ACTIVE_SANDBOX");
}

#[tokio::test]
async fn v060_multi_sandbox_readopt_adopts_newest_up_to_capacity() {
    let backend = Arc::new(FakeBackend::new());
    let now = time::OffsetDateTime::now_utc();
    let newest = now - time::Duration::minutes(5);
    let second = now - time::Duration::minutes(10);
    backend.add_existing_sandbox(ExistingSandbox {
        pod_name: "sandbox-sbx-new1".into(),
        sandbox_id: Some("sbx-new1".into()),
        label: Some("one".into()),
        network: NetworkMode::None,
        created_at: Some(newest),
        phase: Some("Pending".into()),
        terminating: false,
    });
    backend.add_existing_sandbox(ExistingSandbox {
        pod_name: "sandbox-sbx-new2".into(),
        sandbox_id: Some("sbx-new2".into()),
        label: Some("two".into()),
        network: NetworkMode::Public,
        created_at: Some(second),
        phase: Some("Running".into()),
        terminating: false,
    });
    backend.add_existing_sandbox(ExistingSandbox {
        pod_name: "sandbox-sbx-old".into(),
        sandbox_id: Some("sbx-old".into()),
        label: Some("old".into()),
        network: NetworkMode::Public,
        created_at: Some(now - time::Duration::minutes(20)),
        phase: Some("Running".into()),
        terminating: false,
    });

    let server = spawn_server_with_config(Arc::clone(&backend), true, 2).await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let session = initialize_session(&client, &url).await;

    let (is_error, listed) = tool_call(&client, &url, &session, 2, "sandbox_list", json!({})).await;
    assert!(!is_error, "{listed}");
    assert_eq!(listed["count"], 2);
    assert_eq!(listed["max_sandboxes"], 2);
    let entries = listed["sandboxes"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let new1 = entries
        .iter()
        .find(|entry| entry["sandbox_id"] == "sbx-new1")
        .unwrap();
    assert_eq!(new1["label"], "one");
    assert_eq!(new1["network"], "none");
    assert_eq!(new1["adopted"], true);
    assert_eq!(new1["exists"], true);
    assert!(new1["last_exec"].is_null());
    let new2 = entries
        .iter()
        .find(|entry| entry["sandbox_id"] == "sbx-new2")
        .unwrap();
    assert_eq!(new2["label"], "two");
    assert_eq!(new2["network"], "public");
    assert_eq!(new2["adopted"], true);
    assert_eq!(new2["exists"], true);
    assert!(entries.iter().all(|entry| entry["sandbox_id"] != "sbx-old"));
    assert!(!backend.has_sandbox("sbx-old"));
    assert!(backend.has_sandbox("sbx-new1"));
    assert!(backend.has_sandbox("sbx-new2"));

    let (is_error, status) = tool_call(
        &client,
        &url,
        &session,
        3,
        "sandbox_status",
        json!({"sandbox_id": "sbx-new1"}),
    )
    .await;
    assert!(!is_error, "{status}");
    assert_eq!(status["adopted"], true);
    assert_eq!(status["network"], "none");
    assert_eq!(status["label"], "one");
    assert!(status["last_exec"].is_null());
    let created_at = status["created_at"].as_str().unwrap();
    let parsed =
        time::OffsetDateTime::parse(created_at, &time::format_description::well_known::Rfc3339)
            .unwrap();
    assert_eq!(parsed, newest);
    let max_expires = time::OffsetDateTime::parse(
        status["max_lifetime_expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let expected_max = newest + time::Duration::hours(4);
    assert!(
        (max_expires - expected_max).abs() < time::Duration::seconds(5),
        "max lifetime anchored to pod creation"
    );
}

#[tokio::test]
async fn v070_single_token_default_identity_and_disabled_rate_limit_compat() {
    let server = spawn_server().await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
        }
    });

    let health = client
        .get(format!("{}/healthz", server.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Missing and wrong tokens return the same generic 401.
    let (missing_status, missing_headers, missing_body) =
        post(&client, &url, &initialize, None, None).await;
    let (wrong_status, wrong_headers, wrong_body) = post(
        &client,
        &url,
        &initialize,
        None,
        Some("wrong-token-value-1234"),
    )
    .await;
    assert_eq!(missing_status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing_body, "");
    assert_eq!(wrong_body, "");
    assert_eq!(
        missing_headers.get("www-authenticate"),
        wrong_headers.get("www-authenticate")
    );

    // Legacy single-token configuration is unchanged and unlimited by default.
    let session = initialize_session(&client, &url).await;
    for id in 2..7 {
        let (status, _, body) = post(
            &client,
            &url,
            &json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {}}),
            Some(&session),
            Some(TOKEN),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"success\",token_id=\"default\"} 7"
        ),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"failure\",token_id=\"unknown\"} 2"
        ),
        "{metrics_text}"
    );
    assert!(!metrics_text.contains("sandbox_mcp_rate_limited_total"));
    assert!(!metrics_text.contains(TOKEN), "{metrics_text}");
}

#[tokio::test]
async fn v070_multi_token_auth_two_labeled_tokens_and_audit_identities() {
    const ZEROCLAW_TOKEN: &str = "multi-token-zeroclaw-0123456789";
    const OTHER_TOKEN: &str = "multi-token-other-0123456789";
    let tokens_json = json!([
        {"id": "zeroclaw", "token": ZEROCLAW_TOKEN, "rate_limit_per_min": 0},
        {"id": "other", "token": OTHER_TOKEN, "rate_limit_per_min": 0}
    ])
    .to_string();
    let tokens = TokenSet::parse_json(&tokens_json).unwrap();
    let limits = tokens.effective_limits(5);
    assert_eq!(limits, vec![0, 0]);
    let server =
        spawn_server_with_auth(Arc::new(FakeBackend::new()), false, 1, tokens, &limits).await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
        }
    });

    let (status, _, body) = post(&client, &url, &initialize, None, Some(ZEROCLAW_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, headers, body) = post(&client, &url, &initialize, None, Some(OTHER_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let other_session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        Some(&other_session),
        Some(OTHER_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, headers, body) = post(
        &client,
        &url,
        &initialize,
        None,
        Some("wrong-token-value-1234"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key("www-authenticate"));
    assert_eq!(body, "");
    let (status, _, body) = post(&client, &url, &initialize, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "");

    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"success\",token_id=\"zeroclaw\"} 1"
        ),
        "{metrics_text}"
    );
    assert!(
        metrics_text
            .contains("sandbox_mcp_auth_requests_total{outcome=\"success\",token_id=\"other\"} 2"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"failure\",token_id=\"unknown\"} 2"
        ),
        "{metrics_text}"
    );
    assert!(!metrics_text.contains("sandbox_mcp_rate_limited_total"));
    assert!(!metrics_text.contains(ZEROCLAW_TOKEN), "{metrics_text}");
    assert!(!metrics_text.contains(OTHER_TOKEN), "{metrics_text}");
}

#[tokio::test]
async fn v070_rate_limit_overrides_429_json_headers_and_non_mcp_exemption() {
    const UNLIMITED_TOKEN: &str = "rate-unlimited-0123456789";
    const BURST_TOKEN: &str = "rate-burst-0123456789";
    const GLOBAL_TOKEN: &str = "rate-global-0123456789";
    let tokens_json = json!([
        {"id": "unlimited", "token": UNLIMITED_TOKEN, "rate_limit_per_min": 0},
        {"id": "burst", "token": BURST_TOKEN, "rate_limit_per_min": 2},
        {"id": "global", "token": GLOBAL_TOKEN}
    ])
    .to_string();
    let tokens = TokenSet::parse_json(&tokens_json).unwrap();
    // Global default 1: unlimited overrides to 0, burst overrides to 2,
    // global has no override and therefore uses the default of 1.
    let limits = tokens.effective_limits(1);
    assert_eq!(limits, vec![0, 2, 1]);
    let server =
        spawn_server_with_auth(Arc::new(FakeBackend::new()), false, 1, tokens, &limits).await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "zeroclaw", "version": "0.9.1"}
        }
    });

    // Unauthenticated 401s never consume a token bucket.
    for _ in 0..4 {
        let (status, _, _) = post(&client, &url, &initialize, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = post(
            &client,
            &url,
            &initialize,
            None,
            Some("wrong-token-value-1234"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // Per-token 0 override disables limiting even though the global default is 1.
    let (status, headers, body) =
        post(&client, &url, &initialize, None, Some(UNLIMITED_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unlimited_session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    for id in 2..5 {
        let (status, _, body) = post(
            &client,
            &url,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
            Some(&unlimited_session),
            Some(UNLIMITED_TOKEN),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "request {id}: {body}");
    }

    // Per-token override 2 allows its burst, then the third authenticated
    // request is rejected before the MCP handler runs.
    let (status, headers, body) = post(&client, &url, &initialize, None, Some(BURST_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let burst_session = headers
        .get("Mcp-Session-Id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        Some(&burst_session),
        Some(BURST_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, headers, body) = post(
        &client,
        &url,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "sandbox_create", "arguments": {}}
        }),
        Some(&burst_session),
        Some(BURST_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(
        server.backend.create_calls(),
        0,
        "handler must not run on 429"
    );
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let retry_after: u64 = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .expect("Retry-After header")
        .parse()
        .expect("integer Retry-After");
    assert!(retry_after >= 1);
    let payload: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(payload["error"]["code"], "RATE_LIMITED");
    assert!(
        payload["error"]["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty())
    );
    assert_eq!(server.backend.create_calls(), 0);

    // Omitted per-token rate limit uses the global default of 1.
    let (status, _, body) = post(&client, &url, &initialize, None, Some(GLOBAL_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, headers, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        None,
        Some(GLOBAL_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(
        headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|seconds| seconds >= 1)
    );
    let payload: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(payload["error"]["code"], "RATE_LIMITED");

    // Health, readiness, and metrics are never rate-limited.
    for _ in 0..10 {
        let health = client
            .get(format!("{}/healthz", server.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let ready = client
            .get(format!("{}/readyz", server.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
    }
    for _ in 0..3 {
        let metrics_response = client.get(&server.metrics_url).send().await.unwrap();
        assert_eq!(metrics_response.status(), StatusCode::OK);
    }

    // A different allowed identity still proceeds normally after the 429s,
    // and its request reaches the MCP handler.
    let (status, _, body) = post(
        &client,
        &url,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "sandbox_create", "arguments": {}}
        }),
        Some(&unlimited_session),
        Some(UNLIMITED_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(server.backend.create_calls(), 1);

    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains("sandbox_mcp_rate_limited_total{token_id=\"burst\"} 1"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("sandbox_mcp_rate_limited_total{token_id=\"global\"} 1"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"success\",token_id=\"unlimited\"} 5"
        ),
        "{metrics_text}"
    );
    assert!(
        metrics_text
            .contains("sandbox_mcp_auth_requests_total{outcome=\"success\",token_id=\"burst\"} 3"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"failure\",token_id=\"unknown\"} 8"
        ),
        "{metrics_text}"
    );
    assert!(!metrics_text.contains(UNLIMITED_TOKEN), "{metrics_text}");
    assert!(!metrics_text.contains(BURST_TOKEN), "{metrics_text}");
    assert!(!metrics_text.contains(GLOBAL_TOKEN), "{metrics_text}");
}

#[tokio::test]
async fn v072_failed_auth_throttle_returns_429_and_spares_valid_tokens() {
    let tokens = TokenSet::single(BearerToken::new(TOKEN).unwrap());
    let limits = tokens.effective_limits(0);
    let server =
        spawn_server_with_auth_limits(Arc::new(FakeBackend::new()), false, 1, tokens, &limits, 3)
            .await;
    let client = Client::new();
    let url = format!("{}/mcp", server.base_url);
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}
        }
    });

    // Under the failed-auth threshold: normal generic 401 behavior.
    for _ in 0..3 {
        let (status, headers, body) = post(
            &client,
            &url,
            &initialize,
            None,
            Some("wrong-token-value-1234"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.contains_key("www-authenticate"));
        assert_eq!(body, "");
    }

    // Exceeding the failed-auth bucket returns the structured 429 shape.
    for _ in 0..2 {
        let (status, headers, body) = post(
            &client,
            &url,
            &initialize,
            None,
            Some("wrong-token-value-1234"),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = headers
            .get("retry-after")
            .expect("retry-after header")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(retry_after >= 1);
        assert!(
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/json"))
        );
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["error"]["code"], "RATE_LIMITED");
    }

    // Valid tokens are unaffected by the invalid-token flood and still reach
    // the MCP handler using their own token bucket.
    let session = initialize_session(&client, &url).await;
    let (status, _, body) = post(
        &client,
        &url,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        Some(&session),
        Some(TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let metrics_text = server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"failure\",token_id=\"unknown\"} 5"
        ),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("sandbox_mcp_rate_limited_total{token_id=\"unknown\"} 2"),
        "{metrics_text}"
    );

    // 0 disables failed-auth throttling entirely.
    let disabled_tokens = TokenSet::single(BearerToken::new(TOKEN).unwrap());
    let disabled_limits = disabled_tokens.effective_limits(0);
    let disabled_server = spawn_server_with_auth_limits(
        Arc::new(FakeBackend::new()),
        false,
        1,
        disabled_tokens,
        &disabled_limits,
        0,
    )
    .await;
    let disabled_url = format!("{}/mcp", disabled_server.base_url);
    for _ in 0..70 {
        let (status, _, _) = post(
            &client,
            &disabled_url,
            &initialize,
            None,
            Some("wrong-token-value-1234"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let metrics_text = disabled_server.metrics.encode().unwrap();
    assert!(
        metrics_text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"failure\",token_id=\"unknown\"} 70"
        ),
        "{metrics_text}"
    );
    assert!(
        !metrics_text.contains("sandbox_mcp_rate_limited_total"),
        "{metrics_text}"
    );
}
