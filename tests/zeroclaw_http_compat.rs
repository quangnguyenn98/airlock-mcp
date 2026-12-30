//! Compatibility test mirroring `ZeroClaw` v0.9.1's `transport = "http"` client:
//! JSON-RPC POSTs with `Accept: application/json, text/event-stream`, SSE
//! response parsing, `Mcp-Session-Id` propagation, notification handling, and
//! protocol version `2024-11-05` negotiation.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use sandbox_mcp::auth::BearerToken;
use sandbox_mcp::backend::{ExecResult, ResourceLimits, fake::FakeBackend};
use sandbox_mcp::manager::{ManagerConfig, SandboxManager};
use sandbox_mcp::metrics::Metrics;
use sandbox_mcp::server::build_router;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const TOKEN: &str = "integration-test-token-0123456789";

struct TestServer {
    base_url: String,
    backend: Arc<FakeBackend>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_server() -> TestServer {
    let backend = Arc::new(FakeBackend::new());
    let config = ManagerConfig {
        idle_ttl: Duration::from_mins(30),
        max_lifetime: Duration::from_hours(4),
        cleanup_interval: Duration::from_secs(30),
        exec_default_timeout: Duration::from_secs(120),
        exec_max_timeout: Duration::from_secs(600),
        max_output_bytes: 262_144,
        max_file_bytes: 2 * 1024 * 1024,
        limits: ResourceLimits::default(),
    };
    let metrics = Arc::new(Metrics::new().unwrap());
    let manager = SandboxManager::new(Arc::clone(&backend) as _, config, metrics);
    let app = build_router(
        manager,
        BearerToken::new(TOKEN).unwrap(),
        Arc::new(AtomicBool::new(true)),
        vec!["localhost".into(), "127.0.0.1".into()],
        8 * 1024 * 1024,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    TestServer {
        base_url: format!("http://{addr}"),
        backend,
        handle,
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
            "sandbox_destroy"
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
    }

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

    // create again returns active sandbox.
    let (is_error, existing) =
        tool_call(&client, &url, &session, 4, "sandbox_create", json!({})).await;
    assert!(!is_error);
    assert_eq!(existing["created"], false);
    assert_eq!(existing["sandbox_id"], sandbox_id);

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
