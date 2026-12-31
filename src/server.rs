//! Axum wiring: authenticated MCP endpoint, health/readiness, and the
//! Prometheus metrics listener.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{any, get},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use tracing::error;

use crate::auth::{self, AuthState, TokenSet};
use crate::manager::SandboxManager;
use crate::mcp::McpHandler;
use crate::metrics::Metrics;
use crate::rate_limit::RateLimiter;

/// Type alias for the `rmcp` `Streamable HTTP` service used by the router.
pub type McpService = StreamableHttpService<McpHandler, LocalSessionManager>;

/// Build the `Streamable HTTP` service for `/mcp`.
///
/// `legacy_session_mode` is enabled so MCP clients on protocol versions
/// `<= 2025-11-25` (including `ZeroClaw`, which speaks `2024-11-05`) get a
/// session id and `SSE` responses, matching what `ZeroClaw`'s `HTTP` transport
/// implements. Newer stateless clients get JSON responses when possible.
pub fn build_mcp_service(
    manager: Arc<SandboxManager>,
    allowed_hosts: Vec<String>,
    max_request_bytes: usize,
) -> McpService {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(true)
        .with_json_response(true)
        .with_allowed_hosts(allowed_hosts)
        .with_max_request_body_bytes(max_request_bytes);
    StreamableHttpService::new(
        move || Ok(McpHandler::new(Arc::clone(&manager))),
        Arc::new(LocalSessionManager::default()),
        config,
    )
}

/// Build the main application router with explicit token identities, rate
/// limiter, and shared metrics registry. This is the only router constructor:
/// callers must construct [`RateLimiter`] from `tokens.effective_limits(...)`
/// (and the configured failed-auth limit), so a default rate limit cannot be
/// silently disabled.
pub fn build_router_with_auth(
    manager: Arc<SandboxManager>,
    tokens: Arc<TokenSet>,
    rate_limiter: Arc<RateLimiter>,
    metrics: Arc<Metrics>,
    ready: Arc<AtomicBool>,
    allowed_hosts: Vec<String>,
    max_request_bytes: usize,
) -> Router {
    let service = build_mcp_service(manager, allowed_hosts, max_request_bytes);

    let auth_state = AuthState {
        tokens,
        rate_limiter,
        metrics,
    };
    let mcp = Router::new()
        .route("/mcp", any(mcp_handler))
        .with_state(service)
        .layer(middleware::from_fn_with_state(
            auth_state,
            auth::require_bearer,
        ));

    let health = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(ready);

    mcp.merge(health)
}

/// Build the metrics listener router.
pub fn metrics_router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(metrics)
}

async fn mcp_handler(State(service): State<McpService>, request: Request) -> Response {
    service.handle(request).await.map(Body::new)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({"status": "ok"})))
}

async fn readyz(State(ready): State<Arc<AtomicBool>>) -> impl IntoResponse {
    if ready.load(Ordering::SeqCst) {
        (StatusCode::OK, Json(json!({"status": "ready"})))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "shutting_down"})),
        )
    }
}

async fn metrics_handler(State(metrics): State<Arc<Metrics>>) -> Response {
    match metrics.encode() {
        Ok(body) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(error) => {
            error!(event = "metrics_encode_failed", error = %error);
            (StatusCode::INTERNAL_SERVER_ERROR, "metrics encode failed").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests_support::test_components;
    use axum::http::Request as HttpRequest;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn health_and_ready_do_not_require_auth() {
        let (app, _manager) = test_components();
        let response = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn mcp_requires_bearer_token() {
        let (app, _manager) = test_components();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;

        let response = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));

        let response = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("authorization", "Bearer wrong-token-value-123")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("authorization", "Bearer test-token-0123456789")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&collected);
        assert!(text.contains("2024-11-05"), "{text}");
    }

    #[tokio::test]
    async fn metrics_endpoint_serves_prometheus_text() {
        let metrics = Arc::new(Metrics::new().unwrap());
        let app = metrics_router(Arc::clone(&metrics));
        metrics.record_create("created");
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(content_type.starts_with("text/plain"));
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&collected);
        assert!(text.contains("sandbox_mcp_active_sandboxes"));
        assert!(text.contains("sandbox_mcp_sandbox_create_total"));
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;
    use crate::auth::BearerToken;
    use crate::backend::ResourceLimits;
    use crate::backend::fake::FakeBackend;
    use crate::manager::{ManagerConfig, SandboxManager};
    use std::time::Duration;

    pub(crate) const TEST_TOKEN: &str = "test-token-0123456789";

    pub(crate) fn test_components() -> (Router, Arc<SandboxManager>) {
        let backend = Arc::new(FakeBackend::new());
        let config = ManagerConfig {
            idle_ttl: Duration::from_mins(30),
            max_lifetime: Duration::from_hours(4),
            cleanup_interval: Duration::from_secs(30),
            exec_default_timeout: Duration::from_secs(120),
            exec_max_timeout: Duration::from_secs(600),
            max_output_bytes: 262_144,
            max_file_bytes: 2 * 1024 * 1024,
            max_jobs: 8,
            max_sandboxes: 1,
            limits: ResourceLimits::default(),
        };
        let metrics = Arc::new(Metrics::new().unwrap());
        let manager = SandboxManager::new(backend, config, Arc::clone(&metrics));
        let tokens = Arc::new(TokenSet::single(BearerToken::new(TEST_TOKEN).unwrap()));
        // Explicitly pass the test's default per-token limit (0) rather than
        // relying on a constructor that could silently disable a configured
        // limit. The failed-auth throttle uses the production default (60).
        let limits = tokens.effective_limits(0);
        let rate_limiter = Arc::new(RateLimiter::with_auth_failure_limit(
            &limits,
            crate::auth::DEFAULT_AUTH_FAILURE_RATE_LIMIT_PER_MIN,
        ));
        let app = build_router_with_auth(
            Arc::clone(&manager),
            tokens,
            rate_limiter,
            metrics,
            Arc::new(AtomicBool::new(true)),
            vec!["localhost".into(), "127.0.0.1".into()],
            8 * 1024 * 1024,
        );
        (app, manager)
    }
}
