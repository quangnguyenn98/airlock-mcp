//! `sandbox-mcp` entrypoint.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use sandbox_mcp::backend::{
    SandboxBackend, fake::FakeBackend, kubernetes::KubernetesGvisorBackend,
};
use sandbox_mcp::config::{BackendKind, Config};
use sandbox_mcp::manager::{ManagerConfig, SandboxManager};
use sandbox_mcp::metrics::Metrics;
use sandbox_mcp::rate_limit::RateLimiter;
use sandbox_mcp::{auth, server};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sandbox-mcp: fatal: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let config = Config::parse();
    init_tracing();
    config
        .validate()
        .map_err(anyhow::Error::msg)
        .context("invalid configuration")?;

    let single_env = env_utf8(&config.token_env)?;
    let multi_inline = env_utf8("SANDBOX_MCP_TOKENS")?;
    let tokens = auth::TokenSet::resolve(
        single_env.as_deref(),
        config.token_file.as_deref(),
        multi_inline.as_deref(),
        config.tokens_file.as_deref(),
    )
    .context("bearer token configuration")?;
    let token_source = if config.tokens_file.is_some() || multi_inline.is_some() {
        if config.tokens_file.is_some() {
            "multi_file"
        } else {
            "multi_environment"
        }
    } else if config.token_file.is_some() {
        "file"
    } else {
        "environment"
    };
    let token_count = tokens.count();
    let rate_limits = tokens.effective_limits(config.default_rate_limit_per_min);
    let tokens = Arc::new(tokens);
    let rate_limiter = Arc::new(RateLimiter::with_auth_failure_limit(
        &rate_limits,
        config.auth_failure_rate_limit_per_min,
    ));

    let metrics = Arc::new(Metrics::new().context("initialize metrics")?);
    let backend: Arc<dyn SandboxBackend> = match config.backend {
        BackendKind::Kubernetes => {
            let kube_config = sandbox_mcp::backend::kubernetes::KubernetesConfig {
                namespace: config.sandbox_namespace.clone(),
                image: config.sandbox_image.clone(),
                image_pull_policy: config.sandbox_image_pull_policy.clone(),
                priority_class: config.sandbox_priority_class.clone(),
                limits: config.resource_limits(),
                create_timeout: config.create_timeout(),
            };
            let backend = KubernetesGvisorBackend::new(kube_config)
                .await
                .context("initialize Kubernetes backend")?;
            Arc::new(backend)
        }
        BackendKind::Fake => {
            warn!(
                event = "fake_backend_enabled",
                "using the in-memory fake backend; it provides no isolation and is for tests only"
            );
            Arc::new(FakeBackend::new())
        }
    };

    let manager_config = ManagerConfig::from(&config);
    let manager = SandboxManager::new(backend, manager_config, Arc::clone(&metrics));

    // Adopt surviving sandbox pods before binding listeners or serving
    // /readyz. Retries transient list failures with short backoff, then fails
    // closed with a non-zero exit.
    manager
        .adopt_existing()
        .await
        .context("adopt existing sandboxes")?;

    let main_listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind {}", config.listen))?;
    let metrics_listener = TcpListener::bind(config.metrics_listen)
        .await
        .with_context(|| format!("bind {}", config.metrics_listen))?;

    let ready = Arc::new(AtomicBool::new(true));
    let app = server::build_router_with_auth(
        Arc::clone(&manager),
        tokens,
        rate_limiter,
        Arc::clone(&metrics),
        Arc::clone(&ready),
        config.effective_allowed_hosts(),
        config.max_request_bytes,
    );
    let metrics_app = server::metrics_router(Arc::clone(&metrics));
    let shutdown = CancellationToken::new();

    let signal_shutdown = shutdown.clone();
    let signal_ready = Arc::clone(&ready);
    tokio::spawn(async move {
        wait_for_signal().await;
        info!(event = "shutdown_signal", "shutdown signal received");
        signal_ready.store(false, Ordering::SeqCst);
        signal_shutdown.cancel();
    });

    let cleanup_handle = manager.spawn_cleanup_task(shutdown.clone());

    let main_shutdown = shutdown.clone();
    let main_server = axum::serve(main_listener, app).with_graceful_shutdown(async move {
        main_shutdown.cancelled().await;
    });
    let metrics_shutdown = shutdown.clone();
    let metrics_server =
        axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(async move {
            metrics_shutdown.cancelled().await;
        });

    info!(
        event = "server_started",
        version = env!("CARGO_PKG_VERSION"),
        listen = %config.listen,
        metrics_listen = %config.metrics_listen,
        backend = ?config.backend,
        sandbox_namespace = %config.sandbox_namespace,
        token_source,
        token_count,
        default_rate_limit_per_min = config.default_rate_limit_per_min,
        auth_failure_rate_limit_per_min = config.auth_failure_rate_limit_per_min,
        idle_ttl_seconds = config.idle_ttl_secs,
        max_lifetime_seconds = config.max_lifetime_secs,
        max_output_bytes = config.max_output_bytes,
        max_file_bytes = config.max_file_bytes,
        max_jobs = config.max_jobs,
        max_sandboxes = config.max_sandboxes,
        "sandbox-mcp server started"
    );

    let servers = async { tokio::try_join!(main_server, metrics_server) };
    tokio::pin!(servers);
    let result = tokio::select! {
        result = &mut servers => result,
        () = async {
            shutdown.cancelled().await;
            tokio::time::sleep(Duration::from_secs(20)).await;
        } => {
            warn!(event = "shutdown_timeout", "graceful shutdown timed out; closing listeners");
            Ok(((), ()))
        }
    };

    ready.store(false, Ordering::SeqCst);
    shutdown.cancel();
    let _ = cleanup_handle.await;
    if let Err(error) = &result {
        error!(event = "server_error", error = %error, "HTTP server exited with an error");
    }
    if let Err(error) = tokio::time::timeout(Duration::from_secs(10), manager.shutdown()).await {
        warn!(event = "shutdown_cleanup_timeout", error = %error, "sandbox cleanup on shutdown timed out");
    }
    info!(event = "shutdown_complete", "sandbox-mcp stopped");

    result.context("HTTP server error")?;
    Ok(())
}

fn env_utf8(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(auth::TokenError::NonUnicode).context("bearer token configuration")
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(false)
        .with_span_list(false)
        .with_target(true)
        .init();
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(error) => {
                warn!(event = "signal_setup_failed", error = %error);
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            () = async { let _ = tokio::signal::ctrl_c().await; } => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
