//! Prometheus metrics for sandbox lifecycle, exec, and file transfers.

use prometheus::{
    Encoder, GaugeVec, Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, Opts,
    Registry, TextEncoder, core::Collector,
};
use thiserror::Error;

/// Metric names shared with dashboards and alerts.
pub const METRIC_CREATE_TOTAL: &str = "sandbox_mcp_sandbox_create_total";
pub const METRIC_DESTROY_TOTAL: &str = "sandbox_mcp_sandbox_destroy_total";
pub const METRIC_ACTIVE_SANDBOXES: &str = "sandbox_mcp_active_sandboxes";
pub const METRIC_EXEC_TOTAL: &str = "sandbox_mcp_exec_total";
pub const METRIC_EXEC_DURATION_SECONDS: &str = "sandbox_mcp_exec_duration_seconds";
pub const METRIC_EXEC_OUTPUT_BYTES: &str = "sandbox_mcp_exec_output_bytes";
pub const METRIC_EXEC_TRUNCATED_TOTAL: &str = "sandbox_mcp_exec_truncated_total";
pub const METRIC_CLEANUP_FAILURES_TOTAL: &str = "sandbox_mcp_cleanup_failures_total";
pub const METRIC_FILE_TRANSFER_TOTAL: &str = "sandbox_mcp_file_transfer_total";
pub const METRIC_FILE_TRANSFER_BYTES_TOTAL: &str = "sandbox_mcp_file_transfer_bytes_total";
pub const METRIC_SANDBOX_IDLE_EXPIRES_TIMESTAMP_SECONDS: &str =
    "sandbox_mcp_sandbox_idle_expires_timestamp_seconds";
pub const METRIC_SANDBOX_AGE_SECONDS: &str = "sandbox_mcp_sandbox_age_seconds";
pub const METRIC_BUILD_INFO: &str = "sandbox_mcp_build_info";
pub const METRIC_AUTH_REQUESTS_TOTAL: &str = "sandbox_mcp_auth_requests_total";
pub const METRIC_RATE_LIMITED_TOTAL: &str = "sandbox_mcp_rate_limited_total";

#[derive(Debug, Error)]
pub enum MetricsError {
    #[error("failed to register metric: {0}")]
    Register(String),
    #[error("failed to encode metrics: {0}")]
    Encode(String),
}

/// Prometheus registry and collectors owned by the server.
#[derive(Clone)]
pub struct Metrics {
    registry: Registry,
    sandbox_create_total: IntCounterVec,
    sandbox_destroy_total: IntCounterVec,
    active_sandboxes: IntGauge,
    sandbox_idle_expires_timestamp_seconds: GaugeVec,
    sandbox_age_seconds: GaugeVec,
    exec_total: IntCounterVec,
    exec_duration_seconds: Histogram,
    exec_output_bytes: Histogram,
    exec_truncated_total: IntCounter,
    cleanup_failures_total: IntCounterVec,
    file_transfer_total: IntCounterVec,
    file_transfer_bytes_total: IntCounterVec,
    auth_requests_total: IntCounterVec,
    rate_limited_total: IntCounterVec,
}

impl Metrics {
    /// Create and register all collectors.
    pub fn new() -> Result<Self, MetricsError> {
        let registry = Registry::new();
        let register = |collector: Box<dyn Collector>| -> Result<(), MetricsError> {
            registry
                .register(collector)
                .map_err(|e| MetricsError::Register(e.to_string()))
        };

        let sandbox_create_total = IntCounterVec::new(
            Opts::new(
                METRIC_CREATE_TOTAL,
                "Total sandbox_create calls by outcome (created, existing, failed)",
            ),
            &["outcome"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let sandbox_destroy_total = IntCounterVec::new(
            Opts::new(
                METRIC_DESTROY_TOTAL,
                "Total sandbox destroy operations by outcome (destroyed, absent, failed)",
            ),
            &["outcome"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let active_sandboxes = IntGauge::new(
            METRIC_ACTIVE_SANDBOXES,
            "Number of currently active sandboxes managed by this server",
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let sandbox_idle_expires_timestamp_seconds = GaugeVec::new(
            Opts::new(
                METRIC_SANDBOX_IDLE_EXPIRES_TIMESTAMP_SECONDS,
                "Unix timestamp when each active sandbox's idle TTL expires",
            ),
            &["sandbox_id"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let sandbox_age_seconds = GaugeVec::new(
            Opts::new(
                METRIC_SANDBOX_AGE_SECONDS,
                "Age of each active sandbox in seconds",
            ),
            &["sandbox_id"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let exec_total = IntCounterVec::new(
            Opts::new(
                METRIC_EXEC_TOTAL,
                "Total sandbox_exec calls by outcome (success, timeout, error)",
            ),
            &["outcome"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let exec_duration_seconds = Histogram::with_opts(
            HistogramOpts::new(
                METRIC_EXEC_DURATION_SECONDS,
                "Duration of sandbox_exec calls in seconds",
            )
            .buckets(vec![
                0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
            ]),
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let exec_output_bytes = Histogram::with_opts(
            HistogramOpts::new(
                METRIC_EXEC_OUTPUT_BYTES,
                "Combined stdout+stderr bytes produced by sandbox_exec",
            )
            .buckets(vec![
                1_024.0,
                4_096.0,
                16_384.0,
                65_536.0,
                262_144.0,
                1_048_576.0,
                4_194_304.0,
                16_777_216.0,
            ]),
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let exec_truncated_total = IntCounter::new(
            METRIC_EXEC_TRUNCATED_TOTAL,
            "Total sandbox_exec results truncated by the output limit",
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let cleanup_failures_total = IntCounterVec::new(
            Opts::new(
                METRIC_CLEANUP_FAILURES_TOTAL,
                "Total cleanup failures by kind (expiry, destroy, orphan)",
            ),
            &["kind"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let file_transfer_total = IntCounterVec::new(
            Opts::new(
                METRIC_FILE_TRANSFER_TOTAL,
                "Total sandbox file transfers by direction and outcome",
            ),
            &["direction", "outcome"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let file_transfer_bytes_total = IntCounterVec::new(
            Opts::new(
                METRIC_FILE_TRANSFER_BYTES_TOTAL,
                "Total bytes transferred through sandbox upload/download",
            ),
            &["direction"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let auth_requests_total = IntCounterVec::new(
            Opts::new(
                METRIC_AUTH_REQUESTS_TOTAL,
                "Total authenticated MCP request attempts by token id and outcome (success, failure)",
            ),
            &["token_id", "outcome"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let rate_limited_total = IntCounterVec::new(
            Opts::new(
                METRIC_RATE_LIMITED_TOTAL,
                "Total MCP requests rejected by the per-token rate limiter or the failed-auth throttle (token_id=\"unknown\")",
            ),
            &["token_id"],
        )
        .map_err(|e| MetricsError::Register(e.to_string()))?;
        let build_info = IntGauge::new(METRIC_BUILD_INFO, "sandbox-mcp build information")
            .map_err(|e| MetricsError::Register(e.to_string()))?;

        for collector in [
            Box::new(sandbox_create_total.clone()) as Box<dyn Collector>,
            Box::new(sandbox_destroy_total.clone()),
            Box::new(active_sandboxes.clone()),
            Box::new(sandbox_idle_expires_timestamp_seconds.clone()),
            Box::new(sandbox_age_seconds.clone()),
            Box::new(exec_total.clone()),
            Box::new(exec_duration_seconds.clone()),
            Box::new(exec_output_bytes.clone()),
            Box::new(exec_truncated_total.clone()),
            Box::new(cleanup_failures_total.clone()),
            Box::new(file_transfer_total.clone()),
            Box::new(file_transfer_bytes_total.clone()),
            Box::new(auth_requests_total.clone()),
            Box::new(rate_limited_total.clone()),
            Box::new(build_info.clone()),
        ] {
            register(collector)?;
        }

        build_info.set(1);

        Ok(Self {
            registry,
            sandbox_create_total,
            sandbox_destroy_total,
            active_sandboxes,
            sandbox_idle_expires_timestamp_seconds,
            sandbox_age_seconds,
            exec_total,
            exec_duration_seconds,
            exec_output_bytes,
            exec_truncated_total,
            cleanup_failures_total,
            file_transfer_total,
            file_transfer_bytes_total,
            auth_requests_total,
            rate_limited_total,
        })
    }

    pub fn record_create(&self, outcome: &str) {
        self.sandbox_create_total
            .with_label_values(&[outcome])
            .inc();
    }

    pub fn record_destroy(&self, outcome: &str) {
        self.sandbox_destroy_total
            .with_label_values(&[outcome])
            .inc();
    }

    pub fn set_active_sandboxes(&self, count: i64) {
        self.active_sandboxes.set(count);
    }

    pub fn record_exec(&self, outcome: &str, duration_secs: f64) {
        self.exec_total.with_label_values(&[outcome]).inc();
        self.exec_duration_seconds.observe(duration_secs);
    }

    #[allow(clippy::cast_precision_loss)]
    pub fn record_exec_output(&self, bytes: usize) {
        self.exec_output_bytes.observe(bytes as f64);
    }

    pub fn record_exec_truncated(&self) {
        self.exec_truncated_total.inc();
    }

    pub fn set_sandbox_lifecycle(
        &self,
        sandbox_id: &str,
        idle_expires_timestamp_seconds: f64,
        age_seconds: f64,
    ) {
        self.sandbox_idle_expires_timestamp_seconds
            .with_label_values(&[sandbox_id])
            .set(idle_expires_timestamp_seconds);
        self.sandbox_age_seconds
            .with_label_values(&[sandbox_id])
            .set(age_seconds);
    }

    pub fn clear_sandbox_lifecycle(&self, sandbox_id: &str) {
        let _ = self
            .sandbox_idle_expires_timestamp_seconds
            .remove_label_values(&[sandbox_id]);
        let _ = self.sandbox_age_seconds.remove_label_values(&[sandbox_id]);
    }

    pub fn record_cleanup_failure(&self, kind: &str) {
        self.cleanup_failures_total.with_label_values(&[kind]).inc();
    }

    pub fn record_file_transfer(&self, direction: &str, outcome: &str, bytes: usize) {
        self.file_transfer_total
            .with_label_values(&[direction, outcome])
            .inc();
        if outcome == "success" {
            self.file_transfer_bytes_total
                .with_label_values(&[direction])
                .inc_by(bytes as u64);
        }
    }

    pub fn record_auth_request(&self, token_id: &str, outcome: &str) {
        self.auth_requests_total
            .with_label_values(&[token_id, outcome])
            .inc();
    }

    pub fn record_rate_limited(&self, token_id: &str) {
        self.rate_limited_total.with_label_values(&[token_id]).inc();
    }

    /// Render the registry in Prometheus text exposition format.
    pub fn encode(&self) -> Result<String, MetricsError> {
        let families = self.registry.gather();
        let mut buffer = Vec::new();
        TextEncoder::new()
            .encode(&families, &mut buffer)
            .map_err(|e| MetricsError::Encode(e.to_string()))?;
        String::from_utf8(buffer).map_err(|e| MetricsError::Encode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_expected_metric_names() {
        let metrics = Metrics::new().unwrap();
        metrics.record_create("created");
        metrics.record_destroy("destroyed");
        metrics.set_active_sandboxes(1);
        metrics.record_exec("success", 0.25);
        metrics.record_exec_output(42);
        metrics.record_exec_truncated();
        metrics.set_sandbox_lifecycle("sbx-test", 1_700_000_000.0, 12.5);
        metrics.record_cleanup_failure("orphan");
        metrics.record_file_transfer("upload", "success", 10);
        metrics.record_auth_request("default", "success");
        metrics.record_auth_request("unknown", "failure");
        metrics.record_rate_limited("default");
        let text = metrics.encode().unwrap();
        for name in [
            METRIC_CREATE_TOTAL,
            METRIC_DESTROY_TOTAL,
            METRIC_ACTIVE_SANDBOXES,
            METRIC_SANDBOX_IDLE_EXPIRES_TIMESTAMP_SECONDS,
            METRIC_SANDBOX_AGE_SECONDS,
            METRIC_EXEC_TOTAL,
            METRIC_EXEC_DURATION_SECONDS,
            METRIC_EXEC_OUTPUT_BYTES,
            METRIC_EXEC_TRUNCATED_TOTAL,
            METRIC_CLEANUP_FAILURES_TOTAL,
            METRIC_FILE_TRANSFER_TOTAL,
            METRIC_FILE_TRANSFER_BYTES_TOTAL,
            METRIC_AUTH_REQUESTS_TOTAL,
            METRIC_RATE_LIMITED_TOTAL,
            METRIC_BUILD_INFO,
        ] {
            assert!(text.contains(name), "missing {name} in:\n{text}");
        }
        assert!(text.contains("sandbox_mcp_active_sandboxes 1"));
        assert!(text.contains("sandbox_mcp_sandbox_create_total{outcome=\"created\"} 1"));
        assert!(text.contains(
            "sandbox_mcp_sandbox_idle_expires_timestamp_seconds{sandbox_id=\"sbx-test\"} 1700000000"
        ));
        assert!(text.contains("sandbox_mcp_sandbox_age_seconds{sandbox_id=\"sbx-test\"} 12.5"));
        assert!(text.contains("sandbox_mcp_exec_output_bytes_count 1"));
        assert!(text.contains("sandbox_mcp_exec_truncated_total 1"));
        assert!(text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"success\",token_id=\"default\"} 1"
        ));
        assert!(text.contains(
            "sandbox_mcp_auth_requests_total{outcome=\"failure\",token_id=\"unknown\"} 1"
        ));
        assert!(text.contains("sandbox_mcp_rate_limited_total{token_id=\"default\"} 1"));

        metrics.clear_sandbox_lifecycle("sbx-test");
        let text = metrics.encode().unwrap();
        assert!(!text.contains("sandbox_id=\"sbx-test\""), "{text}");
    }
}
