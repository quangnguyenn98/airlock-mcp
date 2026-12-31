//! Server configuration from CLI flags and `SANDBOX_MCP_*` environment
//! variables.
//!
//! Defaults are intentionally generic (`sandbox-mcp`, `sandbox-workloads`) and
//! match the limits documented in the README. Secrets are never CLI flags: the
//! bearer token comes from an environment variable or a mounted file.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use thiserror::Error;

use crate::backend::ResourceLimits;

/// Backend selected at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum BackendKind {
    /// Kubernetes Pods running under the `gvisor` `RuntimeClass`.
    Kubernetes,
    /// In-memory fake for local development and tests (no isolation).
    Fake,
}

/// Top-level runtime configuration.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "sandbox-mcp",
    version,
    about = "MCP server exposing ephemeral gVisor sandboxes on Kubernetes"
)]
pub struct Config {
    /// Address for the MCP and health HTTP listener.
    #[arg(long, env = "SANDBOX_MCP_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,

    /// Address for the Prometheus metrics listener.
    #[arg(
        long,
        env = "SANDBOX_MCP_METRICS_LISTEN",
        default_value = "0.0.0.0:9090"
    )]
    pub metrics_listen: SocketAddr,

    /// Sandbox backend to use.
    #[arg(
        long,
        value_enum,
        env = "SANDBOX_MCP_BACKEND",
        default_value = "kubernetes"
    )]
    pub backend: BackendKind,

    /// Name of the environment variable that holds the bearer token.
    #[arg(
        long,
        env = "SANDBOX_MCP_TOKEN_ENV",
        default_value = "SANDBOX_MCP_TOKEN"
    )]
    pub token_env: String,

    /// Path to a file that holds the bearer token (mutually exclusive with the
    /// token environment variable).
    #[arg(long, env = "SANDBOX_MCP_TOKEN_FILE")]
    pub token_file: Option<PathBuf>,

    /// Path to a JSON file with multi-token identities (mutually exclusive
    /// with the single-token environment variable/file and with
    /// `SANDBOX_MCP_TOKENS`).
    #[arg(long, env = "SANDBOX_MCP_TOKENS_FILE")]
    pub tokens_file: Option<PathBuf>,

    /// Default per-token rate limit in requests per minute (0 disables).
    /// Per-token `rate_limit_per_min` values override this when present.
    #[arg(
        long,
        env = "SANDBOX_MCP_DEFAULT_RATE_LIMIT_PER_MIN",
        default_value_t = 0
    )]
    pub default_rate_limit_per_min: u32,

    /// Failed-authentication throttle in failed attempts per minute (0
    /// disables). Applies to unauthenticated failures only; valid tokens keep
    /// their own per-token buckets.
    #[arg(
        long,
        env = "SANDBOX_MCP_AUTH_FAILURE_RATE_LIMIT_PER_MIN",
        default_value_t = crate::auth::DEFAULT_AUTH_FAILURE_RATE_LIMIT_PER_MIN
    )]
    pub auth_failure_rate_limit_per_min: u32,

    /// Namespace where sandbox pods are created.
    #[arg(
        long,
        env = "SANDBOX_MCP_SANDBOX_NAMESPACE",
        default_value = "sandbox-workloads"
    )]
    pub sandbox_namespace: String,

    /// Container image used for sandbox pods. Pin by digest in production.
    #[arg(
        long,
        env = "SANDBOX_MCP_SANDBOX_IMAGE",
        default_value = "ghcr.io/quangnguyenn98/sandbox-image:0.1.0"
    )]
    pub sandbox_image: String,

    /// Image pull policy for sandbox pods.
    #[arg(
        long,
        env = "SANDBOX_MCP_SANDBOX_IMAGE_PULL_POLICY",
        default_value = "IfNotPresent"
    )]
    pub sandbox_image_pull_policy: String,

    /// `PriorityClass` applied to sandbox pods.
    #[arg(
        long,
        env = "SANDBOX_MCP_SANDBOX_PRIORITY_CLASS",
        default_value = "sandbox-workloads-low"
    )]
    pub sandbox_priority_class: String,

    /// Idle time before a sandbox is destroyed automatically.
    #[arg(long, env = "SANDBOX_MCP_IDLE_TTL_SECS", default_value_t = 1800)]
    pub idle_ttl_secs: u64,

    /// Hard maximum lifetime of a sandbox.
    #[arg(long, env = "SANDBOX_MCP_MAX_LIFETIME_SECS", default_value_t = 14_400)]
    pub max_lifetime_secs: u64,

    /// Interval between background cleanup passes.
    #[arg(long, env = "SANDBOX_MCP_CLEANUP_INTERVAL_SECS", default_value_t = 30)]
    pub cleanup_interval_secs: u64,

    /// Default `sandbox_exec` timeout when the caller does not pass one.
    #[arg(
        long,
        env = "SANDBOX_MCP_EXEC_DEFAULT_TIMEOUT_SECS",
        default_value_t = 120
    )]
    pub exec_default_timeout_secs: u64,

    /// Maximum accepted `sandbox_exec` timeout.
    #[arg(long, env = "SANDBOX_MCP_EXEC_MAX_TIMEOUT_SECS", default_value_t = 600)]
    pub exec_max_timeout_secs: u64,

    /// Maximum combined stdout+stderr returned by `sandbox_exec`.
    #[arg(long, env = "SANDBOX_MCP_MAX_OUTPUT_BYTES", default_value_t = 262_144)]
    pub max_output_bytes: usize,

    /// Maximum upload/download file size.
    #[arg(long, env = "SANDBOX_MCP_MAX_FILE_BYTES", default_value_t = 2_097_152)]
    pub max_file_bytes: usize,

    /// Maximum number of concurrent tracked background jobs per sandbox.
    #[arg(long, env = "SANDBOX_MCP_MAX_JOBS", default_value_t = 8)]
    pub max_jobs: usize,

    /// Maximum number of concurrently active sandboxes (1..=16).
    #[arg(long, env = "SANDBOX_MCP_MAX_SANDBOXES", default_value_t = 1)]
    pub max_sandboxes: usize,

    /// Maximum MCP HTTP request body size (must fit a base64 upload).
    #[arg(
        long,
        env = "SANDBOX_MCP_MAX_REQUEST_BYTES",
        default_value_t = 8_388_608
    )]
    pub max_request_bytes: usize,

    /// Maximum time to wait for a new sandbox pod to become ready.
    #[arg(long, env = "SANDBOX_MCP_CREATE_TIMEOUT_SECS", default_value_t = 90)]
    pub create_timeout_secs: u64,

    /// Extra `Host` header names accepted by the MCP endpoint (comma-separated).
    #[arg(
        long,
        env = "SANDBOX_MCP_ALLOWED_HOSTS",
        value_delimiter = ',',
        default_value = ""
    )]
    pub allowed_hosts: Vec<String>,

    /// Sandbox CPU request.
    #[arg(long, env = "SANDBOX_MCP_CPU_REQUEST", default_value = "100m")]
    pub cpu_request: String,

    /// Sandbox CPU limit.
    #[arg(long, env = "SANDBOX_MCP_CPU_LIMIT", default_value = "2")]
    pub cpu_limit: String,

    /// Sandbox memory request.
    #[arg(long, env = "SANDBOX_MCP_MEMORY_REQUEST", default_value = "128Mi")]
    pub memory_request: String,

    /// Sandbox memory limit.
    #[arg(long, env = "SANDBOX_MCP_MEMORY_LIMIT", default_value = "2Gi")]
    pub memory_limit: String,

    /// `/workspace` emptyDir sizeLimit.
    #[arg(long, env = "SANDBOX_MCP_WORKSPACE_SIZE_LIMIT", default_value = "4Gi")]
    pub workspace_size_limit: String,

    /// `/tmp` emptyDir sizeLimit.
    #[arg(long, env = "SANDBOX_MCP_TMP_SIZE_LIMIT", default_value = "1Gi")]
    pub tmp_size_limit: String,

    /// Sandbox ephemeral-storage request (covers rootfs + volumes).
    #[arg(
        long,
        env = "SANDBOX_MCP_EPHEMERAL_STORAGE_REQUEST",
        default_value = "6Gi"
    )]
    pub ephemeral_storage_request: String,

    /// Sandbox ephemeral-storage limit.
    #[arg(
        long,
        env = "SANDBOX_MCP_EPHEMERAL_STORAGE_LIMIT",
        default_value = "6Gi"
    )]
    pub ephemeral_storage_limit: String,
}

/// Configuration validation error.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(String),
}

impl Config {
    /// Validate cross-field constraints. Called before the server starts.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let err = |msg: String| Err(ConfigError::Invalid(msg));

        if self.token_env.trim().is_empty() {
            return err("token environment variable name must not be empty".into());
        }
        if self.default_rate_limit_per_min > crate::auth::MAX_RATE_LIMIT_PER_MIN {
            return err(format!(
                "default rate limit must not exceed {} requests per minute",
                crate::auth::MAX_RATE_LIMIT_PER_MIN
            ));
        }
        if self.auth_failure_rate_limit_per_min > crate::auth::MAX_RATE_LIMIT_PER_MIN {
            return err(format!(
                "auth failure rate limit must not exceed {} requests per minute",
                crate::auth::MAX_RATE_LIMIT_PER_MIN
            ));
        }
        if self.sandbox_namespace.trim().is_empty() {
            return err("sandbox namespace must not be empty".into());
        }
        if self.sandbox_image.trim().is_empty()
            || self.sandbox_image.chars().any(char::is_whitespace)
        {
            return err(
                "sandbox image must be a non-empty image reference without whitespace".into(),
            );
        }
        if self.sandbox_image.starts_with("scratch") {
            return err("invalid sandbox image".into());
        }
        if !matches!(
            self.sandbox_image_pull_policy.as_str(),
            "Always" | "IfNotPresent" | "Never"
        ) {
            return err("sandbox image pull policy must be Always, IfNotPresent, or Never".into());
        }
        if self.sandbox_priority_class.trim().is_empty() {
            return err("sandbox priority class must not be empty".into());
        }
        if self.max_lifetime_secs == 0 {
            return err("max lifetime must be greater than zero".into());
        }
        if self.max_lifetime_secs > 14_400 {
            return err("max lifetime must not exceed the 14400 second policy ceiling".into());
        }
        if self.idle_ttl_secs == 0 {
            return err("idle TTL must be greater than zero".into());
        }
        if self.idle_ttl_secs > self.max_lifetime_secs {
            return err("idle TTL must not exceed max lifetime".into());
        }
        if self.cleanup_interval_secs == 0 {
            return err("cleanup interval must be greater than zero".into());
        }
        if self.exec_default_timeout_secs == 0
            || self.exec_default_timeout_secs > self.exec_max_timeout_secs
        {
            return err("exec default timeout must be in 1..=exec max timeout".into());
        }
        if self.exec_max_timeout_secs > 600 {
            return err("exec max timeout must not exceed 600 seconds".into());
        }
        if !(1024..=16 * 1024 * 1024).contains(&self.max_output_bytes) {
            return err("max output bytes must be between 1 KiB and 16 MiB".into());
        }
        if !(1..=10 * 1024 * 1024).contains(&self.max_file_bytes) {
            return err("max file bytes must be between 1 byte and 10 MiB".into());
        }
        if !(1..=64).contains(&self.max_jobs) {
            return err("max jobs must be between 1 and 64".into());
        }
        if !(1..=16).contains(&self.max_sandboxes) {
            return err("max sandboxes must be between 1 and 16".into());
        }
        let min_request = self.max_file_bytes.div_ceil(3) * 4 + 4096;
        if self.max_request_bytes < min_request {
            return err(format!(
                "max request bytes ({}) must be at least {min_request} to carry a base64 upload",
                self.max_request_bytes
            ));
        }
        if self.create_timeout_secs == 0 || self.create_timeout_secs > 600 {
            return err("create timeout must be in 1..=600 seconds".into());
        }
        for (name, value) in [
            ("cpu request", &self.cpu_request),
            ("cpu limit", &self.cpu_limit),
            ("memory request", &self.memory_request),
            ("memory limit", &self.memory_limit),
            ("workspace size limit", &self.workspace_size_limit),
            ("tmp size limit", &self.tmp_size_limit),
            ("ephemeral-storage request", &self.ephemeral_storage_request),
            ("ephemeral-storage limit", &self.ephemeral_storage_limit),
        ] {
            if !valid_quantity(value) {
                return err(format!(
                    "{name} is not a valid Kubernetes quantity: {value:?}"
                ));
            }
        }
        let _ = self.max_lifetime_secs;
        Ok(())
    }

    /// Build the backend-facing resource limits snapshot.
    pub fn resource_limits(&self) -> ResourceLimits {
        ResourceLimits {
            cpu_request: self.cpu_request.clone(),
            cpu_limit: self.cpu_limit.clone(),
            memory_request: self.memory_request.clone(),
            memory_limit: self.memory_limit.clone(),
            workspace_size_limit: self.workspace_size_limit.clone(),
            tmp_size_limit: self.tmp_size_limit.clone(),
            ephemeral_storage_request: self.ephemeral_storage_request.clone(),
            ephemeral_storage_limit: self.ephemeral_storage_limit.clone(),
            active_deadline_seconds: u32::try_from(self.max_lifetime_secs.min(14_400))
                .unwrap_or(14_400),
        }
    }

    /// Default `Host` authorities accepted by the MCP endpoint, plus the
    /// configured extras. Entries without a port match any port.
    pub fn effective_allowed_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = [
            "localhost",
            "127.0.0.1",
            "::1",
            "sandbox-mcp",
            "sandbox-mcp.sandbox-mcp",
            "sandbox-mcp.sandbox-mcp.svc",
            "sandbox-mcp.sandbox-mcp.svc.cluster.local",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for host in self
            .allowed_hosts
            .iter()
            .map(|h| h.trim())
            .filter(|h| !h.is_empty())
        {
            if !hosts.iter().any(|existing| existing == host) {
                hosts.push(host.to_owned());
            }
        }
        hosts
    }

    pub fn idle_ttl(&self) -> Duration {
        Duration::from_secs(self.idle_ttl_secs)
    }

    pub fn max_lifetime(&self) -> Duration {
        Duration::from_secs(self.max_lifetime_secs)
    }

    pub fn cleanup_interval(&self) -> Duration {
        Duration::from_secs(self.cleanup_interval_secs)
    }

    pub fn exec_default_timeout(&self) -> Duration {
        Duration::from_secs(self.exec_default_timeout_secs)
    }

    pub fn exec_max_timeout(&self) -> Duration {
        Duration::from_secs(self.exec_max_timeout_secs)
    }

    pub fn create_timeout(&self) -> Duration {
        Duration::from_secs(self.create_timeout_secs)
    }
}

/// Conservative Kubernetes quantity validator: a positive decimal number with
/// an optional binary-decimal (`Ki`, `Mi`, `Gi`, `Ti`, `Pi`, `Ei`) or SI
/// (`n`, `u`, `m`, `k`, `M`, `G`, `T`, `P`, `E`) suffix, or a plain integer.
fn valid_quantity(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    let (number, suffix) = match value.find(|c: char| !c.is_ascii_digit() && c != '.') {
        Some(index) => (&value[..index], &value[index..]),
        None => (value, ""),
    };
    let valid_number = !number.is_empty()
        && number
            .parse::<f64>()
            .is_ok_and(|n| n.is_finite() && n > 0.0)
        && number.matches('.').count() <= 1
        && !number.starts_with('.');
    let valid_suffix = matches!(
        suffix,
        "" | "n"
            | "u"
            | "m"
            | "k"
            | "M"
            | "G"
            | "T"
            | "P"
            | "E"
            | "Ki"
            | "Mi"
            | "Gi"
            | "Ti"
            | "Pi"
            | "Ei"
    );
    valid_number && valid_suffix
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::parse_from(["sandbox-mcp"])
    }

    #[test]
    fn defaults_match_documented_limits() {
        let config = config();
        config.validate().expect("default config is valid");
        assert_eq!(config.idle_ttl_secs, 1800);
        assert_eq!(config.max_lifetime_secs, 14_400);
        assert_eq!(config.exec_default_timeout_secs, 120);
        assert_eq!(config.exec_max_timeout_secs, 600);
        assert_eq!(config.max_output_bytes, 262_144);
        assert_eq!(config.max_file_bytes, 2 * 1024 * 1024);
        assert_eq!(config.max_jobs, 8);
        assert_eq!(config.max_sandboxes, 1);
        assert_eq!(config.default_rate_limit_per_min, 0);
        assert_eq!(config.auth_failure_rate_limit_per_min, 60);
        assert!(config.tokens_file.is_none());
        assert_eq!(config.sandbox_namespace, "sandbox-workloads");
        assert_eq!(
            config.sandbox_image,
            "ghcr.io/quangnguyenn98/sandbox-image:0.1.0"
        );
        assert_eq!(config.resource_limits().cpu_limit, "2");
        assert_eq!(config.resource_limits().active_deadline_seconds, 14_400);
    }

    #[test]
    fn rejects_invalid_limits() {
        let mut c = config();
        c.idle_ttl_secs = 20_000;
        assert!(c.validate().is_err());

        let mut c = config();
        c.max_lifetime_secs = 14_401;
        assert!(c.validate().is_err());

        let mut c = config();
        c.exec_max_timeout_secs = 601;
        assert!(c.validate().is_err());

        let mut c = config();
        c.exec_default_timeout_secs = 601;
        assert!(c.validate().is_err());

        let mut c = config();
        c.max_request_bytes = 1024;
        assert!(c.validate().is_err());

        let mut c = config();
        c.memory_limit = "2 GB".into();
        assert!(c.validate().is_err());

        let mut c = config();
        c.max_file_bytes = 10 * 1024 * 1024;
        c.max_request_bytes = 16 * 1024 * 1024;
        assert!(c.validate().is_ok());

        let mut c = config();
        c.max_file_bytes = 10 * 1024 * 1024 + 1;
        assert!(c.validate().is_err());

        let mut c = config();
        c.max_jobs = 0;
        assert!(c.validate().is_err());
        c.max_jobs = 64;
        assert!(c.validate().is_ok());
        c.max_jobs = 65;
        assert!(c.validate().is_err());

        let mut c = config();
        c.max_sandboxes = 0;
        assert!(c.validate().is_err());
        c.max_sandboxes = 1;
        assert!(c.validate().is_ok());
        c.max_sandboxes = 16;
        assert!(c.validate().is_ok());
        c.max_sandboxes = 17;
        assert!(c.validate().is_err());

        let mut c = config();
        c.default_rate_limit_per_min = crate::auth::MAX_RATE_LIMIT_PER_MIN;
        assert!(c.validate().is_ok());
        c.default_rate_limit_per_min = crate::auth::MAX_RATE_LIMIT_PER_MIN + 1;
        assert!(c.validate().is_err());

        let mut c = config();
        c.auth_failure_rate_limit_per_min = 0;
        assert!(c.validate().is_ok());
        c.auth_failure_rate_limit_per_min = crate::auth::MAX_RATE_LIMIT_PER_MIN;
        assert!(c.validate().is_ok());
        c.auth_failure_rate_limit_per_min = crate::auth::MAX_RATE_LIMIT_PER_MIN + 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn auth_failure_rate_limit_flag_and_env_parse() {
        let config = Config::parse_from(["sandbox-mcp", "--auth-failure-rate-limit-per-min", "5"]);
        config
            .validate()
            .expect("auth failure rate limit 5 is valid");
        assert_eq!(config.auth_failure_rate_limit_per_min, 5);

        let config = Config::parse_from(["sandbox-mcp", "--auth-failure-rate-limit-per-min", "0"]);
        config
            .validate()
            .expect("0 disables auth failure throttling");
        assert_eq!(config.auth_failure_rate_limit_per_min, 0);
    }

    #[test]
    fn default_rate_limit_flag_parses() {
        let config = Config::parse_from(["sandbox-mcp", "--default-rate-limit-per-min", "60"]);
        config.validate().expect("rate limit 60 is valid");
        assert_eq!(config.default_rate_limit_per_min, 60);
    }

    #[test]
    fn max_sandboxes_flag_parses() {
        let config = Config::parse_from(["sandbox-mcp", "--max-sandboxes", "4"]);
        config.validate().expect("max_sandboxes=4 is valid");
        assert_eq!(config.max_sandboxes, 4);
    }

    #[test]
    fn quantity_validator() {
        for good in ["100m", "2", "128Mi", "4Gi", "0.5", "500M", "1e3"] {
            // `1e3` is intentionally not supported by our conservative parser.
            if good == "1e3" {
                assert!(!valid_quantity(good));
            } else {
                assert!(valid_quantity(good), "{good}");
            }
        }
        for bad in ["", "0", "-1", "2GB", "Gi", "1.2.3", "abc", "1gi"] {
            assert!(!valid_quantity(bad), "{bad}");
        }
    }

    #[test]
    fn allowed_hosts_include_service_names_and_extras() {
        let mut c = config();
        c.allowed_hosts = vec!["sandbox.internal".into(), "  ".into()];
        let hosts = c.effective_allowed_hosts();
        assert!(hosts.contains(&"sandbox-mcp".to_owned()));
        assert!(hosts.contains(&"sandbox.internal".to_owned()));
        assert!(!hosts.iter().any(|h| h.trim().is_empty()));
    }
}
