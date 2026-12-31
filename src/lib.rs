//! `sandbox-mcp`: an MCP server that gives agents ephemeral gVisor sandboxes on
//! Kubernetes.
//!
//! The crate is split into a small number of layers:
//!
//! * [`backend`] — the `SandboxBackend` trait plus the Kubernetes gVisor and
//!   in-memory fake implementations.
//! * [`manager`] — bounded active-sandbox map (default single-slot, up to 16),
//!   per-sandbox idle/max TTLs, concurrency control, output/file limits,
//!   structured logging, and metrics.
//! * [`mcp`] — the MCP tool surface (`sandbox_create`, `sandbox_exec`, ...)
//!   implemented with the official `rmcp` SDK.
//! * [`server`] — axum wiring: bearer-authenticated `/mcp`, health endpoints,
//!   and a separate Prometheus metrics listener.

pub mod auth;
pub mod backend;
pub mod config;
pub mod manager;
pub mod mcp;
pub mod metrics;
pub mod paths;
pub mod rate_limit;
pub mod server;
