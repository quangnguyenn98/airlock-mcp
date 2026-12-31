//! MCP tool surface implemented with `rmcp`.
//!
//! Twelve tools are exposed: `sandbox_create`, `sandbox_exec`, `sandbox_upload`,
//! `sandbox_download`, `sandbox_status`, `sandbox_list`, `sandbox_extend`,
//! `sandbox_reset`, `sandbox_destroy`, `sandbox_ls`, `sandbox_jobs`, and
//! `sandbox_kill`.
//! Inputs are described with JSON Schema
//! generated from `serde`/`schemars` types. Tool errors are returned as
//! `isError: true` results with structured JSON so the model can see and
//! correct them.

use std::collections::BTreeMap;
use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::common::schema_for_input,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        ListToolsResult, PaginatedRequestParams, ResourceContents, ServerCapabilities,
        ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::backend::NetworkMode;
use crate::manager::{DownloadOutput, ExecOptions, ManagerError, SandboxManager, TransferEncoding};

pub const TOOL_CREATE: &str = "sandbox_create";
pub const TOOL_EXEC: &str = "sandbox_exec";
pub const TOOL_UPLOAD: &str = "sandbox_upload";
pub const TOOL_DOWNLOAD: &str = "sandbox_download";
pub const TOOL_STATUS: &str = "sandbox_status";
pub const TOOL_LIST: &str = "sandbox_list";
pub const TOOL_EXTEND: &str = "sandbox_extend";
pub const TOOL_RESET: &str = "sandbox_reset";
pub const TOOL_DESTROY: &str = "sandbox_destroy";
pub const TOOL_LS: &str = "sandbox_ls";
pub const TOOL_JOBS: &str = "sandbox_jobs";
pub const TOOL_KILL: &str = "sandbox_kill";

const INSTRUCTIONS: &str = "Tools for running untrusted code in an isolated gVisor sandbox on Kubernetes. \
Call sandbox_create before sandbox_exec/upload/download/ls/jobs/kill. Active sandboxes are tracked in a \
bounded map (max_sandboxes, default 1, up to 16); sandbox_list returns them. When exactly one sandbox is \
active, an omitted sandbox_id targets it; when multiple are active you must pass sandbox_id (omitting it \
returns AMBIGUOUS_SANDBOX with the active count and ids), and when none is active those tools return \
NO_ACTIVE_SANDBOX. With max_sandboxes=1 sandbox_create returns the existing active sandbox (created=false); \
with max_sandboxes>1 each create makes a new sandbox up to capacity and returns SANDBOX_LIMIT when full. \
Files live under /workspace and persist per sandbox until it is destroyed or its idle/max lifetime \
expires; sandbox_reset destroys the selected sandbox and starts a fresh empty one with the same label and \
network mode (no workspace restore). sandbox_create accepts network='public' (default for each new sandbox: \
DNS plus public internet, private and metadata ranges blocked) or network='none' (no egress at all, \
including DNS); the mode is immutable for that sandbox lifetime, and with max_sandboxes=1 a conflicting \
create returns NETWORK_MISMATCH. sandbox_extend explicitly extends the selected sandbox's idle TTL (bounded \
by idle_ttl_seconds and its hard max lifetime). Commands run as root inside the sandbox, but the sandbox has \
no credentials, no host mounts, and no access to private cluster networks; do not place secrets in it. \
sandbox_exec accepts per-call env vars (not HOME/TMPDIR/PATH), remembers the last explicit cwd per sandbox, \
and can run detached background jobs (sandbox_jobs lists them, sandbox_kill terminates them; jobs do not \
keep the sandbox alive and die with it). Truncated exec output returns a log_path under the workspace; \
sandbox_download supports offset/length slices; sandbox_ls lists workspace directories. Binary files \
downloaded with sandbox_download return an MCP embedded resource blob so clients can materialize them as \
attachments without base64 entering the model context.";

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    /// Optional short human-readable label stored with the sandbox.
    label: Option<String>,
    /// Network mode: `public` (default for a new sandbox; DNS plus public
    /// internet with private/metadata ranges blocked) or `none` (no egress at
    /// all, including DNS). Immutable for that sandbox lifetime. With
    /// `max_sandboxes=1`, when a sandbox is already active omit this to return
    /// it unchanged or pass the same mode; a different mode returns
    /// `NETWORK_MISMATCH`. With `max_sandboxes>1` this applies to the new
    /// sandbox.
    network: Option<NetworkMode>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExecArgs {
    /// Sandbox to use. Optional when exactly one sandbox is active; required
    /// when multiple sandboxes are active (omitting it returns
    /// `AMBIGUOUS_SANDBOX`). If provided it must be an active sandbox id.
    sandbox_id: Option<String>,
    /// Shell command executed as `bash -lc <command>` in a fresh shell.
    command: String,
    /// Working directory under `/workspace` (absolute `/workspace/...` or
    /// relative to the sandbox's remembered cwd). Omit to reuse the last
    /// successfully used explicit cwd (default `/workspace`). Escapes outside
    /// `/workspace` are rejected.
    cwd: Option<String>,
    /// Timeout in seconds. Defaults to the server default (120s) and must not
    /// exceed the server maximum (600s). For background jobs, omitted means
    /// run until the sandbox is destroyed.
    timeout: Option<u64>,
    /// Extra environment variables for this call only. Maximum 64 variables
    /// and 32 KiB total; names match `[A-Za-z_][A-Za-z0-9_]*`; values must not
    /// contain NUL; HOME, TMPDIR, and PATH are reserved and rejected.
    env: Option<BTreeMap<String, String>>,
    /// When true, start the command detached and return job metadata instead
    /// of waiting for output. Default false.
    #[serde(default)]
    background: bool,
}

/// Encoding for `sandbox_upload` content.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum UploadEncoding {
    #[default]
    Text,
    Base64,
}

impl schemars::JsonSchema for UploadEncoding {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "UploadEncoding".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "enum": ["text", "base64"],
            "description": "Content encoding: text (default) or base64."
        })
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UploadArgs {
    /// Sandbox to use. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
    /// Destination path relative to `/workspace`. Absolute paths, `.`/`..`,
    /// empty components, and symlink escapes are rejected.
    path: String,
    /// File content as UTF-8 text or standard base64.
    content: String,
    /// Content encoding: `text` (default) or `base64`.
    #[serde(default)]
    encoding: UploadEncoding,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DownloadArgs {
    /// Sandbox to use. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
    /// File path relative to `/workspace`. Symlink escapes are rejected.
    path: String,
    /// Byte offset to start reading from (default 0). Must not exceed the file
    /// size; offset equal to the file size returns an empty slice.
    offset: Option<u64>,
    /// Number of bytes to return, `1..=max_file_bytes`. Omitted reads up to
    /// `max_file_bytes` from offset. A full download with no offset or length
    /// keeps the total-file size cap.
    length: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LsArgs {
    /// Sandbox to use. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
    /// Directory path relative to `/workspace` (default workspace root).
    /// Absolute paths, traversal, and symlink escapes are rejected.
    path: Option<String>,
    /// Include size, mode, and mtime metadata for each entry.
    #[serde(default)]
    long: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct JobsArgs {
    /// Sandbox to use. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct KillArgs {
    /// Sandbox to use. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
    /// Background job id returned by `sandbox_exec` with background=true.
    job_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    /// Sandbox to inspect. Optional when exactly one sandbox is active;
    /// required when multiple are active (omitting it returns
    /// `AMBIGUOUS_SANDBOX`). If provided and not active the result reports
    /// `exists: false`.
    sandbox_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExtendArgs {
    /// Sandbox to extend. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
    /// Idle TTL in seconds to set from now. Defaults to `idle_ttl_seconds` and
    /// must be `1..=idle_ttl_seconds`; the effective expiry is capped by the
    /// hard max lifetime. Counts as sandbox activity.
    ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ResetArgs {
    /// Sandbox to reset. Optional when exactly one sandbox is active; required when multiple are active.
    sandbox_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DestroyArgs {
    /// Sandbox to destroy. Optional when exactly one sandbox is active;
    /// required when multiple are active (omitting it returns
    /// `AMBIGUOUS_SANDBOX`). If provided and not active the result reports
    /// existed=false; destroying a missing sandbox is idempotent.
    sandbox_id: Option<String>,
}

struct ToolFailure {
    code: &'static str,
    message: String,
}

impl From<ManagerError> for ToolFailure {
    fn from(error: ManagerError) -> Self {
        Self {
            code: error.code(),
            message: error.public_message(),
        }
    }
}

impl ToolFailure {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: "INVALID_ARGUMENTS",
            message: message.into(),
        }
    }
}

/// `rmcp` server handler backed by [`SandboxManager`].
#[derive(Clone)]
pub struct McpHandler {
    manager: Arc<SandboxManager>,
}

impl McpHandler {
    #[must_use]
    pub fn new(manager: Arc<SandboxManager>) -> Self {
        Self { manager }
    }

    fn tool_definitions(&self) -> Vec<Tool> {
        let config = self.manager.config();
        let max_output_kib = config.max_output_bytes / 1024;
        let max_file_kib = config.max_file_bytes / 1024;
        let default_timeout = config.exec_default_timeout.as_secs();
        let max_timeout = config.exec_max_timeout.as_secs();
        let idle_ttl_seconds = config.idle_ttl.as_secs();
        let idle_minutes = idle_ttl_seconds / 60;
        let max_hours = config.max_lifetime.as_secs() / 3600;
        let limits = &config.limits;

        let create_schema = schema_for_input::<CreateArgs>().expect("create schema");
        let exec_schema = schema_for_input::<ExecArgs>().expect("exec schema");
        let upload_schema = schema_for_input::<UploadArgs>().expect("upload schema");
        let download_schema = schema_for_input::<DownloadArgs>().expect("download schema");
        let status_schema = schema_for_input::<StatusArgs>().expect("status schema");
        let extend_schema = schema_for_input::<ExtendArgs>().expect("extend schema");
        let reset_schema = schema_for_input::<ResetArgs>().expect("reset schema");
        let destroy_schema = schema_for_input::<DestroyArgs>().expect("destroy schema");
        let ls_schema = schema_for_input::<LsArgs>().expect("ls schema");
        let jobs_schema = schema_for_input::<JobsArgs>().expect("jobs schema");
        let kill_schema = schema_for_input::<KillArgs>().expect("kill schema");
        let list_schema = schema_for_input::<ListArgs>().expect("list schema");
        let max_sandboxes = config.max_sandboxes;

        vec![
            Tool::new(
                TOOL_CREATE,
                format!(
                    "Create or return the active isolated gVisor sandbox for running untrusted code. \
When max_sandboxes is 1 (the default), only one sandbox can be active: an existing sandbox is returned \
with created=false when network is omitted or matches; a different explicit network returns \
NETWORK_MISMATCH. When max_sandboxes is greater than 1 (configured maximum: {max_sandboxes}), each call \
creates a new sandbox up to capacity and returns SANDBOX_LIMIT when full (no eviction or reuse); pass \
the returned sandbox_id to tools on subsequent calls because omitting sandbox_id while multiple \
sandboxes are active returns AMBIGUOUS_SANDBOX. The response includes hint when max_sandboxes is \
greater than 1. network \
is 'public' (default for a new sandbox: DNS plus public internet, private/metadata ranges blocked) or \
'none' (no egress at all, including DNS), immutable for that sandbox lifetime. Limits: {} CPU, {} memory, \
/workspace {} (emptyDir), /tmp {}; idle TTL {} minutes; max lifetime {} hours. The sandbox starts empty \
and is destroyed automatically on expiry or via sandbox_destroy/sandbox_reset.",
                    limits.cpu_limit,
                    limits.memory_limit,
                    limits.workspace_size_limit,
                    limits.tmp_size_limit,
                    idle_minutes,
                    max_hours
                ),
                create_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(false).idempotent(true)),
            Tool::new(
                TOOL_EXEC,
                format!(
                    "Run a command inside the active sandbox as `bash -lc <command>` in a fresh shell. \
The working directory defaults to the sandbox's remembered cwd (initially /workspace); explicit cwd \
values are remembered after a successful exec and relative paths resolve against the remembered cwd. \
Optional env adds variables for this call only (max 64 vars / 32 KiB; HOME, TMPDIR, PATH are reserved). \
Files persist between calls. Commands run as root inside gVisor but the sandbox has no credentials, PVC, \
or cluster-network access. Combined stdout+stderr returned is capped at {max_output_kib} KiB with a \
truncation marker; when truncated the full combined output is saved under /workspace/.airlock/exec and \
returned as log_path. Default timeout {default_timeout}s, maximum {max_timeout}s; timed-out commands are \
killed. With background=true the command starts detached (same cwd/env; timeout omitted runs until the \
sandbox is destroyed) and returns job_id, pid, log_path, started_at, and timeout_seconds; background jobs \
do not extend idle TTL. Returns exit_code, duration_ms, stdout, stderr, timed_out, and truncated."
                ),
                exec_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
            Tool::new(
                TOOL_UPLOAD,
                format!(
                    "Write a file under /workspace in the active sandbox, creating parent directories safely. \
path must be relative to /workspace; absolute paths, '.'/'..' components, symlink escapes, and host \
paths are rejected. Maximum file size {max_file_kib} KiB. encoding is 'text' (default) or 'base64' for \
binary data. Returns the path, decoded size, and encoding."
                ),
                upload_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(false).idempotent(false)),
            Tool::new(
                TOOL_DOWNLOAD,
                format!(
                    "Read a file under /workspace from the active sandbox. Maximum {max_file_kib} KiB per call. \
Optional offset (default 0) and length (1..={max_file_kib} KiB) return a byte slice even when the whole \
file is larger; offset past the file size returns OUT_OF_RANGE and offset equal to the file size returns \
an empty slice. A full download with no offset or length keeps the total-file size cap. Symlink and path \
escapes are rejected. Responses include offset, length, total_bytes, and eof. Text files return JSON text \
with sandbox_id, path, size_bytes, encoding='text', content, offset, length, total_bytes, and eof. Binary \
files return a metadata JSON text block (sandbox_id, path, size_bytes, encoding='base64', mime_type, \
resource_uri, offset, length, total_bytes, eof) plus an MCP embedded resource blob (type 'resource') \
carrying the returned slice as base64 so clients that materialize embedded resources can save it directly \
as an attachment."
                ),
                download_schema,
            )
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true)),
            Tool::new(
                TOOL_STATUS,
                "Report whether a sandbox exists, its pod phase, label, network mode, whether it was \
re-adopted after a server restart, creation time, idle/max lifetime deadlines, resource limits, and the \
most recent exec summary (bounded command preview, exit code, duration, timeout, truncation). Optional \
sandbox_id when one sandbox is active; with multiple active sandboxes pass sandbox_id or the call returns \
AMBIGUOUS_SANDBOX. Read-only: use sandbox_list to inspect all sandboxes and sandbox_extend to extend the \
idle TTL."
                    .to_owned(),
                status_schema,
            )
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true)),
            Tool::new(
                TOOL_EXTEND,
                format!(
                    "Explicitly extend the selected sandbox's idle TTL without changing the hard max lifetime \
or workspace contents. Optional sandbox_id when one sandbox is active; with multiple active sandboxes \
pass sandbox_id or the call returns AMBIGUOUS_SANDBOX. ttl_secs defaults to idle_ttl_seconds \
({idle_minutes} minutes) and must be in 1..={idle_ttl_seconds}; larger or zero values return \
INVALID_ARGUMENTS. Rejected if the sandbox has reached its hard max lifetime. Sets idle_expires_at = \
min(now + ttl_secs, max_lifetime_expires_at), counts as activity, and returns sandbox_id, ttl_seconds, \
idle_expires_at, and max_lifetime_expires_at."
                ),
                extend_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(false).idempotent(false)),
            Tool::new(
                TOOL_RESET,
                "Destroy the selected sandbox immediately and create a fresh empty sandbox with the same \
label and network mode. Optional sandbox_id when one sandbox is active; with multiple active sandboxes \
pass sandbox_id or the call returns AMBIGUOUS_SANDBOX. Returns a NEW sandbox_id and the \
sandbox_create-style output with created=true, including a hint to pass sandbox_id on later calls when \
max_sandboxes is greater than 1. /workspace contents are NOT restored or snapshotted \
(future work). Returns NO_ACTIVE_SANDBOX when no sandbox is active; destroy/create failures return \
structured errors."
                    .to_owned(),
                reset_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(true).idempotent(false)),
            Tool::new(
                TOOL_DESTROY,
                "Immediately delete the selected sandbox pod and all processes, background jobs, and files \
in it. Optional sandbox_id when one sandbox is active; with multiple active sandboxes pass sandbox_id or \
the call returns AMBIGUOUS_SANDBOX. Idempotent: returns existed=false, destroyed=false when no matching \
sandbox is active."
                    .to_owned(),
                destroy_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(true).idempotent(true)),
            Tool::new(
                TOOL_LS,
                "List a directory under /workspace in the active sandbox (default workspace root). Paths are \
relative to /workspace; absolute paths, traversal, and symlink escapes are rejected. Returns up to 1000 \
entries with name and type, plus truncated=true when capped. long=true adds size, mode, and mtime."
                    .to_owned(),
                ls_schema,
            )
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true)),
            Tool::new(
                TOOL_JOBS,
                "List tracked background jobs for the active sandbox. Returns job_id, pid, status \
(\"running\" or \"exited\"), exit_code when finished, log_path, bounded command_preview, started_at, \
and timeout_seconds. Polling sandbox_jobs counts as sandbox activity; background jobs themselves do not \
extend idle TTL and die when the sandbox is destroyed."
                    .to_owned(),
                jobs_schema,
            )
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true)),
            Tool::new(
                TOOL_KILL,
                "Terminate a background job's process group (TERM then KILL). Idempotent: an already-exited job \
returns a clean result with killed=false, and a missing job returns JOB_NOT_FOUND."
                    .to_owned(),
                kill_schema,
            )
            .with_annotations(ToolAnnotations::new().destructive(true).idempotent(true)),
            Tool::new(
                TOOL_LIST,
                "Read-only snapshot of all active sandboxes sorted by created_at then sandbox_id. Works \
with zero, one, or many active sandboxes and never extends idle TTL. Returns count, max_sandboxes, and \
sandboxes with sandbox_id, label, network, adopted, created_at, idle_seconds, idle_ttl_seconds, \
idle_expires_at, max_lifetime_seconds, max_lifetime_expires_at, exists, phase, message, and last_exec \
summary when present."
                    .to_owned(),
                list_schema,
            )
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true)),
        ]
    }

    async fn dispatch(&self, name: &str, args: Value) -> Result<Value, ToolFailure> {
        match name {
            TOOL_CREATE => {
                let args: CreateArgs = parse_args(args)?;
                let output = self.manager.create(args.label, args.network).await?;
                to_value(&output)
            }
            TOOL_EXEC => {
                let args: ExecArgs = parse_args(args)?;
                if args.command.trim().is_empty() {
                    return Err(ToolFailure::invalid("command must not be empty"));
                }
                let env = args.env.unwrap_or_default();
                if args.background {
                    let output = self
                        .manager
                        .start_background(
                            args.sandbox_id.as_deref(),
                            args.command,
                            args.cwd.as_deref(),
                            args.timeout,
                            env,
                        )
                        .await?;
                    return to_value(&output);
                }
                let output = self
                    .manager
                    .exec_with_options(
                        args.sandbox_id.as_deref(),
                        args.command,
                        ExecOptions {
                            cwd: args.cwd,
                            timeout_secs: args.timeout,
                            env,
                        },
                    )
                    .await?;
                to_value(&output)
            }
            TOOL_UPLOAD => {
                let args: UploadArgs = parse_args(args)?;
                let encoding = match args.encoding {
                    UploadEncoding::Text => TransferEncoding::Text,
                    UploadEncoding::Base64 => TransferEncoding::Base64,
                };
                let output = self
                    .manager
                    .upload(
                        args.sandbox_id.as_deref(),
                        &args.path,
                        &args.content,
                        encoding,
                    )
                    .await?;
                to_value(&output)
            }
            TOOL_DOWNLOAD => {
                let args: DownloadArgs = parse_args(args)?;
                let output = self
                    .manager
                    .download_with_range(
                        args.sandbox_id.as_deref(),
                        &args.path,
                        args.offset,
                        args.length,
                    )
                    .await?;
                to_value(&output)
            }
            TOOL_STATUS => {
                let args: StatusArgs = parse_args(args)?;
                let output = self.manager.status(args.sandbox_id.as_deref()).await?;
                to_value(&output)
            }
            TOOL_EXTEND => {
                let args: ExtendArgs = parse_args(args)?;
                let output = self
                    .manager
                    .extend(args.sandbox_id.as_deref(), args.ttl_secs)
                    .await?;
                to_value(&output)
            }
            TOOL_RESET => {
                let args: ResetArgs = parse_args(args)?;
                let output = self.manager.reset(args.sandbox_id.as_deref()).await?;
                to_value(&output)
            }
            TOOL_DESTROY => {
                let args: DestroyArgs = parse_args(args)?;
                let output = self.manager.destroy(args.sandbox_id.as_deref()).await?;
                to_value(&output)
            }
            TOOL_LS => {
                let args: LsArgs = parse_args(args)?;
                let output = self
                    .manager
                    .ls(args.sandbox_id.as_deref(), args.path.as_deref(), args.long)
                    .await?;
                to_value(&output)
            }
            TOOL_JOBS => {
                let args: JobsArgs = parse_args(args)?;
                let output = self.manager.jobs(args.sandbox_id.as_deref()).await?;
                to_value(&output)
            }
            TOOL_KILL => {
                let args: KillArgs = parse_args(args)?;
                let output = self
                    .manager
                    .kill_job(args.sandbox_id.as_deref(), &args.job_id)
                    .await?;
                to_value(&output)
            }
            TOOL_LIST => {
                let _args: ListArgs = parse_args(args)?;
                let output = self.manager.list().await?;
                to_value(&output)
            }
            other => Err(ToolFailure {
                code: "UNKNOWN_TOOL",
                message: format!("unknown tool: {other}"),
            }),
        }
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolFailure> {
    serde_json::from_value(args).map_err(|error| {
        let message = error.to_string();
        let message: String = message.chars().take(400).collect();
        ToolFailure::invalid(format!("invalid arguments: {message}"))
    })
}

fn to_value<T: serde::Serialize + ?Sized>(value: &T) -> Result<Value, ToolFailure> {
    serde_json::to_value(value).map_err(|error| ToolFailure {
        code: "INTERNAL_ERROR",
        message: format!("failed to encode tool result: {error}"),
    })
}

fn success_result(value: &Value) -> CallToolResponse {
    // A single text block keeps responses small and compatible with clients
    // that do not understand `structuredContent`. The text is JSON.
    CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into()
}

/// MIME type inferred from a validated download path's extension. Unknown
/// extensions use `application/octet-stream`.
fn mime_for_path(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase());
    match ext.as_deref() {
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("wav") => "audio/wav",
        Some("ogg") => "audio/ogg",
        Some("flac") => "audio/flac",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// Render a download result: text files keep the JSON text contract; binary
/// files return a metadata JSON text block plus an MCP embedded resource blob
/// so clients that materialize embedded resources can save the file as an
/// attachment without base64 entering the model context.
fn download_response(output: DownloadOutput) -> CallToolResponse {
    if output.encoding == TransferEncoding::Base64.as_str() {
        let mime_type = mime_for_path(&output.path);
        let resource_uri = format!("sandbox://{}/{}", output.sandbox_id, output.path);
        let metadata = json!({
            "sandbox_id": output.sandbox_id,
            "path": output.path,
            "size_bytes": output.size_bytes,
            "encoding": output.encoding,
            "mime_type": mime_type,
            "resource_uri": resource_uri,
            "offset": output.offset,
            "length": output.length,
            "total_bytes": output.total_bytes,
            "eof": output.eof,
        });
        let resource =
            ResourceContents::blob(output.content, &resource_uri).with_mime_type(mime_type);
        return CallToolResult::success(vec![
            ContentBlock::text(metadata.to_string()),
            ContentBlock::resource(resource),
        ])
        .into();
    }
    match serde_json::to_value(output) {
        Ok(value) => success_result(&value),
        Err(error) => error_result(&ToolFailure {
            code: "INTERNAL_ERROR",
            message: format!("failed to encode tool result: {error}"),
        }),
    }
}

fn error_result(failure: &ToolFailure) -> CallToolResponse {
    let payload = json!({
        "error": {
            "code": failure.code,
            "message": failure.message,
        }
    });
    CallToolResult::error(vec![ContentBlock::text(payload.to_string())]).into()
}

impl ServerHandler for McpHandler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "sandbox-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(INSTRUCTIONS)
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(self.tool_definitions())))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tool_definitions()
            .into_iter()
            .find(|tool| tool.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.as_ref();
        if !matches!(
            name,
            TOOL_CREATE
                | TOOL_EXEC
                | TOOL_UPLOAD
                | TOOL_DOWNLOAD
                | TOOL_STATUS
                | TOOL_LIST
                | TOOL_EXTEND
                | TOOL_RESET
                | TOOL_DESTROY
                | TOOL_LS
                | TOOL_JOBS
                | TOOL_KILL
        ) {
            return Err(McpError::invalid_params(
                format!("unknown tool: {name}"),
                None,
            ));
        }
        let args = request
            .arguments
            .map_or_else(|| Value::Object(serde_json::Map::new()), Value::Object);
        let response = if name == TOOL_DOWNLOAD {
            match parse_args::<DownloadArgs>(args) {
                Ok(args) => match self
                    .manager
                    .download_with_range(
                        args.sandbox_id.as_deref(),
                        &args.path,
                        args.offset,
                        args.length,
                    )
                    .await
                {
                    Ok(output) => download_response(output),
                    Err(error) => error_result(&ToolFailure::from(error)),
                },
                Err(failure) => error_result(&failure),
            }
        } else {
            match self.dispatch(name, args).await {
                Ok(value) => success_result(&value),
                Err(failure) => error_result(&failure),
            }
        };
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ResourceLimits;
    use crate::backend::fake::FakeBackend;
    use crate::manager::ManagerConfig;
    use crate::metrics::Metrics;
    use std::time::Duration;

    fn handler() -> (McpHandler, Arc<FakeBackend>) {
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
        let manager = SandboxManager::new(Arc::clone(&backend) as _, config, metrics);
        (McpHandler::new(manager), backend)
    }

    fn tool_text(response: CallToolResponse) -> (bool, String) {
        let CallToolResponse::Complete(result) = response else {
            panic!("expected complete result");
        };
        let text = result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("\n");
        (result.is_error.unwrap_or(false), text)
    }

    #[test]
    fn tools_have_expected_names_and_object_schemas() {
        let (handler, _) = handler();
        let tools = handler.tool_definitions();
        let names: Vec<_> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            names,
            vec![
                TOOL_CREATE,
                TOOL_EXEC,
                TOOL_UPLOAD,
                TOOL_DOWNLOAD,
                TOOL_STATUS,
                TOOL_EXTEND,
                TOOL_RESET,
                TOOL_DESTROY,
                TOOL_LS,
                TOOL_JOBS,
                TOOL_KILL,
                TOOL_LIST
            ]
        );
        for tool in &tools {
            assert_eq!(
                tool.input_schema.get("type"),
                Some(&Value::String("object".into())),
                "{} schema",
                tool.name
            );
            assert!(tool.description.as_ref().is_some_and(|d| !d.is_empty()));
        }
        let exec = tools.iter().find(|t| t.name == TOOL_EXEC).unwrap();
        let properties = exec
            .input_schema
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        for field in [
            "sandbox_id",
            "command",
            "cwd",
            "timeout",
            "env",
            "background",
        ] {
            assert!(properties.contains_key(field), "missing {field}");
        }
        let download = tools.iter().find(|t| t.name == TOOL_DOWNLOAD).unwrap();
        let download_props = download
            .input_schema
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        for field in ["sandbox_id", "path", "offset", "length"] {
            assert!(download_props.contains_key(field), "missing {field}");
        }
        assert!(exec.description.as_ref().unwrap().contains("600"));
        let upload = tools.iter().find(|t| t.name == TOOL_UPLOAD).unwrap();
        let upload_props = upload
            .input_schema
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        assert_eq!(upload_props["encoding"]["enum"], json!(["text", "base64"]));
        let create = tools.iter().find(|t| t.name == TOOL_CREATE).unwrap();
        let create_props = create
            .input_schema
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        assert!(create_props.contains_key("network"));
        let network_schema = &create.input_schema["$defs"]["NetworkMode"]["oneOf"];
        assert_eq!(network_schema[0]["const"], "public");
        assert_eq!(network_schema[1]["const"], "none");
        let reset = tools.iter().find(|t| t.name == TOOL_RESET).unwrap();
        assert_eq!(
            reset.annotations.as_ref().and_then(|a| a.destructive_hint),
            Some(true)
        );
        assert_eq!(
            reset.annotations.as_ref().and_then(|a| a.idempotent_hint),
            Some(false)
        );
        let extend = tools.iter().find(|t| t.name == TOOL_EXTEND).unwrap();
        assert!(
            !extend
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint)
                .unwrap_or(false)
        );
        assert_eq!(
            extend.annotations.as_ref().and_then(|a| a.destructive_hint),
            Some(false)
        );
        assert!(
            extend
                .description
                .as_ref()
                .unwrap()
                .contains("INVALID_ARGUMENTS")
        );
        let status = tools.iter().find(|t| t.name == TOOL_STATUS).unwrap();
        assert_eq!(
            status.annotations.as_ref().and_then(|a| a.read_only_hint),
            Some(true)
        );
    }

    #[tokio::test]
    async fn dispatch_create_exec_upload_download_status_destroy() {
        let (handler, backend) = handler();
        let created = handler
            .dispatch(TOOL_CREATE, json!({"label": "task-1"}))
            .await
            .ok()
            .unwrap();
        let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();
        assert!(created["created"].as_bool().unwrap());
        assert_eq!(created["label"], "task-1");
        assert_eq!(created["network"], "public");
        assert_eq!(created["limits"]["cpu_limit"], "2");
        assert_eq!(created["idle_ttl_seconds"], 1800);
        assert_eq!(created["max_lifetime_seconds"], 14_400);
        assert!(created.get("hint").is_none(), "{created}");

        backend.push_exec_result(Ok(crate::backend::ExecResult {
            exit_code: Some(0),
            stdout: b"hi\n".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration: Duration::from_millis(3),
        }));
        let exec = handler
            .dispatch(
                TOOL_EXEC,
                json!({"sandbox_id": sandbox_id, "command": "echo hi", "cwd": "sub", "timeout": 20}),
            )
            .await
            .ok()
            .unwrap();
        assert_eq!(exec["exit_code"], 0);
        assert_eq!(exec["stdout"], "hi\n");
        assert_eq!(exec["timed_out"], false);

        let upload = handler
            .dispatch(
                TOOL_UPLOAD,
                json!({"path": "dir/a.txt", "content": "aGVsbG8=", "encoding": "base64"}),
            )
            .await
            .ok()
            .unwrap();
        assert_eq!(upload["size_bytes"], 5);

        let download = handler
            .dispatch(TOOL_DOWNLOAD, json!({"path": "dir/a.txt"}))
            .await
            .ok()
            .unwrap();
        assert_eq!(download["encoding"], "text");
        assert_eq!(download["content"], "hello");

        let status = handler
            .dispatch(TOOL_STATUS, json!({"sandbox_id": sandbox_id}))
            .await
            .ok()
            .unwrap();
        assert_eq!(status["exists"], true);
        assert_eq!(status["phase"], "Running");
        assert_eq!(status["last_exec"]["exit_code"], 0);

        let destroyed = handler
            .dispatch(TOOL_DESTROY, json!({"sandbox_id": sandbox_id}))
            .await
            .ok()
            .unwrap();
        assert_eq!(destroyed["existed"], true);
        assert_eq!(destroyed["destroyed"], true);

        let status = handler.dispatch(TOOL_STATUS, json!({})).await.ok().unwrap();
        assert_eq!(status["exists"], false);
    }

    #[tokio::test]
    async fn dispatch_errors_are_structured() {
        let (handler, _) = handler();
        let failure = handler
            .dispatch(TOOL_EXEC, json!({"command": "ls"}))
            .await
            .err()
            .unwrap();
        assert_eq!(failure.code, "NO_ACTIVE_SANDBOX");

        handler.dispatch(TOOL_CREATE, json!({})).await.ok().unwrap();

        let failure = handler
            .dispatch(TOOL_EXEC, json!({"command": "ls", "unknown": true}))
            .await
            .err()
            .unwrap();
        assert_eq!(failure.code, "INVALID_ARGUMENTS");

        let failure = handler
            .dispatch(TOOL_UPLOAD, json!({"path": "../x", "content": "x"}))
            .await
            .err()
            .unwrap();
        assert_eq!(failure.code, "INVALID_PATH");

        let failure = handler
            .dispatch(
                TOOL_UPLOAD,
                json!({"path": "x", "content": "!!!" , "encoding": "base64"}),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(failure.code, "INVALID_ARGUMENTS");
    }

    #[tokio::test]
    async fn dispatch_network_reset_and_extend_tools() {
        let (handler, backend) = handler();
        let failure = handler.dispatch(TOOL_RESET, json!({})).await.err().unwrap();
        assert_eq!(failure.code, "NO_ACTIVE_SANDBOX");

        let created = handler
            .dispatch(TOOL_CREATE, json!({"label": "isolated", "network": "none"}))
            .await
            .ok()
            .unwrap();
        assert_eq!(created["network"], "none");
        assert_eq!(created["label"], "isolated");
        let sandbox_id = created["sandbox_id"].as_str().unwrap().to_owned();

        let existing = handler.dispatch(TOOL_CREATE, json!({})).await.ok().unwrap();
        assert_eq!(existing["created"], false);
        assert_eq!(existing["network"], "none");
        let mismatch = handler
            .dispatch(TOOL_CREATE, json!({"network": "public"}))
            .await
            .err()
            .unwrap();
        assert_eq!(mismatch.code, "NETWORK_MISMATCH");
        let invalid = handler
            .dispatch(TOOL_CREATE, json!({"network": "private"}))
            .await
            .err()
            .unwrap();
        assert_eq!(invalid.code, "INVALID_ARGUMENTS");

        let status = handler.dispatch(TOOL_STATUS, json!({})).await.ok().unwrap();
        assert_eq!(status["network"], "none");
        assert_eq!(status["adopted"], false);

        let extended = handler
            .dispatch(TOOL_EXTEND, json!({"ttl_secs": 60}))
            .await
            .ok()
            .unwrap();
        assert_eq!(extended["sandbox_id"], sandbox_id);
        assert_eq!(extended["ttl_seconds"], 60);
        assert!(extended["idle_expires_at"].as_str().is_some());
        assert!(extended["max_lifetime_expires_at"].as_str().is_some());
        let too_large = handler
            .dispatch(TOOL_EXTEND, json!({"ttl_secs": 1801}))
            .await
            .err()
            .unwrap();
        assert_eq!(too_large.code, "INVALID_ARGUMENTS");
        let zero = handler
            .dispatch(TOOL_EXTEND, json!({"ttl_secs": 0}))
            .await
            .err()
            .unwrap();
        assert_eq!(zero.code, "INVALID_ARGUMENTS");

        let reset = handler
            .dispatch(TOOL_RESET, json!({"sandbox_id": sandbox_id}))
            .await
            .ok()
            .unwrap();
        assert_eq!(reset["created"], true);
        assert_eq!(reset["label"], "isolated");
        assert_eq!(reset["network"], "none");
        assert_ne!(reset["sandbox_id"], sandbox_id.as_str());
        assert_eq!(backend.destroy_calls(), 1);
        assert_eq!(backend.create_calls(), 2);
    }

    #[test]
    fn result_helpers_produce_text_json_and_is_error() {
        let (is_error, text) = tool_text(success_result(&json!({"ok": true})));
        assert!(!is_error);
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["ok"], true);

        let (is_error, text) = tool_text(error_result(&ToolFailure {
            code: "INVALID_PATH",
            message: "bad path".into(),
        }));
        assert!(is_error);
        let payload: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(payload["error"]["code"], "INVALID_PATH");
        assert_eq!(payload["error"]["message"], "bad path");
    }

    #[test]
    fn download_text_keeps_json_text_contract() {
        let response = download_response(DownloadOutput {
            sandbox_id: "sbx-1".into(),
            path: "notes/readme.txt".into(),
            size_bytes: 5,
            encoding: "text".into(),
            content: "hello".into(),
            offset: 0,
            length: 5,
            total_bytes: 5,
            eof: true,
        });
        let CallToolResponse::Complete(result) = response else {
            panic!("expected complete result");
        };
        assert_eq!(result.content.len(), 1);
        let payload: Value =
            serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(payload["encoding"], "text");
        assert_eq!(payload["content"], "hello");
    }

    #[test]
    fn download_binary_returns_metadata_text_and_embedded_resource_blob() {
        let response = download_response(DownloadOutput {
            sandbox_id: "sbx-1".into(),
            path: "clips/demo.mp4".into(),
            size_bytes: 12,
            encoding: "base64".into(),
            content: "aGVsbG8gd29ybGQh".into(),
            offset: 0,
            length: 12,
            total_bytes: 12,
            eof: true,
        });
        let CallToolResponse::Complete(result) = response else {
            panic!("expected complete result");
        };
        assert!(!result.is_error.unwrap_or(false));
        assert_eq!(result.content.len(), 2);

        let metadata: Value =
            serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(metadata["sandbox_id"], "sbx-1");
        assert_eq!(metadata["path"], "clips/demo.mp4");
        assert_eq!(metadata["size_bytes"], 12);
        assert_eq!(metadata["encoding"], "base64");
        assert_eq!(metadata["mime_type"], "video/mp4");
        assert_eq!(metadata["resource_uri"], "sandbox://sbx-1/clips/demo.mp4");
        assert_eq!(metadata["offset"], 0);
        assert_eq!(metadata["length"], 12);
        assert_eq!(metadata["total_bytes"], 12);
        assert_eq!(metadata["eof"], true);
        assert!(metadata.get("content").is_none());

        let resource = result.content[1].as_resource().unwrap();
        match &resource.resource {
            ResourceContents::BlobResourceContents {
                uri,
                mime_type,
                blob,
                ..
            } => {
                assert_eq!(uri, "sandbox://sbx-1/clips/demo.mp4");
                assert_eq!(mime_type.as_deref(), Some("video/mp4"));
                assert_eq!(blob, "aGVsbG8gd29ybGQh");
            }
            other => panic!("expected blob resource, got {other:?}"),
        }
    }
}
