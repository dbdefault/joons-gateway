use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult, ErrorCode, Tool};
use rmcp::service::{RoleClient, RunningService};
use rmcp::transport::child_process::{TokioChildProcess, process_wrap::tokio::CommandWrap};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::{info, warn};

use crate::config::{HostConfig, ModuleConfig};
use crate::error::GatewayError;

// Stdio modules (including older versions over SSH) can write raw call
// arguments and error bodies to stderr. Keep that stream out of the service log.
fn start_transport(command: CommandWrap) -> std::io::Result<TokioChildProcess> {
    TokioChildProcess::builder(command)
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|(transport, _)| transport)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleStatus {
    pub name: String,
    pub transport: String,
    pub target: String,
    pub profile: String,
    pub revision: String,
    pub enabled: bool,
    pub running: bool,
    pub tool_count: usize,
    pub last_error: Option<String>,
}

pub struct LiveModule {
    pub config: ModuleConfig,
    pub client: RunningService<RoleClient, ()>,
    pub tools: Vec<Tool>,
}

#[derive(Clone, PartialEq)]
pub struct ToolRoute {
    pub module_name: String,
    pub target: String,
    pub profile: String,
    pub revision: String,
    pub tool: Tool,
}

impl ToolRoute {
    /// Discovery and dispatch must evaluate the same profile for each tool.
    pub(crate) fn effective_profile(&self) -> &str {
        if self.profile == "approval-required"
            && self
                .tool
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint)
                == Some(true)
        {
            "read-only"
        } else {
            &self.profile
        }
    }
}

#[derive(Clone, Default)]
pub struct RegistrySnapshot {
    pub hosts: Vec<HostConfig>,
    pub modules: BTreeMap<String, Arc<LiveModule>>,
    pub statuses: Vec<ModuleStatus>,
    pub tool_routes: BTreeMap<String, ToolRoute>,
}

/// Manages downstream stdio and streamable-http MCP modules with fault isolation,
/// rollback retention on failed updates, and zero-downtime ArcSwap replacement.
pub struct ModuleRegistry {
    snapshot: ArcSwap<RegistrySnapshot>,
}

impl Default for ModuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn catalog_changed(prev: &RegistrySnapshot, next: &RegistrySnapshot) -> bool {
    prev.hosts != next.hosts || prev.tool_routes != next.tool_routes
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(RegistrySnapshot::default()),
        }
    }

    pub fn snapshot(&self) -> Arc<RegistrySnapshot> {
        let mut snap = self.snapshot.load_full();
        for index in 0..snap.statuses.len() {
            let status = &snap.statuses[index];
            if status.running
                && let Some(module) = snap.modules.get(&status.name)
                && (module.client.is_closed() || module.client.peer().is_transport_closed())
            {
                let current = Arc::make_mut(&mut snap);
                let status = &mut current.statuses[index];
                current.modules.remove(&status.name);
                status.running = false;
                status.tool_count = 0;
                status.last_error = Some("downstream MCP connection closed".into());
            }
        }
        snap
    }

    /// Synchronizes enabled modules from configuration.
    /// - Unchanged healthy modules are reused without interruption.
    /// - New or updated modules are spawned and probed before swapping.
    /// - If an updated module fails to start/probe, any existing healthy instance
    ///   for the same module name is preserved so live traffic is not disrupted.
    /// - Returns `true` if the set of exposed tool names, revisions, or contracts changed.
    pub async fn sync_modules(&self, configs: &[ModuleConfig], hosts: &[HostConfig]) -> bool {
        let prev = self.snapshot();

        let mut next = RegistrySnapshot {
            hosts: hosts.to_vec(),
            ..RegistrySnapshot::default()
        };

        for cfg in configs {
            if !cfg.enabled {
                next.statuses.push(ModuleStatus {
                    name: cfg.name.clone(),
                    transport: cfg.transport.clone(),
                    target: cfg.target.clone(),
                    profile: cfg.profile.clone(),
                    revision: cfg.revision.clone(),
                    enabled: false,
                    running: false,
                    tool_count: 0,
                    last_error: None,
                });
                continue;
            }

            let mut local_config;
            let cfg = if cfg.name == "joons-obsidian"
                && let Some(inbox) = hosts
                    .iter()
                    .find(|h| h.local)
                    .and_then(|h| h.notes_inbox.as_ref())
            {
                local_config = cfg.clone();
                local_config
                    .env
                    .insert("JOONS_OBSIDIAN_INBOX".into(), inbox.clone());
                &local_config
            } else {
                cfg
            };

            // Reuse existing healthy module if configuration is identical.
            if let Some(existing) = prev.modules.get(&cfg.name)
                && existing.config == *cfg
            {
                register_live_module(&mut next, Arc::clone(existing), None);
                continue;
            }

            match connect_and_probe(cfg).await {
                Ok(live) => {
                    let live = Arc::new(live);
                    info!(
                        module = %cfg.name,
                        transport = %cfg.transport,
                        tools = live.tools.len(),
                        "module connected and verified"
                    );
                    register_live_module(&mut next, live, None);
                }
                Err(err) => {
                    if let Some(existing) = prev.modules.get(&cfg.name) {
                        warn!(
                            module = %cfg.name,
                            error = %err,
                            "new module revision failed probe; retaining previous healthy module"
                        );
                        register_live_module(
                            &mut next,
                            Arc::clone(existing),
                            Some(format!("update failed (kept previous healthy): {err}")),
                        );
                    } else {
                        warn!(
                            module = %cfg.name,
                            error = %err,
                            "module failed to start; isolated from other modules"
                        );
                        next.statuses.push(ModuleStatus {
                            name: cfg.name.clone(),
                            transport: cfg.transport.clone(),
                            target: cfg.target.clone(),
                            profile: cfg.profile.clone(),
                            revision: cfg.revision.clone(),
                            enabled: true,
                            running: false,
                            tool_count: 0,
                            last_error: Some(err.to_string()),
                        });
                    }
                }
            }
        }

        let changed = catalog_changed(&prev, &next);

        self.snapshot.store(Arc::new(next));
        changed
    }

    pub async fn call_downstream(
        &self,
        tool_name: &str,
        arguments: Option<Map<String, Value>>,
        host: Option<&HostConfig>,
    ) -> Result<CallToolResult, GatewayError> {
        self.snapshot()
            .call_downstream(tool_name, arguments, host)
            .await
    }
}

fn validate_required_arguments(
    schema: &Map<String, Value>,
    arguments: Option<&Map<String, Value>>,
) -> Result<(), GatewayError> {
    let Some(required) = schema.get("required").and_then(Value::as_array) else {
        return Ok(());
    };
    for field in required.iter().filter_map(Value::as_str) {
        if arguments.is_none_or(|args| args.get(field).is_none_or(Value::is_null)) {
            return Err(GatewayError::InvalidRequest(format!(
                "missing required argument '{field}'"
            )));
        }
    }
    Ok(())
}

impl RegistrySnapshot {
    pub(crate) async fn call_downstream(
        &self,
        tool_name: &str,
        arguments: Option<Map<String, Value>>,
        host: Option<&HostConfig>,
    ) -> Result<CallToolResult, GatewayError> {
        let route = self.tool_routes.get(tool_name).ok_or_else(|| {
            GatewayError::InvalidRequest(format!("unknown downstream tool '{tool_name}'"))
        })?;
        validate_required_arguments(&route.tool.input_schema, arguments.as_ref())?;
        // Remote host: run the same module on that PC over SSH stdio MCP.
        // No fallback: any failure is reported against the selected host.
        if let Some(host) = host.filter(|h| !h.local) {
            return call_remote(host, &route.module_name, tool_name, arguments).await;
        }
        let live = self
            .modules
            .get(&route.module_name)
            .ok_or_else(|| GatewayError::Module {
                module: route.module_name.clone(),
                message: "module is not running".to_string(),
            })?;

        call_checked(
            &live.client,
            Some(&live.tools),
            &route.module_name,
            tool_name,
            arguments,
        )
        .await
    }
}

// Do not relay arbitrary provider data or infer codes from user-controlled paths.
pub(crate) fn file_error_code(code: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "VAULT_NOT_FOUND",
        "WIKI_ROOT_REQUIRED",
        "FILE_NOT_FOUND",
        "PARENT_DIRECTORY_NOT_FOUND",
        "FILE_ALREADY_EXISTS",
        "INVALID_PATH",
        "VERSION_MISMATCH",
        "WRITE_OUTCOME_UNKNOWN",
        "EXECUTABLE_NOT_FOUND",
        "NOT_CONFIGURED",
        "PERMISSION_DENIED",
        "UNTRUSTED_MOUNT",
        "NOT_FOUND",
        "TIMEOUT",
        "IO_ERROR",
    ];
    CODES.iter().copied().find(|v| *v == code)
}

fn file_failure_reason(module: &str, error: &rmcp::model::ErrorData) -> Option<&'static str> {
    if !matches!(module, "joons-files" | "joons-obsidian")
        || !matches!(
            error.code,
            ErrorCode::INVALID_PARAMS | ErrorCode::INTERNAL_ERROR
        )
    {
        return None;
    }
    let object = error.data.as_ref()?.as_object()?;
    let code = object.get("error_code")?.as_str()?;
    if object
        .get("reason_code")
        .is_some_and(|v| v.as_str() != Some(code))
    {
        return None;
    }
    file_error_code(code)
}

fn map_downstream_call_error(module: &str, err: rmcp::ServiceError) -> GatewayError {
    if let rmcp::ServiceError::McpError(mcp) = err {
        let invalid = mcp.code == ErrorCode::INVALID_PARAMS;
        let message = if invalid {
            format!("invalid arguments for module '{module}': {}", mcp.message)
        } else {
            // Display for an MCP error may include its unfiltered data.
            format!("downstream call failed: {}", mcp.message)
        };
        if let Some(reason) = file_failure_reason(module, &mcp) {
            let message = if invalid {
                message
            } else {
                format!("module error ({module}): {message}")
            };
            return GatewayError::ToolFailure(rmcp::model::ErrorData::new(
                mcp.code,
                message,
                Some(serde_json::json!({
                    "error_code": reason, "reason_code": reason
                })),
            ));
        }
        return if invalid {
            GatewayError::InvalidRequest(message)
        } else {
            GatewayError::Module {
                module: module.into(),
                message,
            }
        };
    }
    GatewayError::Module {
        module: module.into(),
        message: format!("downstream call failed: {err}"),
    }
}

async fn call_checked(
    client: &RunningService<RoleClient, ()>,
    catalog: Option<&[Tool]>,
    module: &str,
    name: &str,
    arguments: Option<Map<String, Value>>,
) -> Result<CallToolResult, GatewayError> {
    let failure = |message: String| GatewayError::Module {
        module: module.into(),
        message,
    };
    let args = arguments.as_ref();
    let info = name == "files.read"
        && args.and_then(|a| a.get("mode")).and_then(Value::as_str) == Some("info");
    let required = if info {
        Some("mode")
    } else if matches!(name, "files.write" | "notes.write")
        && args.is_some_and(|a| a.contains_key("expected_version"))
    {
        Some("expected_version")
    } else {
        None
    };
    if let Some(field) = required {
        let remote;
        let tools = match catalog {
            Some(tools) => tools,
            None => {
                remote = client
                    .peer()
                    .list_all_tools()
                    .await
                    .map_err(|e| failure(format!("cannot verify target capabilities: {e}")))?;
                &remote
            }
        };
        if !tools.iter().any(|t| {
            t.name == name
                && t.input_schema
                    .get("properties")
                    .and_then(|p| p.get(field))
                    .is_some_and(|schema| field != "expected_version" || schema["type"] == "string")
        }) {
            return Err(failure(format!(
                "target does not support {name} {field}; request not sent"
            )));
        }
    }
    let mut params = CallToolRequestParams::new(name.to_string());
    if let Some(args) = arguments {
        params = params.with_arguments(args);
    }
    let result = client
        .peer()
        .call_tool(params)
        .await
        .map_err(|e| map_downstream_call_error(module, e))?;
    if info {
        return metadata_only(result);
    }
    Ok(result)
}

fn metadata_only(result: CallToolResult) -> Result<CallToolResult, GatewayError> {
    let invalid = || GatewayError::Module {
        module: "joons-files".into(),
        message: "target did not return valid files.read mode=info metadata".into(),
    };
    let data = result.structured_content.ok_or_else(invalid)?;
    let sha = data["sha256"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(invalid)?;
    Ok(CallToolResult::structured(serde_json::json!({
        "path": data["path"].as_str().ok_or_else(invalid)?,
        "size_bytes": data["size_bytes"].as_u64().ok_or_else(invalid)?,
        "sha256": sha,
        "version_token": format!("sha256:{sha}")
    })))
}

fn register_live_module(
    next: &mut RegistrySnapshot,
    live: Arc<LiveModule>,
    last_error: Option<String>,
) {
    let cfg = &live.config;
    let tool_count = live.tools.len();
    for tool in &live.tools {
        let name = tool.name.to_string();
        if next.tool_routes.contains_key(&name) {
            warn!(
                tool = %name,
                module = %cfg.name,
                "duplicate tool name skipped to preserve deterministic routing"
            );
            continue;
        }
        next.tool_routes.insert(
            name,
            ToolRoute {
                module_name: cfg.name.clone(),
                target: cfg.target.clone(),
                profile: cfg.profile.clone(),
                revision: cfg.revision.clone(),
                tool: tool.clone(),
            },
        );
    }
    next.statuses.push(ModuleStatus {
        name: cfg.name.clone(),
        transport: cfg.transport.clone(),
        target: cfg.target.clone(),
        profile: cfg.profile.clone(),
        revision: cfg.revision.clone(),
        enabled: true,
        running: true,
        tool_count,
        last_error,
    });
    next.modules.insert(cfg.name.clone(), live);
}

async fn connect_and_probe(cfg: &ModuleConfig) -> Result<LiveModule, GatewayError> {
    let client = match cfg.transport.as_str() {
        "stdio" => {
            let command = CommandWrap::with_new(&cfg.executable, |cmd| {
                cmd.args(&cfg.args);
                cmd.env_clear();
                for key in [
                    "PATH",
                    "SystemRoot",
                    "SYSTEMROOT",
                    "TEMP",
                    "TMP",
                    "HOME",
                    "USERPROFILE",
                ] {
                    if let Ok(val) = std::env::var(key) {
                        cmd.env(key, val);
                    }
                }
                for (k, v) in &cfg.env {
                    cmd.env(k, v);
                }
                #[cfg(windows)]
                {
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
            });

            let transport = start_transport(command).map_err(|e| GatewayError::Module {
                module: cfg.name.clone(),
                message: format!("failed to spawn '{}': {e}", cfg.executable),
            })?;

            ().serve(transport)
                .await
                .map_err(|e| GatewayError::Module {
                    module: cfg.name.clone(),
                    message: format!("stdio MCP handshake failed: {e}"),
                })?
        }
        "streamable-http" => {
            let mut http_cfg = StreamableHttpClientTransportConfig::with_uri(cfg.url.clone());
            if !cfg.header_envs.is_empty() {
                let mut hdrs = HashMap::new();
                for (k, env_var) in &cfg.header_envs {
                    let v = std::env::var(env_var).map_err(|_| GatewayError::Module {
                        module: cfg.name.clone(),
                        message: format!(
                            "missing environment variable '{env_var}' for header '{k}'"
                        ),
                    })?;
                    let name =
                        reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                            GatewayError::Module {
                                module: cfg.name.clone(),
                                message: format!("invalid header name '{k}': {e}"),
                            }
                        })?;
                    let val = reqwest::header::HeaderValue::from_str(&v).map_err(|e| {
                        GatewayError::Module {
                            module: cfg.name.clone(),
                            message: format!("invalid header value for '{k}': {e}"),
                        }
                    })?;
                    hdrs.insert(name, val);
                }
                http_cfg = http_cfg.custom_headers(hdrs);
            }
            let transport =
                StreamableHttpClientTransport::with_client(reqwest::Client::new(), http_cfg);
            ().serve(transport)
                .await
                .map_err(|e| GatewayError::Module {
                    module: cfg.name.clone(),
                    message: format!("streamable-http MCP handshake failed: {e}"),
                })?
        }
        other => {
            return Err(GatewayError::Module {
                module: cfg.name.clone(),
                message: format!("unsupported transport '{other}'"),
            });
        }
    };

    let tools = client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| GatewayError::Module {
            module: cfg.name.clone(),
            message: format!("tools/list probe failed: {e}"),
        })?;

    Ok(LiveModule {
        config: cfg.clone(),
        client,
        tools,
    })
}

/// Build the fixed remote command line. The executable comes only from
/// operator config (validated: no quotes/shell metacharacters); callers can
/// never supply a command.
pub fn remote_command_line(command: &str) -> String {
    format!("\"{command}\" serve")
}

fn remote_call_error(module: &str, host: &str, error: GatewayError) -> GatewayError {
    match error {
        GatewayError::InvalidRequest(message) => {
            GatewayError::InvalidRequest(format!("remote call on '{host}': {message}"))
        }
        GatewayError::ToolFailure(mut detail) => {
            detail.message =
                format!("remote call on '{host}' (no fallback): {}", detail.message).into();
            GatewayError::ToolFailure(detail)
        }
        other => GatewayError::Module {
            module: module.into(),
            message: format!("remote call failed on host '{host}' (no fallback): {other}"),
        },
    }
}

async fn call_remote(
    host: &HostConfig,
    module_name: &str,
    tool_name: &str,
    arguments: Option<Map<String, Value>>,
) -> Result<CallToolResult, GatewayError> {
    let command = host.module_commands.get(module_name).ok_or_else(|| {
        GatewayError::Module {
            module: module_name.to_string(),
            message: format!(
                "host '{}' has no command configured for module '{}'; not falling back to another PC",
                host.name, module_name
            ),
        }
    })?;
    let remote_line = remote_command_line(command);
    let mut ssh_args: Vec<String> = vec![
        "-T".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ConnectTimeout=8".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=2".into(),
    ];
    if let Some(cfg) = &host.ssh_config {
        ssh_args.push("-F".into());
        ssh_args.push(cfg.to_string_lossy().into_owned());
    }
    ssh_args.push(host.ssh_alias.clone());
    ssh_args.push(remote_line);

    let work = async {
        let command_wrap = CommandWrap::with_new("ssh", |cmd| {
            cmd.args(&ssh_args);
            cmd.env_clear();
            for key in [
                "PATH",
                "HOME",
                "USERPROFILE",
                "SystemRoot",
                "SYSTEMROOT",
                "TEMP",
                "TMP",
            ] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
        });
        let transport = start_transport(command_wrap).map_err(|e| GatewayError::Module {
            module: module_name.to_string(),
            message: format!("failed to spawn ssh for host '{}': {e}", host.name),
        })?;
        let client =
            ().serve(transport)
                .await
                .map_err(|e| GatewayError::Module {
                    module: module_name.to_string(),
                    message: format!(
                        "remote MCP handshake failed on host '{}' (no fallback): {e}",
                        host.name
                    ),
                })?;
        let result = call_checked(&client, None, module_name, tool_name, arguments)
            .await
            .map_err(|e| remote_call_error(module_name, &host.name, e));
        let _ = client.cancel().await;
        result
    };
    tokio::time::timeout(std::time::Duration::from_secs(120), work)
        .await
        .map_err(|_| GatewayError::Module {
            module: module_name.to_string(),
            message: format!(
                "remote call timed out after 120s on host '{}' (no fallback)",
                host.name
            ),
        })?
}

#[cfg(test)]
mod remote_tests {
    #[tokio::test]
    async fn required_arguments_reject_before_remote_dispatch() {
        let route = ToolRoute {
            module_name: "joons-files".into(),
            target: "local".into(),
            profile: "approval-required".into(),
            revision: String::new(),
            tool: serde_json::from_value(serde_json::json!({
                "name": "files.read",
                "inputSchema": {"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}
            }))
            .unwrap(),
        };
        let snapshot = RegistrySnapshot {
            tool_routes: BTreeMap::from([("files.read".into(), route)]),
            ..Default::default()
        };
        let host = HostConfig {
            name: "JOONS-LAPTOP".into(),
            ssh_alias: "laptop".into(),
            ssh_config: None,
            local: false,
            default: false,
            default_vault: None,
            notes_inbox: None,
            module_commands: BTreeMap::new(),
        };
        let err = snapshot
            .call_downstream("files.read", None, Some(&host))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, GatewayError::InvalidRequest(message) if message.contains("path")),
            "{err:?}"
        );
    }

    #[test]
    fn remote_errors_preserve_typed_input_but_not_transport_failures() {
        let bad = GatewayError::InvalidRequest("missing id".into());
        assert!(
            matches!(remote_call_error("check", "fixture", bad), GatewayError::InvalidRequest(msg) if msg.contains("missing id"))
        );
        let down = GatewayError::Module {
            module: "check".into(),
            message: "connection lost".into(),
        };
        assert!(
            matches!(remote_call_error("check", "fixture", down), GatewayError::Module {message,..} if message.contains("no fallback"))
        );
    }

    use super::*;

    #[test]
    fn info_rejects_plain_reads_and_excludes_unexpected_body_fields() {
        let body = "unwanted file contents";
        let raw = CallToolResult::structured(serde_json::json!({"stdout": body}));
        assert!(metadata_only(raw).is_err());
        let mixed = CallToolResult::structured(serde_json::json!({
            "path": "public.txt", "stdout": body, "content": body,
            "sha256": "a".repeat(64), "size_bytes": 12
        }));
        let safe = serde_json::to_value(metadata_only(mixed).unwrap()).unwrap();
        assert!(!safe.to_string().contains(body));
        assert_eq!(safe["structuredContent"]["size_bytes"], 12);
    }

    #[test]
    fn required_arguments_accept_present_values() {
        let schema = serde_json::json!({"required":["path"]});
        let args = serde_json::json!({"path":"/tmp/a"});
        assert!(
            super::validate_required_arguments(schema.as_object().unwrap(), args.as_object())
                .is_ok()
        );
    }

    #[test]
    fn remote_command_line_quotes_windows_path() {
        assert_eq!(
            remote_command_line(r"C:\AI_work\joons3-modules\joons-files.exe"),
            r#""C:\AI_work\joons3-modules\joons-files.exe" serve"#
        );
    }

    #[test]
    fn same_revision_changed_schema_notifies() {
        let routes = BTreeMap::from([(
            "echo".into(),
            ToolRoute {
                module_name: "echo".into(),
                target: "local".into(),
                profile: "test".into(),
                revision: "1".into(),
                tool: serde_json::from_value(
                    serde_json::json!({"name":"echo","inputSchema":{"type":"object"}}),
                )
                .unwrap(),
            },
        )]);
        let old = RegistrySnapshot {
            tool_routes: routes,
            ..Default::default()
        };
        let mut next = old.clone();
        assert!(!catalog_changed(&old, &next));
        next.tool_routes.get_mut("echo").unwrap().tool = serde_json::from_value(
            serde_json::json!({"name":"echo","inputSchema":{"type":"object","additionalProperties":false}})
        ).unwrap();
        assert!(catalog_changed(&old, &next));
        let mut moved = old.clone();
        moved
            .tool_routes
            .get_mut("echo")
            .unwrap()
            .target
            .push_str("-new");
        assert!(catalog_changed(&old, &moved));
    }

    #[test]
    fn catalog_detects_host_list_and_default_changes() {
        let h1 = vec![HostConfig {
            name: "JOONS-BRAIN".into(),
            default: true,
            local: false,
            ssh_alias: "brain".into(),
            ssh_config: None,
            default_vault: None,
            module_commands: BTreeMap::new(),
            notes_inbox: None,
        }];
        let old = RegistrySnapshot {
            hosts: h1,
            ..Default::default()
        };
        let mut next = old.clone();
        assert!(!catalog_changed(&old, &next));
        next.hosts[0].default = false;
        assert!(catalog_changed(&old, &next));
        next.hosts.clear();
        assert!(catalog_changed(&old, &next));
    }

    #[test]
    fn remote_file_errors_keep_the_class_and_only_safe_fields() {
        use rmcp::model::ErrorData;
        use serde_json::json;
        for (module, code, reason) in [
            ("joons-files", ErrorCode::INVALID_PARAMS, "VERSION_MISMATCH"),
            (
                "joons-obsidian",
                ErrorCode::INTERNAL_ERROR,
                "EXECUTABLE_NOT_FOUND",
            ),
        ] {
            let err = ErrorData::new(
                code,
                "fixture",
                Some(json!({
                    "error_code":reason, "reason_code":reason, "other":{"private":"ignored"}
                })),
            );
            let local = map_downstream_call_error(module, rmcp::ServiceError::McpError(err));
            let GatewayError::ToolFailure(detail) = remote_call_error(module, "office", local)
            else {
                panic!("lost structured error");
            };
            assert_eq!(detail.code, code);
            assert_eq!(
                detail.data,
                Some(json!({"error_code":reason,"reason_code":reason}))
            );
            assert!(detail.message.contains("office") && detail.message.contains(module));
            assert!(detail.message.contains("fixture") && !detail.message.contains("private"));
        }
    }

    #[test]
    fn malformed_or_unrelated_error_data_is_not_forwarded_or_formatted() {
        use rmcp::model::ErrorData;
        use serde_json::json;
        for (module, code, data) in [
            (
                "joons-check",
                ErrorCode::INVALID_PARAMS,
                json!({"error_code":"INVALID_PATH"}),
            ),
            (
                "joons-files",
                ErrorCode::METHOD_NOT_FOUND,
                json!({"error_code":"FILE_NOT_FOUND"}),
            ),
            (
                "joons-files",
                ErrorCode::INTERNAL_ERROR,
                json!({"error_code":"private"}),
            ),
            (
                "joons-files",
                ErrorCode::INTERNAL_ERROR,
                json!({"error_code":"INVALID_PATH","reason_code":null}),
            ),
            (
                "joons-obsidian",
                ErrorCode::INVALID_PARAMS,
                json!({"error_code":"FILE_NOT_FOUND","reason_code":"TIMEOUT"}),
            ),
            (
                "joons-files",
                ErrorCode::INVALID_PARAMS,
                json!({"error_code":["INVALID_PATH"]}),
            ),
            (
                "joons-files",
                ErrorCode::INTERNAL_ERROR,
                json!([{"error_code":"TIMEOUT"}]),
            ),
            (
                "joons-files",
                ErrorCode::INTERNAL_ERROR,
                json!({"private":"not public"}),
            ),
        ] {
            let err = ErrorData::new(code, "fixture: FILE_NOT_FOUND: sample", Some(data));
            let mapped = map_downstream_call_error(module, rmcp::ServiceError::McpError(err));
            assert!(!mapped.to_string().contains("private"));
            assert!(!matches!(mapped, GatewayError::ToolFailure(_)));
            assert_eq!(
                matches!(mapped, GatewayError::InvalidRequest(_)),
                code == ErrorCode::INVALID_PARAMS
            );
        }
    }

    #[test]
    fn preserves_downstream_invalid_params_as_invalid_request() {
        let err = rmcp::ServiceError::McpError(rmcp::model::ErrorData::invalid_params(
            "missing required argument path",
            None,
        ));
        match map_downstream_call_error("joons-obsidian", err) {
            GatewayError::InvalidRequest(msg) => {
                assert!(msg.contains("joons-obsidian"));
                assert!(msg.contains("missing required argument path"));
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
    }
}
