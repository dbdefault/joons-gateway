use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult, Tool};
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

#[derive(Clone)]
pub struct ToolRoute {
    pub module_name: String,
    pub target: String,
    pub profile: String,
    pub revision: String,
    pub tool: Tool,
}

#[derive(Default)]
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

impl ModuleRegistry {
    pub fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(RegistrySnapshot::default()),
        }
    }

    pub fn snapshot(&self) -> Arc<RegistrySnapshot> {
        self.snapshot.load_full()
    }

    /// Synchronizes enabled modules from configuration.
    /// - Unchanged healthy modules are reused without interruption.
    /// - New or updated modules are spawned and probed before swapping.
    /// - If an updated module fails to start/probe, any existing healthy instance
    ///   for the same module name is preserved so live traffic is not disrupted.
    /// - Returns `true` if the set of exposed tool names/revisions changed.
    pub async fn sync_modules(&self, configs: &[ModuleConfig], hosts: &[HostConfig]) -> bool {
        let prev = self.snapshot();
        let prev_keys: Vec<(String, String)> = prev
            .tool_routes
            .iter()
            .map(|(k, r)| (k.clone(), r.revision.clone()))
            .collect();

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

        let next_keys: Vec<(String, String)> = next
            .tool_routes
            .iter()
            .map(|(k, r)| (k.clone(), r.revision.clone()))
            .collect();
        let changed = prev_keys != next_keys;

        self.snapshot.store(Arc::new(next));
        changed
    }

    pub async fn call_downstream(
        &self,
        tool_name: &str,
        arguments: Option<Map<String, Value>>,
        host: Option<&HostConfig>,
    ) -> Result<CallToolResult, GatewayError> {
        let snap = self.snapshot();
        let route = snap.tool_routes.get(tool_name).ok_or_else(|| {
            GatewayError::InvalidRequest(format!("unknown downstream tool '{tool_name}'"))
        })?;
        // Remote host: run the same module on that PC over SSH stdio MCP.
        // No fallback: any failure is reported against the selected host.
        if let Some(host) = host.filter(|h| !h.local) {
            return call_remote(host, &route.module_name, tool_name, arguments).await;
        }
        let live = snap
            .modules
            .get(&route.module_name)
            .ok_or_else(|| GatewayError::Module {
                module: route.module_name.clone(),
                message: "module is not running".to_string(),
            })?;

        let mut params = CallToolRequestParams::new(tool_name.to_string());
        if let Some(args) = arguments {
            params = params.with_arguments(args);
        }

        live.client
            .peer()
            .call_tool(params)
            .await
            .map_err(|e| GatewayError::Module {
                module: route.module_name.clone(),
                message: format!("downstream call failed: {e}"),
            })
    }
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

            let transport = TokioChildProcess::new(command).map_err(|e| GatewayError::Module {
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
        let transport = TokioChildProcess::new(command_wrap).map_err(|e| GatewayError::Module {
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
        let mut params = CallToolRequestParams::new(tool_name.to_string());
        if let Some(args) = arguments {
            params = params.with_arguments(args);
        }
        let result = client
            .peer()
            .call_tool(params)
            .await
            .map_err(|e| GatewayError::Module {
                module: module_name.to_string(),
                message: format!(
                    "remote call failed on host '{}' (no fallback): {e}",
                    host.name
                ),
            });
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
    use super::*;

    #[test]
    fn remote_command_line_quotes_windows_path() {
        assert_eq!(
            remote_command_line(r"C:\AI_work\joons3-modules\joons-files.exe"),
            r#""C:\AI_work\joons3-modules\joons-files.exe" serve"#
        );
    }
}
