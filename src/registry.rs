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

use crate::config::ModuleConfig;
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
    pub async fn sync_modules(&self, configs: &[ModuleConfig]) -> bool {
        let prev = self.snapshot();
        let prev_keys: Vec<(String, String)> = prev
            .tool_routes
            .iter()
            .map(|(k, r)| (k.clone(), r.revision.clone()))
            .collect();

        let mut next = RegistrySnapshot::default();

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
    ) -> Result<CallToolResult, GatewayError> {
        let snap = self.snapshot();
        let route = snap.tool_routes.get(tool_name).ok_or_else(|| {
            GatewayError::InvalidRequest(format!("unknown downstream tool '{tool_name}'"))
        })?;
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
