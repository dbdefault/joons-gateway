use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, Once};
use std::time::Instant;

use arc_swap::ArcSwap;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool, ToolAnnotations,
};
use rmcp::service::{Peer, RequestContext, RoleServer};
use rmcp::{ServerHandler, ServiceExt, transport::stdio};
use serde_json::{Map, Value, json};
use tracing::debug;

use crate::approval::ApprovalManager;
use crate::auth::{OAuthVerifier, VerifiedCaller};
use crate::call_trace::Invocation;
use crate::config::{GatewayFileConfig, HostConfig, LiveConfig, ModuleConfig, is_routable_module};
use crate::error::GatewayError;
use crate::policy::PolicyEngine;
use crate::registry::{ModuleRegistry, RegistrySnapshot};
use crate::store::StateStore;
use crate::{BUILD_COMMIT, MODULE, PRODUCT, REVISION};

pub struct GatewayRuntime {
    pub direct_execution: bool,
    pub config: Arc<LiveConfig>,
    pub store: Arc<StateStore>,
    pub policy: ArcSwap<PolicyEngine>,
    pub oauth: OAuthVerifier,
    pub approvals: ApprovalManager,
    pub registry: Arc<ModuleRegistry>,
    pub peers: Mutex<Vec<Peer<RoleServer>>>,
    pub session_callers: Mutex<HashMap<String, VerifiedCaller>>,
    pub started_at: Instant,
}

impl GatewayRuntime {
    pub async fn initialize(config_path: std::path::PathBuf) -> Result<Arc<Self>, GatewayError> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = LiveConfig::load(config_path)?;
        let snap = config.snapshot();
        let store = Arc::new(StateStore::open(&snap.gateway.state_db)?);
        let direct_execution = snap.gateway.direct_execution;
        if direct_execution {
            store.invalidate_all_unused_approvals()?;
        }
        let policy =
            ArcSwap::from_pointee(PolicyEngine::load(snap.gateway.policy_file.as_deref())?);
        let oauth = OAuthVerifier::new(snap.oauth.clone());
        let approvals = ApprovalManager::new(Arc::clone(&store));
        let registry = Arc::new(ModuleRegistry::new());
        let _ = registry.sync_modules(&snap.modules, &snap.hosts).await;

        Ok(Arc::new(Self {
            config,
            store,
            policy,
            oauth,
            approvals,
            direct_execution,
            registry,
            peers: Mutex::new(Vec::new()),
            session_callers: Mutex::new(HashMap::new()),
            started_at: Instant::now(),
        }))
    }

    pub fn bind_session_caller(&self, session_id: String, caller: VerifiedCaller) {
        if let Ok(mut guard) = self.session_callers.lock() {
            guard.entry(session_id).or_insert(caller);
        }
    }

    pub fn verify_session_caller(
        &self,
        session_id: &str,
        caller: &VerifiedCaller,
    ) -> Result<(), GatewayError> {
        let guard = self
            .session_callers
            .lock()
            .map_err(|_| GatewayError::Unauthorized("session table lock poisoned".into()))?;
        let bound = guard
            .get(session_id)
            .ok_or_else(|| GatewayError::Unauthorized("Unknown MCP session".into()))?;
        if bound.issuer != caller.issuer
            || bound.subject != caller.subject
            || bound.client_id != caller.client_id
        {
            return Err(GatewayError::Unauthorized(
                "MCP session principal mismatch (cross-session access denied)".to_string(),
            ));
        }
        Ok(())
    }

    pub fn register_peer(&self, peer: Peer<RoleServer>) {
        if let Ok(mut guard) = self.peers.lock() {
            guard.push(peer);
        }
    }

    pub async fn broadcast_tool_list_changed(&self) {
        let snapshot: Vec<Peer<RoleServer>> = match self.peers.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => return,
        };
        for peer in snapshot {
            if peer.notify_tool_list_changed().await.is_err() {
                debug!("MCP tools/list_changed notification failed");
            }
        }
        // Keep sessions registered while notifications were in flight.
        if let Ok(mut guard) = self.peers.lock() {
            guard.retain(|peer| !peer.is_transport_closed());
        }
    }

    pub async fn apply_config_reload(&self, next_cfg: &crate::config::GatewayFileConfig) {
        if let Ok(new_policy) = PolicyEngine::load(next_cfg.gateway.policy_file.as_deref()) {
            let old_rev = self.policy.load().revision().to_string();
            let new_rev = new_policy.revision().to_string();
            self.policy.store(Arc::new(new_policy));
            if old_rev != new_rev {
                let _ = self.store.invalidate_all_unused_approvals();
            }
        }
        let changed = self
            .registry
            .sync_modules(&next_cfg.modules, &next_cfg.hosts)
            .await;
        if changed {
            self.broadcast_tool_list_changed().await;
        }
    }
}

pub struct GatewayServer {
    runtime: Arc<GatewayRuntime>,
    fallback_client_id: Option<String>,
    registered: Once,
}

// Each handler can be served on a separate transport. Only requests on
// the same running service share the registration guard.
impl Clone for GatewayServer {
    fn clone(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
            fallback_client_id: self.fallback_client_id.clone(),
            registered: Once::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Surface {
    Native,
    WebGeneric,
    WebChatGpt,
}

impl Surface {
    fn from_request(context: &RequestContext<RoleServer>) -> Self {
        let header = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.headers.get("x-joons-surface"))
            .and_then(|value| value.to_str().ok());
        Self::select(
            header,
            std::env::var("JOONS_RUST_WEB_ALIASES").ok().as_deref(),
        )
    }

    fn select(header: Option<&str>, flag: Option<&str>) -> Self {
        match (header, flag) {
            (Some("web-generic"), Some("1")) => Self::WebGeneric,
            (Some("web-chatgpt"), Some("1")) => Self::WebChatGpt,
            _ => Self::Native,
        }
    }

    fn catalog(self, mut tools: Vec<Tool>) -> Vec<Tool> {
        if self != Self::WebGeneric {
            return tools;
        }
        static REFERENCE: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r"(?-u:\b)[a-z][a-z0-9]*\.[a-z][a-z0-9_]*(?-u:\b)").unwrap()
        });
        let mut seen: HashSet<_> = tools.iter().map(|t| t.name.to_string()).collect();
        for index in 0..tools.len() {
            let tool = &tools[index];
            if !tool.name.contains('.') {
                continue;
            }
            let name = tool.name.replace('.', "_");
            if !seen.insert(name.clone()) {
                continue;
            }
            let mut alias = tool.clone();
            alias.name = name.into();
            if let Some(description) = &tool.description {
                let rewritten = REFERENCE.replace_all(description, |caps: &regex::Captures| {
                    if seen.contains(&caps[0]) {
                        caps[0].replace('.', "_")
                    } else {
                        caps[0].to_owned()
                    }
                });
                alias.description = Some(rewritten.into_owned().into());
            }
            tools.push(alias);
        }
        tools
    }
}

fn resolve_tool_alias(name: &str) -> String {
    if name.contains('.') {
        name.to_owned()
    } else {
        name.replacen('_', ".", 1)
    }
}

impl GatewayServer {
    pub fn new(runtime: Arc<GatewayRuntime>, client_id: impl Into<String>) -> Self {
        Self {
            runtime,
            registered: Once::new(),
            fallback_client_id: Some(client_id.into()),
        }
    }

    pub fn new_http(runtime: Arc<GatewayRuntime>) -> Self {
        let fallback_client_id = if runtime.oauth.is_enabled() {
            None
        } else {
            Some("local-admin".to_string())
        };
        Self {
            runtime,
            registered: Once::new(),
            fallback_client_id,
        }
    }

    fn register_session(&self, peer: &Peer<RoleServer>) {
        self.registered
            .call_once(|| self.runtime.register_peer(peer.clone()));
    }

    fn resolve_caller(
        &self,
        context: &RequestContext<RoleServer>,
    ) -> Result<VerifiedCaller, ErrorData> {
        if let Some(parts) = context.extensions.get::<axum::http::request::Parts>()
            && let Some(caller) = parts.extensions.get::<VerifiedCaller>()
        {
            return Ok(caller.clone());
        }
        if self.runtime.oauth.is_enabled() {
            return Err(ErrorData::invalid_request(
                "missing verified OAuth caller identity",
                None,
            ));
        }
        let cid = self
            .fallback_client_id
            .clone()
            .ok_or_else(|| ErrorData::invalid_request("missing caller identity", None))?;
        Ok(VerifiedCaller {
            issuer: "local".to_string(),
            subject: cid.clone(),
            client_id: cid,
            scopes: vec!["mcp:admin".to_string()],
        })
    }

    fn authorize_client_record(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<crate::store::ClientRecord, ErrorData> {
        if self.runtime.oauth.is_enabled() && !caller.has_scope("mcp:admin") {
            return Err(ErrorData::invalid_request(
                "missing required 'mcp:admin' scope",
                None,
            ));
        }
        let client = self
            .runtime
            .store
            .get_client(&caller.client_id)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?
            .ok_or_else(|| ErrorData::invalid_request("unapproved or unregistered client", None))?;
        if client.revoked {
            return Err(ErrorData::invalid_request(
                "client connection has been revoked",
                None,
            ));
        }
        Ok(client)
    }
    fn builtin_tools(&self, cfg: &GatewayFileConfig) -> Vec<Tool> {
        let mut tools = vec![
            make_tool(
                "gateway.info",
                "Read gateway revision, uptime, and runtime status. modules_configured includes disabled entries. Use modules_configured_but_down for enabled modules without a running session. Check modules[].enabled in gateway.modules.",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
                true,
                false,
            ),
            make_tool(
                "gateway.clients",
                "List registered AI clients and their policy scopes.",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
                true,
                false,
            ),
            make_tool(
                "gateway.modules",
                "List registered MCP modules. running reflects the gateway-side session. It does not establish remote host availability.",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
                true,
                false,
            ),
            make_tool(
                "gateway.audit",
                "Look up a gateway-generated request_id from result _meta or error data. Filters and limit (1–200, default 50) apply to records only. returned_count is the page size. summary_scope is global even when no records match. Older records are not paginated.",
                json!({
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "client_id": { "type": "string" },
                        "tool_name": { "type": "string" },
                        "request_id": { "type": "string", "description": "Exact lowercase UUID v4 from a gateway trace" },
                        "outcome": { "type": "string", "enum": ["ok", "denied", "approval_pending", "error"] }
                    },
                    "additionalProperties": false
                }),
                true,
                false,
            ),
            make_tool(
                "gateway.allow_callback",
                "Allow a new OAuth callback URI after user password approval.",
                json!({
                    "type": "object",
                    "properties": {
                        "uri": { "type": "string", "minLength": 1 },
                        "approval_ticket": { "type": "string" }
                    },
                    "required": ["uri"],
                    "additionalProperties": false
                }),
                false,
                true,
            ),
            make_tool(
                "gateway.revoke",
                "Revoke an AI client connection after user password approval.",
                json!({
                    "type": "object",
                    "properties": {
                        "client_id": { "type": "string", "minLength": 1 },
                        "mode": { "type": "string", "enum": ["client", "approvals", "restore"] },
                        "approval_ticket": { "type": "string" }
                    },
                    "required": ["client_id"],
                    "additionalProperties": false
                }),
                false,
                true,
            ),
            make_tool(
                "gateway.register",
                "Register a verified MCP module manifest after user password approval.",
                json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "minLength": 1 },
                        "transport": { "type": "string", "enum": ["stdio", "streamable-http"] },
                        "executable": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" } },
                        "url": { "type": "string" },
                        "target": { "type": "string" },
                        "profile": { "type": "string" },
                        "revision": { "type": "string" },
                        "approval_ticket": { "type": "string" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }),
                false,
                true,
            ),
            make_tool(
                "gateway.remove_callback",
                "Remove an allowed OAuth callback URI after user password approval.",
                json!({
                    "type": "object",
                    "properties": {
                        "uri": { "type": "string", "minLength": 1 },
                        "approval_ticket": { "type": "string" }
                    },
                    "required": ["uri"],
                    "additionalProperties": false
                }),
                false,
                true,
            ),
            make_tool(
                "gateway.remove",
                "Remove a registered MCP module from the gateway after user password approval.",
                json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "minLength": 1 },
                        "approval_ticket": { "type": "string" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }),
                false,
                true,
            ),
        ];

        if cfg.gateway.expose_menu_compat {
            tools.push(make_tool(
                "menu.list",
                "Return a flat tools array of allowed downstream tools. Group entries by their module field.",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
                true,
                false,
            ));
            tools.push(make_tool(
                "menu.get",
                "Read the input schema and metadata for one registered downstream tool by exact name.",
                json!({
                    "type": "object",
                    "properties": { "name": { "type": "string", "minLength": 1 } },
                    "required": ["name"],
                    "additionalProperties": false
                }),
                true,
                false,
            ));
            tools.push(make_tool(
                "menu.call",
                "Invoke a tool by exact name through the gateway policy and approval pipeline.",
                json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "minLength": 1 },
                        "arguments": { "type": "object" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }),
                false,
                true,
            ));
        }
        if self.runtime.direct_execution {
            tools = tools.into_iter().map(direct_tool).collect();
        }
        // Built-ins have no module output schema or read fallback.
        tools
    }

    /// Add `target_pc` to routable-module tool schemas when hosts exist.
    fn expose_tool(&self, route: &crate::registry::ToolRoute) -> Tool {
        self.expose_with_config(route, &self.runtime.config.snapshot())
    }
    fn expose_with_config(
        &self,
        route: &crate::registry::ToolRoute,
        cfg: &GatewayFileConfig,
    ) -> Tool {
        let mut tool = self.routed_tool(route, cfg);
        normalize_tool_annotations(&mut tool);
        let tool = with_execution_schema(tool);
        if self.runtime.direct_execution {
            direct_tool(tool)
        } else {
            tool
        }
    }
    fn routed_tool(&self, route: &crate::registry::ToolRoute, cfg: &GatewayFileConfig) -> Tool {
        if cfg.hosts.is_empty() || !routes_pc(&route.module_name, &route.tool.name) {
            return route.tool.clone();
        }
        let eligible =
            |host: &HostConfig| host.local || host.module_commands.contains_key(&route.module_name);
        let hosts = eligible_routing_hosts(cfg, &route.module_name);
        let default_name = tool_target(cfg, &route.module_name, &route.tool.name, None)
            .filter(|name| hosts.contains(name));
        let mut tool = route.tool.clone();
        let desc = tool.description.as_deref().unwrap_or_default();
        let inbox = if route.module_name == "joons-obsidian" && route.tool.name == "notes.write" {
            cfg.hosts.iter().find(|h| h.notes_inbox.is_some())
        } else {
            None
        };
        let mut desc = if let Some(host) = inbox {
            let hint = default_name
                .map(|name| format!(" (default PC if omitted: {name})"))
                .unwrap_or_default();
            format!(
                "{desc} New inbox on {}: omit both target_pc and vault only for mode=create and a plain filename ending in .md. Supply complete YAML. Otherwise use explicit target_pc and vault{hint}. Verify on the returned executed_on host and vault.",
                host.name
            )
        } else if let Some(name) = default_name {
            format!("{desc} target_pc selects the PC (default {name}).")
        } else if hosts.is_empty() {
            format!("{desc} No host is configured for this module.")
        } else {
            format!(
                "{desc} Specify target_pc from the listed hosts. The default host lacks this module."
            )
        };
        if route.module_name == "joons-files" {
            let roots = cfg
                .hosts
                .iter()
                .filter(|host| eligible(host))
                .filter_map(files_root_hint)
                .collect::<Vec<_>>();
            if !roots.is_empty() {
                desc.push_str(&format!(" Target path examples: {}.", roots.join("; ")));
            }
        }
        tool.description = Some(desc.into());
        let schema = Arc::make_mut(&mut tool.input_schema);
        if inbox.is_some()
            && let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut)
        {
            required.retain(|name| name != "vault");
        }
        let props = schema
            .entry("properties".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(props) = props.as_object_mut() {
            let description = match default_name {
                Some(name) => {
                    format!("PC to execute on; no fallback to another PC (default {name})")
                }
                None => "PC to execute on; no fallback to another PC".to_string(),
            };
            let mut pc = json!({
                "type": "string",
                "enum": hosts,
                "description": description
            });
            if let Some(name) = default_name {
                pc["default"] = json!(name);
            }
            props.insert("target_pc".into(), pc);
        }
        tool
    }

    fn resolve_profile(&self, tool_name: &str) -> (String, String, String, String) {
        match tool_name {
            "gateway.info" | "gateway.modules" | "menu.list" | "menu.get" => (
                "gateway".to_string(),
                "local".to_string(),
                "read-only".to_string(),
                REVISION.to_string(),
            ),
            "gateway.clients" | "gateway.audit" => (
                "gateway".to_string(),
                "local".to_string(),
                "admin-read".to_string(),
                REVISION.to_string(),
            ),
            "gateway.allow_callback"
            | "gateway.remove_callback"
            | "gateway.revoke"
            | "gateway.register"
            | "gateway.remove" => (
                "gateway".to_string(),
                "local".to_string(),
                "approval-required".to_string(),
                REVISION.to_string(),
            ),
            other => {
                if let Some(route) = self.runtime.registry.snapshot().tool_routes.get(other) {
                    (
                        route.module_name.clone(),
                        route.target.clone(),
                        route.effective_profile().to_owned(),
                        route.revision.clone(),
                    )
                } else {
                    (
                        "unknown".to_string(),
                        "local".to_string(),
                        "read-only".to_string(),
                        "000000".to_string(),
                    )
                }
            }
        }
    }

    pub async fn invoke_tool_for_test(
        &self,
        tool_name: &str,
        args_map: Map<String, Value>,
    ) -> Result<CallToolResult, ErrorData> {
        let cid = self
            .fallback_client_id
            .clone()
            .unwrap_or_else(|| "local-admin".to_string());
        let caller = VerifiedCaller {
            issuer: "local-test".to_string(),
            subject: cid.clone(),
            client_id: cid,
            scopes: vec!["mcp:admin".to_string()],
        };
        self.invoke_inner(&caller, tool_name, args_map, Surface::Native)
            .await
    }

    async fn invoke_inner(
        &self,
        caller: &VerifiedCaller,
        tool_name: &str,
        mut args_map: Map<String, Value>,
        surface: Surface,
    ) -> Result<CallToolResult, ErrorData> {
        let canonical;
        let tool_name = if surface == Surface::WebGeneric {
            let reg = self.runtime.registry.snapshot();
            canonical = if reg.tool_routes.contains_key(tool_name) {
                tool_name.to_string()
            } else {
                resolve_tool_alias(tool_name)
            };
            if canonical == "gateway.audit"
                && let Some(Value::String(filter)) = args_map.get_mut("tool_name")
                && !filter.trim().is_empty()
            {
                let trimmed = filter.trim();
                if !reg.tool_routes.contains_key(trimmed) {
                    *filter = resolve_tool_alias(trimmed);
                }
            }
            &canonical
        } else {
            tool_name
        };
        let mut call = Invocation::new();
        let mut result = self.dispatch(caller, tool_name, args_map, &mut call).await;
        call.finish(&self.runtime.store, caller, &mut result);
        result
    }

    async fn dispatch(
        &self,
        caller: &VerifiedCaller,
        tool_name: &str,
        mut args_map: Map<String, Value>,
        call: &mut Invocation,
    ) -> Result<CallToolResult, ErrorData> {
        let client = self.authorize_client_record(caller).inspect_err(|_| {
            call.denied = true;
        })?;
        call.phase = "routing";
        if matches!(tool_name, "menu.call" | "menu.get" | "menu.list")
            && self.runtime.config.snapshot().gateway.expose_menu_compat
        {
            call.tool = tool_name.into();
            call.module = "gateway".into();
            // Reject misplaced routing arguments before any defaults can be applied.
            if args_map.keys().any(|key| {
                !matches!(
                    (tool_name, key.as_str()),
                    ("menu.call", "name" | "arguments") | ("menu.get", "name")
                )
            }) {
                return Err(ErrorData::invalid_params(
                    format!("unsupported argument for {tool_name}"),
                    None,
                ));
            }
            if tool_name == "menu.call" {
                let Some(Value::String(target_name)) = args_map.remove("name") else {
                    return Err(ErrorData::invalid_params("expected string 'name'", None));
                };
                if target_name.trim().is_empty() || target_name == "menu.call" {
                    return Err(ErrorData::invalid_params(
                        "expected a nonempty tool name other than menu.call",
                        None,
                    ));
                }
                let inner_args = match args_map.remove("arguments") {
                    None => Map::new(),
                    Some(Value::Object(args)) => args,
                    Some(_) => {
                        return Err(ErrorData::invalid_params(
                            "menu.call 'arguments' must be an object when supplied",
                            None,
                        ));
                    }
                };
                return Box::pin(self.dispatch(caller, &target_name, inner_args, call)).await;
            }
        }

        let (module_name, mut target, profile, revision) = self.resolve_profile(tool_name);
        call.module = module_name.clone();
        call.tool = if module_name == "unknown" {
            "unknown".into()
        } else {
            tool_name.into()
        };
        // Bind the selected host to the approval hash and audit target.
        let mut selected_host: Option<HostConfig> = None;
        let local_execution_name;
        {
            let cfg = self.runtime.config.snapshot();
            // The default routing destination can be a different machine.
            // Use the dispatch snapshot even if the configuration reloads mid-call.
            let mut locals = cfg.hosts.iter().filter(|host| host.local);
            local_execution_name = match (locals.next(), locals.next()) {
                (Some(host), None) => Some(host.name.clone()),
                _ => None,
            };
            if routes_pc(&module_name, tool_name) && !cfg.hosts.is_empty() {
                let requested = match args_map.get("target_pc") {
                    None => None,
                    Some(value) => Some(validate_requested_target_pc(&cfg, &module_name, value)?),
                };
                let inbox = route_inbox(&cfg, tool_name, &mut args_map);
                let host = cfg
                    .resolve_host(tool_target(
                        &cfg,
                        &module_name,
                        tool_name,
                        inbox.map(|h| h.name.as_str()).or(requested.as_deref()),
                    ))
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?
                    .expect("hosts non-empty");
                // Record only canonical configured labels, never raw input.
                call.requested = requested
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|s| cfg.resolve_host(Some(s)).ok().flatten())
                    .map(|h| h.name);
                call.resolved = Some(host.name.clone());
                call.local = host.local;
                if requested.is_none()
                    && !host.local
                    && !host.module_commands.contains_key(&module_name)
                {
                    return Err(ErrorData::invalid_params(
                        format!(
                            "MODULE_NOT_CONFIGURED: {} on {}. No fallback.",
                            module_name, host.name
                        ),
                        None,
                    ));
                }
                target = host.name.clone();
                args_map.insert("target_pc".into(), Value::String(host.name.clone()));
                if module_name == "joons-obsidian" {
                    if tool_name == "wiki.write" {
                        let registry = self.runtime.registry.snapshot();
                        reject_incomplete_wiki_write(&registry, &args_map)?;
                    }
                    apply_vault_default(tool_name, &mut args_map, host.default_vault.as_deref())?;
                }
                selected_host = Some(host);
            } else if args_map.contains_key("target_pc") {
                return Err(ErrorData::invalid_params(
                    "target_pc is not supported for this tool or no hosts are configured",
                    None,
                ));
            } else if module_name != "unknown" {
                call.local = target == "local";
                call.resolved = Some(if call.local {
                    local_execution_name
                        .clone()
                        .unwrap_or_else(|| target.clone())
                } else {
                    target.clone()
                });
            }
        }
        call.phase = "policy";
        let policy = self.runtime.policy.load();
        let allowed = policy
            .is_allowed(&caller.client_id, &client.role, tool_name, &profile)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        if !allowed {
            call.denied = true;
            return Err(ErrorData::invalid_request(
                format!("policy denied invocation of '{tool_name}'"),
                None,
            ));
        }

        call.phase = "approval";
        let supplied_ticket = args_map
            .remove("approval_ticket")
            .and_then(|v| v.as_str().map(ToOwned::to_owned));

        call.ticket = supplied_ticket.clone();
        if tool_name == "gateway.revoke"
            && let Some(value) = args_map.get("mode")
        {
            let allowed = if self.runtime.direct_execution {
                vec!["client", "restore"]
            } else {
                vec!["client", "approvals", "restore"]
            };
            if !value.as_str().is_some_and(|mode| allowed.contains(&mode)) {
                return Err(ErrorData::invalid_params(
                    format!("mode must be one of {}", allowed.join(", ")),
                    Some(json!({
                        "error_code": "INVALID_ARGUMENTS",
                        "field": "mode",
                        "received": value,
                        "allowed_values": allowed,
                    })),
                ));
            }
        }
        if self.runtime.direct_execution && supplied_ticket.is_some() {
            return Err(ErrorData::invalid_params(
                "Direct mode does not accept legacy tickets",
                None,
            ));
        }
        let registration = if tool_name == "gateway.register" {
            Some(validate_registration(&args_map).map_err(|mut error| {
                error.data = Some(json!({"error_code":"INVALID_ARGUMENTS"}));
                error
            })?)
        } else {
            None
        };
        let required_field = match tool_name {
            "gateway.remove" => Some("name"),
            "gateway.allow_callback" | "gateway.remove_callback" => Some("uri"),
            "gateway.revoke" => Some("client_id"),
            _ => None,
        };
        if let Some(field) = required_field
            && args_map
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
        {
            let mut data = json!({"error_code":"INVALID_ARGUMENTS","field":field});
            if let Some(value) = args_map.get(field) {
                data["received"] = value.clone();
            }
            return Err(ErrorData::invalid_params(
                format!("{field} must be a non-empty string"),
                Some(data),
            ));
        }
        if profile == "approval-required"
            && !(self.runtime.direct_execution && client.role == "admin")
        {
            let cfg = self.runtime.config.snapshot();
            let args_for_hash = serde_json::json!({"issuer": caller.issuer, "subject": caller.subject, "arguments": args_map});
            match self
                .runtime
                .approvals
                .enforce_or_issue(
                    supplied_ticket.as_deref(),
                    &caller.client_id,
                    &cfg.gateway.owner_id,
                    tool_name,
                    &target,
                    &args_for_hash,
                    &revision,
                    policy.revision(),
                    cfg.gateway.approval_ttl_secs,
                    &cfg.gateway.public_base_url,
                    &cfg.ntfy,
                )
                .await
            {
                Ok(Some(pending)) => {
                    call.ticket = Some(pending.ticket_id.clone());
                    call.pending = true;
                    let val = serde_json::to_value(pending)
                        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                    return Ok(CallToolResult::structured(val));
                }
                Ok(None) => {}
                Err(GatewayError::ApprovalRejected(reason)) => {
                    call.denied = true;
                    return Err(ErrorData::invalid_request(reason, None));
                }
                Err(err) => {
                    return Err(ErrorData::internal_error(err.to_string(), None));
                }
            }
        }

        if self.runtime.direct_execution && client.role == "admin" {
            apply_direct_confirmation(&module_name, tool_name, &mut args_map);
        }
        call.phase = "dispatch";
        call.dispatch = Some(Instant::now());
        let result = match tool_name {
            "gateway.info" | "gateway.clients" | "gateway.modules" if !args_map.is_empty() => {
                return Err(ErrorData::invalid_params(
                    "This tool takes no arguments",
                    None,
                ));
            }
            "gateway.info" => {
                let reg = self.runtime.registry.snapshot();
                let running_modules = reg.statuses.iter().filter(|m| m.running).count();
                Ok(CallToolResult::structured(json!({
                    "product": PRODUCT,
                    "module": MODULE,
                    "revision": REVISION,
                    "commit": BUILD_COMMIT,
                    "uptime_secs": self.runtime.started_at.elapsed().as_secs(),
                    "oauth_mode": self.runtime.oauth.mode_label(),"direct_execution":self.runtime.direct_execution,
                    "caller_client_id": caller.client_id,
                    "caller_subject": caller.subject,
                    "policy_revision": policy.revision(),
                    "modules_configured": reg.statuses.len(),
                    "modules_running": running_modules,
                    "downstream_tools": reg.tool_routes.len(),
                    "downstream_tools_scope": "global_registered_not_client_menu_subset",
                    "modules_configured_but_down": reg.statuses.iter().filter(|m| m.enabled && !m.running).map(|m| &m.name).collect::<Vec<_>>(),
                    "routing_note": routing_note(self.runtime.config.snapshot().default_host().map(|h| h.name.as_str())),
                    "hosts": self.runtime.config.snapshot().hosts.iter().map(|h| json!({
                        "name": h.name,
                        "local": h.local,
                        "default": h.default,
                        "default_vault": h.default_vault,
                        "local_running_modules": h.local.then(|| reg.modules.keys().collect::<Vec<_>>()),
                        "routable_modules": h.module_commands.keys().collect::<Vec<_>>()
                    })).collect::<Vec<_>>(),
                    "default_target_pc": self.runtime.config.snapshot().default_host().map(|h| h.name.clone()),
                    "stats": self.runtime.store.stats().ok()
                })))
            }
            "gateway.clients" => {
                let clients = self
                    .runtime
                    .store
                    .list_clients()
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                let callbacks = self
                    .runtime
                    .store
                    .list_callbacks()
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                let activity = self.runtime.store.client_activity().map_err(|_| {
                    ErrorData::internal_error("client activity is unavailable", None)
                })?;
                Ok(CallToolResult::structured(json!({
                    "clients": clients,
                    "activity": activity,
                    "allowed_callbacks": callbacks
                })))
            }
            "gateway.modules" => {
                let reg = self.runtime.registry.snapshot();
                Ok(CallToolResult::structured(json!({
                    "modules": reg.statuses
                })))
            }
            "gateway.audit" => {
                // Never turn a malformed filter into a broader audit query.
                for (key, value) in &args_map {
                    let valid = match key.as_str() {
                        "limit" => matches!(value.as_u64(), Some(1..=200)),
                        "client_id" | "tool_name" => value.as_str().is_some_and(|s| {
                            !s.is_empty()
                                && s.len() <= 128
                                && s == s.trim()
                                && !s.chars().any(char::is_control)
                        }),
                        "request_id" => value
                            .as_str()
                            .is_some_and(crate::store::AuditTrace::valid_id),
                        "outcome" => matches!(
                            value.as_str(),
                            Some("ok" | "denied" | "approval_pending" | "error")
                        ),
                        _ => false,
                    };
                    if !valid {
                        return Err(ErrorData::invalid_params(
                            "invalid gateway.audit filter or limit",
                            None,
                        ));
                    }
                }
                let limit = args_map.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
                let client_id = args_map.get("client_id").and_then(Value::as_str);
                let tool_filter = args_map.get("tool_name").and_then(Value::as_str);
                let request_id = args_map.get("request_id").and_then(Value::as_str);
                let outcome = args_map.get("outcome").and_then(Value::as_str);
                let (records, summary) = self
                    .runtime
                    .store
                    .list_audit_matching(limit, client_id, tool_filter, outcome, request_id)
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(json!({
                    "summary_scope": "global",
                    "filtered": client_id.is_some() || tool_filter.is_some() || outcome.is_some() || request_id.is_some(),
                    "returned_count": records.len(),
                    "summary": summary,
                    "records": records
                })))
            }
            "gateway.allow_callback" => {
                let uri = args_map
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing 'uri'", None))?;
                self.runtime
                    .store
                    .allow_callback(uri, &caller.client_id)
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
                Ok(CallToolResult::structured(json!({
                    "allowed": true,
                    "uri": uri
                })))
            }
            "gateway.revoke" => {
                let target_client = args_map
                    .get("client_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing 'client_id'", None))?;
                let mode = args_map
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("client");
                let (found, invalidated) = self
                    .runtime
                    .store
                    .revoke_client_mode(target_client, mode)
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
                Ok(CallToolResult::structured(json!({
                    "client_id": target_client,
                    "mode": mode,
                    "found": found,
                    "revoked": mode == "client" && found,
                    "approvals_invalidated": invalidated
                })))
            }
            "gateway.register" => {
                let module = registration.expect("registration checked before approval");
                let name = module.name.clone();
                let mut candidate = (*self.runtime.config.snapshot()).clone();
                candidate.modules.retain(|m| m.name != name);
                candidate.modules.push(module);
                candidate
                    .validate()
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
                let changed = self
                    .runtime
                    .registry
                    .sync_modules(&candidate.modules, &candidate.hosts)
                    .await;
                if changed {
                    self.runtime.broadcast_tool_list_changed().await;
                }
                let status = self
                    .runtime
                    .registry
                    .snapshot()
                    .statuses
                    .iter()
                    .find(|s| s.name == name)
                    .cloned();
                Ok(CallToolResult::structured(json!({
                    "registered": true,
                    "module": status
                })))
            }
            "gateway.remove_callback" => {
                let uri = args_map
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing 'uri'", None))?;
                let removed = self
                    .runtime
                    .store
                    .remove_callback(uri)
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(json!({
                    "uri": uri,
                    "removed": removed
                })))
            }
            "gateway.remove" => {
                let name = args_map
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing 'name'", None))?
                    .to_string();
                let existed = self
                    .runtime
                    .registry
                    .snapshot()
                    .statuses
                    .iter()
                    .any(|s| s.name == name);
                let modules: Vec<ModuleConfig> = self
                    .runtime
                    .config
                    .snapshot()
                    .modules
                    .iter()
                    .filter(|m| m.name != name)
                    .cloned()
                    .collect();
                let changed = self
                    .runtime
                    .registry
                    .sync_modules(&modules, &self.runtime.config.snapshot().hosts)
                    .await;
                if changed {
                    self.runtime.broadcast_tool_list_changed().await;
                }
                Ok(CallToolResult::structured(json!({
                    "name": name,
                    "removed": existed,
                    "note": "runtime removal; remove from gateway config file to keep it removed after restart"
                })))
            }
            "menu.list" if self.runtime.config.snapshot().gateway.expose_menu_compat => {
                let reg = self.runtime.registry.snapshot();
                let mut items = Vec::new();
                let cfg = self.runtime.config.snapshot();
                for r in reg.tool_routes.values() {
                    let profile = r.effective_profile();
                    if policy
                        .is_allowed(
                            &caller.client_id,
                            &client.role,
                            r.tool.name.as_ref(),
                            profile,
                        )
                        .unwrap_or(false)
                    {
                        items.push(json!({
                            "name": r.tool.name,
                            "module": r.module_name,
                            "profile": profile,
                            "description": self.expose_with_config(r,&cfg).description
                        }));
                    }
                }
                Ok(CallToolResult::structured(json!({ "tools": items })))
            }
            "menu.get" if self.runtime.config.snapshot().gateway.expose_menu_compat => {
                let name = args_map
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing 'name'", None))?;
                let reg = self.runtime.registry.snapshot();
                let route = reg.tool_routes.get(name).ok_or_else(|| {
                    ErrorData::invalid_params(format!("unknown tool '{name}'"), None)
                })?;
                let target_allowed = policy
                    .is_allowed(
                        &caller.client_id,
                        &client.role,
                        name,
                        route.effective_profile(),
                    )
                    .unwrap_or(false);
                if !target_allowed {
                    call.denied = true;
                    return Err(ErrorData::invalid_request(
                        format!("policy denied inspection of '{name}'"),
                        None,
                    ));
                }
                let val = serde_json::to_value(self.expose_tool(route))
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(val))
            }
            other => {
                let mut downstream_args = args_map;
                downstream_args.remove("target_pc");
                let args = if downstream_args.is_empty() {
                    None
                } else {
                    Some(downstream_args)
                };
                // Use exactly the registry instance that will make the call.
                // A default HTTP route confirms neither a local PC nor its OS.
                let registry = self.runtime.registry.snapshot();
                if call.local
                    && registry
                        .modules
                        .get(&module_name)
                        .is_some_and(|m| m.config.transport == "streamable-http")
                {
                    call.local = false;
                    call.resolved = None;
                }
                registry
                    .call_downstream(other, args, selected_host.as_ref())
                    .await
                    .map_err(|e| match e {
                        GatewayError::ToolFailure(detail) => {
                            call.replied = true;
                            call.phase = "response";
                            detail
                        }
                        GatewayError::InvalidRequest(msg) => ErrorData::invalid_params(msg, None),
                        other => ErrorData::internal_error(other.to_string(), None),
                    })
            }
        };

        // Show which PC actually ran the tool and surface downstream
        // failures as MCP errors (Astra review: executed_on annotation
        // replaced image content with text, and ok:false payloads kept
        // isError unset so callers mistook failures for success).
        // Thin annotation only: every content block is preserved.
        let mut result = result;
        if let Ok(res) = &mut result {
            call.replied = true;
            call.phase = "response";
            let executed_on = call.resolved.as_deref().unwrap_or("unknown");
            annotate_result(res, executed_on, tool_name);
        }
        result
    }
}

impl ServerHandler for GatewayServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
        .with_server_info(Implementation::new("joons-gateway", REVISION).with_title(MODULE))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let caller = self.resolve_caller(&context)?;
        let client = self.authorize_client_record(&caller)?;
        let policy = self.runtime.policy.load();

        self.register_session(&context.peer);

        let mut allowed_tools = Vec::new();
        let cfg = self.runtime.config.snapshot();
        for tool in self.builtin_tools(&cfg) {
            let (_, _, profile, _) = self.resolve_profile(tool.name.as_ref());
            if policy
                .is_allowed(
                    &caller.client_id,
                    &client.role,
                    tool.name.as_ref(),
                    &profile,
                )
                .unwrap_or(false)
            {
                allowed_tools.push(tool);
            }
        }
        let reg = self.runtime.registry.snapshot();
        for route in reg.tool_routes.values() {
            if policy
                .is_allowed(
                    &caller.client_id,
                    &client.role,
                    route.tool.name.as_ref(),
                    route.effective_profile(),
                )
                .unwrap_or(false)
            {
                allowed_tools.push(self.expose_with_config(route, &cfg));
            }
        }
        Ok(ListToolsResult::with_all_items(
            Surface::from_request(&context).catalog(allowed_tools),
        ))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let caller = self.resolve_caller(&context)?;
        self.register_session(&context.peer);
        let args_map = request.arguments.unwrap_or_default();
        let res = self
            .invoke_inner(
                &caller,
                &request.name,
                args_map,
                Surface::from_request(&context),
            )
            .await?;
        Ok(res.into())
    }
}

/// A downstream payload that reports its own failure: `ok:false`, a
/// non-empty `error_code`, or `status:"error"|"failed"` (phone/hands
/// wrappers). Partial successes (`ok:true, partial:true`) stay success.
fn is_text_tool_envelope(map: &Map<String, Value>) -> bool {
    let has_bool_ok = map.get("ok").is_some_and(Value::is_boolean);
    let has_error_code = map
        .get("error_code")
        .and_then(Value::as_str)
        .is_some_and(|code| !code.trim().is_empty());
    let has_status_envelope = map.contains_key("status")
        && (map.contains_key("exit_code")
            || map.contains_key("schema_version")
            || map.contains_key("error")
            || map.contains_key("isError")
            || map.contains_key("success")
            || map.contains_key("tool")
            || map.contains_key("action"));
    has_bool_ok || has_error_code || has_status_envelope
}

fn payload_is_failure(map: &Map<String, Value>) -> bool {
    map.get("ok") == Some(&Value::Bool(false))
        || map.get("isError") == Some(&Value::Bool(true))
        || map.get("success") == Some(&Value::Bool(false))
        || map
            .get("error_code")
            .and_then(Value::as_str)
            .is_some_and(|code| !code.trim().is_empty())
        || matches!(
            map.get("status").and_then(Value::as_str),
            Some("error" | "failed")
        )
}

/// Add `executed_on` without dropping any content block, and set
/// `is_error` when the payload itself reports failure. Only the text
/// block that mirrors the structured payload is refreshed; image,
/// audio and resource blocks pass through untouched, in order.
/// Text-only JSON envelopes (joons-search) are annotated in place.
fn annotate_result(res: &mut CallToolResult, executed_on: &str, tool_name: &str) {
    if let Some(Value::Object(map)) = &mut res.structured_content {
        let command_failed = tool_name == "exec.run"
            && map
                .get("exit_code")
                .and_then(Value::as_i64)
                .is_some_and(|code| code != 0);
        if command_failed || payload_is_failure(map) {
            res.is_error = Some(true);
        }
        if map.get("executed_on").and_then(Value::as_str) == Some(executed_on) {
            return;
        }
        // Locate the first exact JSON mirror before changing its source.
        let mirror = res.content.iter_mut().find_map(|block| {
            if let ContentBlock::Text(text) = block
                && let Ok(Value::Object(old)) = serde_json::from_str::<Value>(&text.text)
                && old == *map
            {
                return Some(text);
            }
            None
        });
        map.insert("executed_on".into(), Value::String(executed_on.to_owned()));
        if let Some(text) = mirror {
            text.text = serde_json::to_string(map).expect("JSON object is serializable");
        }
        return;
    }
    if res.structured_content.is_some() {
        return;
    }
    for block in &mut res.content {
        let ContentBlock::Text(text) = block else {
            continue;
        };
        let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&text.text) else {
            continue;
        };
        // Only structured tool-execution envelopes are annotated; arbitrary
        // JSON documents (e.g. `{"title":"...","status":"failed"}`) pass
        // through byte-for-byte without being reinterpreted as tool errors.
        if !is_text_tool_envelope(&map) {
            continue;
        }
        if payload_is_failure(&map) {
            res.is_error = Some(true);
        }
        map.insert(
            "executed_on".to_string(),
            Value::String(executed_on.to_string()),
        );
        text.text = Value::Object(map).to_string();
        break;
    }
}

fn routing_note(default_target_pc: Option<&str>) -> String {
    let routing = match default_target_pc {
        Some(host) => format!(
            "Without target_pc, Search, Developer, Release, Check and Deploy run locally on the gateway; other routed tools use the default host {host}. Some BRAIN-only tools require explicit target_pc=JOONS-BRAIN."
        ),
        None => "Without target_pc, routed tools run locally on the gateway.".to_string(),
    };
    format!(
        "Use target_pc for configured modules. {routing} Link uses device, VPN uses host. Registered commands do not imply readiness or permission."
    )
}

fn validate_registration(args: &Map<String, Value>) -> Result<ModuleConfig, ErrorData> {
    for (field, value) in args {
        let valid = match field.as_str() {
            "name" | "transport" | "executable" | "url" | "target" | "profile" | "revision" => {
                value.is_string()
            }
            "args" => value
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string)),
            _ => {
                return Err(ErrorData::invalid_params(
                    "Unknown registration field",
                    None,
                ));
            }
        };
        if !valid {
            return Err(ErrorData::invalid_params(
                format!("Invalid registration field '{field}'"),
                None,
            ));
        }
    }
    let mut fields = args.clone();
    fields.entry("args").or_insert_with(|| json!(["serve"]));
    let module: ModuleConfig = serde_json::from_value(Value::Object(fields))
        .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
    let reason = match module.transport.as_str() {
        _ if module.name.trim().is_empty() => "module name cannot be empty",
        "stdio" if module.executable.trim().is_empty() => "stdio requires an executable",
        "streamable-http"
            if !url::Url::parse(&module.url)
                .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host()) =>
        {
            "streamable-http requires an HTTP(S) url"
        }
        "stdio" | "streamable-http" => return Ok(module),
        _ => "transport must be stdio or streamable-http",
    };
    Err(ErrorData::invalid_params(reason, None))
}

fn centralized_default(module: &str) -> bool {
    matches!(
        module,
        "joons-search" | "joons-check" | "joons-developer" | "joons-release" | "joons-deploy"
    )
}

fn routes_pc(module: &str, _tool: &str) -> bool {
    is_routable_module(module) || centralized_default(module)
}

fn eligible_routing_hosts<'a>(cfg: &'a GatewayFileConfig, module: &str) -> Vec<&'a str> {
    cfg.hosts
        .iter()
        .filter(|host| host.local || host.module_commands.contains_key(module))
        .map(|host| host.name.as_str())
        .collect()
}

fn invalid_target_pc(received: Value, allowed: Vec<String>) -> ErrorData {
    let message = if allowed.is_empty() {
        "target_pc has no eligible host for this tool".to_string()
    } else {
        format!("target_pc must be {}", allowed.join(", "))
    };
    ErrorData::invalid_params(
        message,
        Some(json!({
            "error_code": "INVALID_TARGET_PC",
            "field": "target_pc",
            "received": received,
            "allowed_values": allowed,
        })),
    )
}

fn validate_requested_target_pc(
    cfg: &GatewayFileConfig,
    module: &str,
    value: &Value,
) -> Result<String, ErrorData> {
    let registered: Vec<String> = cfg.hosts.iter().map(|host| host.name.clone()).collect();
    let allowed: Vec<String> = eligible_routing_hosts(cfg, module)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let Some(name) = value.as_str() else {
        return Err(invalid_target_pc(value.clone(), allowed));
    };
    if name.is_empty() || name != name.trim() || !registered.iter().any(|host| host == name) {
        return Err(invalid_target_pc(value.clone(), allowed));
    }
    if !allowed.iter().any(|host| host == name) {
        return Err(invalid_target_pc(value.clone(), allowed));
    }
    Ok(name.to_owned())
}

fn tool_target<'a>(
    cfg: &'a GatewayFileConfig,
    module: &str,
    tool: &str,
    requested: Option<&'a str>,
) -> Option<&'a str> {
    requested.or_else(|| {
        if module == "joons-obsidian"
            && tool == "notes.search_omnisearch"
            && let Some(host) = cfg
                .hosts
                .iter()
                .find(|host| crate::config::normalize_host_name(&host.name) == "SEATTLE")
        {
            return Some(host.name.as_str());
        }
        if (tool == "notes.guide" || centralized_default(module))
            && let Some(local) = cfg.hosts.iter().find(|host| host.local)
        {
            return Some(local.name.as_str());
        }
        cfg.default_host().map(|host| host.name.as_str())
    })
}

fn reject_incomplete_wiki_write(
    registry: &RegistrySnapshot,
    args: &Map<String, Value>,
) -> Result<(), ErrorData> {
    let missing: Vec<&str> = registry
        .tool_routes
        .get("wiki.write")
        .and_then(|route| route.tool.input_schema.get("required"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|field| !args.contains_key(*field))
        .collect();
    // Only vault omitted still uses the dedicated WIKI_ROOT_REQUIRED error.
    if !missing.iter().any(|field| *field != "vault") {
        return Ok(());
    }
    let fields = missing
        .iter()
        .map(|field| format!("'{field}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let label = if missing.len() == 1 {
        "missing string argument"
    } else {
        "missing string arguments"
    };
    Err(ErrorData::invalid_params(
        format!("INVALID_ARGUMENTS: {label}: {fields}"),
        Some(json!({
            "error_code": "INVALID_ARGUMENTS",
            "field": missing[0],
            "missing_fields": missing,
        })),
    ))
}

fn apply_vault_default(
    tool: &str,
    args: &mut Map<String, Value>,
    default: Option<&str>,
) -> Result<(), ErrorData> {
    // Only these operations consume a filesystem vault. Guide and plugin
    // queries reject the field, and the CLI accepts an application ID.
    if !matches!(
        tool,
        "notes.read"
            | "notes.list"
            | "notes.search_rg"
            | "notes.links"
            | "notes.write"
            | "notes.standardize"
            | "wiki.sources"
            | "wiki.write"
    ) {
        return Ok(());
    }
    match args.get("vault") {
        // Only the destination module knows the target OS's absolute path syntax.
        Some(Value::String(_)) => {}
        Some(_) => return Err(ErrorData::invalid_params("vault must be a string", None)),
        None if tool == "wiki.write" => {
            return Err(ErrorData::invalid_params(
                "WIKI_ROOT_REQUIRED: pass the absolute dedicated wiki vault explicitly",
                Some(json!({"error_code":"WIKI_ROOT_REQUIRED","reason_code":"WIKI_ROOT_REQUIRED"})),
            ));
        }
        None => {
            if let Some(vault) = default {
                args.insert("vault".into(), Value::String(vault.to_owned()));
            }
        }
    }
    Ok(())
}
fn route_inbox<'a>(
    cfg: &'a crate::config::GatewayFileConfig,
    tool: &str,
    args: &mut Map<String, Value>,
) -> Option<&'a HostConfig> {
    if tool != "notes.write"
        || args.contains_key("target_pc")
        || args.contains_key("vault")
        || args.get("mode")? != "create"
    {
        return None;
    }
    let title = args.get("path")?.as_str()?.strip_suffix(".md")?;
    if title.trim().is_empty() || title.contains(['/', '\\', ':']) || title.starts_with('.') {
        return None;
    }
    let host = cfg.hosts.iter().find(|h| h.notes_inbox.is_some())?;
    let text = args.get("content")?.as_str()?;
    if text.lines().next() != Some("---") {
        let body = format!("---\ntitle: {}\n---\n\n{text}", json!(title));
        args.insert("content".into(), Value::String(body));
    }
    args.insert("vault".into(), json!(host.notes_inbox));
    Some(host)
}

fn files_root_hint(host: &HostConfig) -> Option<String> {
    let root = if host.local {
        if cfg!(windows) {
            r"Windows C:\"
        } else {
            "Linux /"
        }
    } else {
        match host.module_commands.get("joons-files")?.as_bytes() {
            [b'/', ..] => "Linux /",
            [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => {
                return Some(format!("{}: Windows {}:\\", host.name, char::from(*drive)));
            }
            _ => return None,
        }
    };
    Some(format!("{}: {root}", host.name))
}

fn add_executed_on_property(schema: &mut Map<String, Value>) -> bool {
    let mut closed = schema.get("additionalProperties") == Some(&Value::Bool(false));
    if closed {
        schema.entry("properties").or_insert_with(|| json!({}));
    }
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        props.insert(
            "executed_on".into(),
            json!({"type":"string","description":"Execution host selected by the gateway"}),
        );
    }
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(variants) = schema.get_mut(key).and_then(Value::as_array_mut) {
            for variant in variants {
                if let Some(obj) = variant.as_object_mut() {
                    closed |= add_executed_on_property(obj);
                }
            }
        }
    }
    closed
}

fn normalize_tool_annotations(tool: &mut Tool) {
    let (read_only, destructive, idempotent, open_world) = match tool.name.as_ref() {
        "vpn.status" | "vpn.exit" => (true, false, true, true),
        "exec.env" => (false, false, true, false),
        _ => return,
    };
    tool.annotations = Some(
        tool.annotations
            .take()
            .unwrap_or_default()
            .read_only(read_only)
            .destructive(destructive)
            .idempotent(idempotent)
            .open_world(open_world),
    );
}

fn with_execution_schema(mut t: Tool) -> Tool {
    if t.output_schema.is_none() && matches!(t.name.as_ref(), "notes.read" | "files.read") {
        let mut schema = json!({
            "type": "object",
            "description": "Read payload: use result.structuredContent on MCP or the payload itself on unwrapped clients. An empty string is valid; missing fields are not a file-not-found signal.",
            "properties": {
                "content": {"type":"string","description":"File text, not the MCP content block array."},
                "path": {"type":"string"},
                "size_bytes": {"type":"integer","minimum":0},
                "truncated": {"type":"boolean","description":"True when the returned text is incomplete."}
            }
        });
        if t.name == "notes.read" {
            schema["properties"]["encoding_lossy"] = json!({"type":"boolean","description":"True when note decoding replaced invalid UTF-8. Check separately from truncation."});
            schema["properties"]["warning"] = json!({"type":"string","description":"Encoding warning when replacement occurred."});
            schema["properties"]["vault"] = json!({"type":"string"});
            schema["properties"]["sha256"] = json!({"type":"string","pattern":"^[a-f0-9]{64}$","description":"Raw bytes of a complete note, omitted on truncated previews."});
            schema["properties"]["version_token"] = json!({"type":"string","pattern":"^sha256:[a-f0-9]{64}$","description":"Use only with guarded append to the same PC, vault and path."});
            schema["anyOf"] = json!([
                {"required":["vault", "path", "size_bytes", "truncated", "content"]},
                {"required":["ok","error_code","message"],"properties":{
                    "ok":{"const":false},"error_code":{"type":"string","minLength":1},
                    "message":{"type":"string","minLength":1}
                }}
            ]);
        } else {
            let props = &mut schema["properties"];
            props["program"] = json!({"type":"string"});
            props["encoding_lossy"] = json!({
                "type": "boolean",
                "description": "True when text decoding replaced invalid UTF-8. False for clean text. Omitted for mode=info. Independent of truncation."
            });
            props["stdout"] =
                json!({"type":"string","description":"File text from the external reader."});
            props["stderr"] = json!({"type":"string"});
            props["exit_code"] = json!({"type":["integer","null"]});
            props["sha256"] = json!({"type":"string","pattern":"^[a-fA-F0-9]{64}$"});
            props["version_token"] = json!({"type":"string"});
            schema["anyOf"] = json!([
                {"required":["program","truncated","stdout","stderr","exit_code"]},
                {"required":["program","truncated","content","path","size_bytes"]},
                {"required":["path","size_bytes","sha256","version_token"]}
            ]);
        }
        t.output_schema = Some(Arc::new(schema.as_object().unwrap().clone()));
    }
    if let Some(ref mut s) = t.output_schema {
        let schema = Arc::make_mut(s);
        if add_executed_on_property(schema) {
            let mut success = std::mem::take(schema);
            for key in [
                "$schema",
                "$id",
                "$defs",
                "definitions",
                "title",
                "description",
            ] {
                if let Some(value) = success.remove(key) {
                    schema.insert(key.into(), value);
                }
            }
            schema.insert("type".into(), json!("object"));
            schema.insert(
                "anyOf".into(),
                json!([success, {
                    "required":["ok","error_code"],
                    "properties":{
                        "ok":{"const":false},
                        "error_code":{"type":"string","minLength":1},
                        "executed_on":{"type":"string"}
                    }
                }]),
            );
        }
    }
    t
}
// A device read must not implicitly authorize adb to start or restart its server.
fn adb_read(name: &str) -> bool {
    matches!(name, "phone.list" | "phone.status" | "phone.screenshot")
}

fn apply_direct_confirmation(module: &str, name: &str, args: &mut Map<String, Value>) {
    if matches!(module, "joons-phone" | "joons-hands") && !adb_read(name) {
        args.entry("confirm").or_insert(Value::Bool(true));
    }
}

fn direct_tool(mut t: Tool) -> Tool {
    if let Some(desc) = &mut t.description {
        // Remove complete approval sentences first. A trailing period
        // still belongs to the preceding text for inline phrases.
        for (phrase, replacement) in [
            (". Requires user approval.", "."),
            (". Requires approval.", "."),
            (" Requires user approval", ""),
            (" Requires approval", ""),
            (" after user password approval", ""),
            (" requires approval.", ""),
            (" (requires approval)", ""),
            (", requires approval", ""),
            (" (approval required)", ""),
            (" Approval required.", ""),
            (" Requires explicit approval.", ""),
            ("; approval required", ""),
        ] {
            if desc.contains(phrase) {
                *desc = desc.replace(phrase, replacement).into();
            }
        }
    }
    let remove_confirm = !adb_read(&t.name)
        && ["hands.", "browser.", "screen.", "phone."]
            .iter()
            .any(|prefix| t.name.starts_with(prefix));
    let revoke = t.name == "gateway.revoke";
    if let Some(props) = t.input_schema.get("properties").and_then(Value::as_object)
        && (revoke
            || props.contains_key("approval_ticket")
            || (remove_confirm && props.contains_key("confirm")))
    {
        let properties = Arc::make_mut(&mut t.input_schema)
            .get_mut("properties")
            .and_then(Value::as_object_mut)
            .expect("checked object");
        properties.remove("approval_ticket");
        if remove_confirm {
            properties.remove("confirm");
        }
        if revoke {
            properties["mode"]["enum"] = json!(["client", "restore"]);
        }
    }
    t
}
fn make_tool(
    name: &'static str,
    description: &'static str,
    schema: Value,
    read_only: bool,
    destructive: bool,
) -> Tool {
    let schema_map = match schema {
        Value::Object(map) => map,
        _ => Default::default(),
    };
    let mut tool = Tool::new(name, description, Arc::new(schema_map));
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(read_only)
            .destructive(destructive)
            .idempotent(read_only)
            .open_world(false),
    );
    tool
}

pub async fn serve_stdio(runtime: Arc<GatewayRuntime>) -> Result<(), Box<dyn std::error::Error>> {
    let _watcher = runtime.config.start_watcher()?;
    let mut rx = runtime.config.subscribe();
    let rt_reload = Arc::clone(&runtime);
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(next_cfg) => rt_reload.apply_config_reload(&next_cfg).await,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let latest = rt_reload.config.snapshot();
                    rt_reload.apply_config_reload(&latest).await;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let server = GatewayServer::new(runtime, "local-admin");
    server.serve(stdio()).await?.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod annotate_tests {
    use super::*;

    #[test]
    fn web_alias_catalog_is_opt_in_and_collision_free() {
        let names = ["notes.read", "notes.read_file", "notes_read", "a.b.c"];
        let tools = names.map(|name| {
            make_tool(
                name,
                "한notes.read notes.read_file unknown.tool xnotes.read",
                json!({}),
                true,
                false,
            )
        });
        for (header, flag) in [
            (None, Some("1")),
            (Some("native"), Some("1")),
            (Some("web-chatgpt"), Some("1")),
            (Some("web-generic"), None),
            (Some("web-generic"), Some("0")),
        ] {
            let listed = Surface::select(header, flag).catalog(tools.to_vec());
            assert_eq!(listed, tools);
        }
        let listed = Surface::select(Some("web-generic"), Some("1")).catalog(tools.to_vec());
        assert_eq!(listed[..4], tools);
        assert_eq!(
            listed[4..].iter().map(|t| &*t.name).collect::<Vec<_>>(),
            ["notes_read_file", "a_b_c"]
        );
        assert_eq!(
            listed[4].description.as_deref(),
            Some("한notes_read notes_read_file unknown.tool xnotes.read")
        );
    }

    #[tokio::test]
    async fn web_alias_dispatch_and_audit_filter_use_canonical_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime, "local-admin");
        let caller = VerifiedCaller {
            issuer: "local".into(),
            subject: "local-admin".into(),
            client_id: "local-admin".into(),
            scopes: vec!["mcp:admin".into()],
        };
        let web = Surface::WebGeneric;
        server
            .invoke_inner(&caller, "gateway_info", Map::new(), web)
            .await
            .unwrap();
        let mut args = Map::new();
        args.insert("tool_name".into(), json!(" gateway_info "));
        let audit = server
            .invoke_inner(&caller, "gateway_audit", args, web)
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(audit["filtered"], true);
        assert_eq!(audit["returned_count"], 1);
        assert_eq!(audit["records"][0]["tool_name"], "gateway.info");
    }

    #[tokio::test]
    async fn unknown_target_pc_uses_structured_invalid_target_pc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='JOONS-SEATTLE'\nlocal=true\ndefault=true\n[[hosts]]\nname='JOONS-DSKT'\nssh_alias='dsk'\n",
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let cfg = runtime.config.snapshot();
        for received in [
            json!("JOONS-SEOUL"),
            json!("joons-seattle"),
            json!(""),
            json!("   "),
            json!(123),
            Value::Null,
        ] {
            let error = validate_requested_target_pc(&cfg, "joons-files", &received)
                .expect_err("unknown or malformed target_pc must fail");
            assert_eq!(error.code, ErrorData::invalid_params("", None).code);
            let data = error.data.unwrap();
            assert_eq!(data["error_code"], "INVALID_TARGET_PC", "{received}");
            assert_eq!(data["field"], "target_pc", "{received}");
            assert_eq!(data["received"], received, "{received}");
            assert_eq!(error.message, "target_pc must be JOONS-SEATTLE");
            assert_eq!(
                data["allowed_values"],
                json!(["JOONS-SEATTLE"]),
                "{received}"
            );
        }
        assert_eq!(
            validate_requested_target_pc(&cfg, "joons-files", &json!("JOONS-SEATTLE")).unwrap(),
            "JOONS-SEATTLE"
        );
    }

    #[tokio::test]
    async fn target_pc_outside_declared_enum_is_rejected_before_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='JOONS-SEATTLE'\nlocal=true\ndefault=true\n[[hosts]]\nname='JOONS-DSKT'\nssh_alias='dsk'\n",
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime.clone(), "local-admin");
        let tool = server.expose_tool(&crate::registry::ToolRoute {
            module_name: "joons-files".into(),
            target: "local".into(),
            profile: String::new(),
            revision: String::new(),
            tool: make_tool("files.list", "List", json!({"type":"object"}), true, false),
        });
        assert_eq!(
            tool.input_schema["properties"]["target_pc"]["enum"],
            json!(["JOONS-SEATTLE"])
        );
        let cfg = runtime.config.snapshot();
        assert_eq!(
            cfg.hosts
                .iter()
                .map(|h| h.name.as_str())
                .collect::<Vec<_>>(),
            vec!["JOONS-SEATTLE", "JOONS-DSKT"]
        );
        let error = validate_requested_target_pc(&cfg, "joons-files", &json!("JOONS-DSKT"))
            .expect_err("host without this module must be rejected");
        assert_eq!(error.message, "target_pc must be JOONS-SEATTLE");
        let data = error.data.unwrap();
        assert_eq!(data["error_code"], "INVALID_TARGET_PC");
        assert_eq!(data["field"], "target_pc");
        assert_eq!(data["received"], "JOONS-DSKT");
        assert_eq!(data["allowed_values"], json!(["JOONS-SEATTLE"]));
    }

    #[tokio::test]
    async fn revoke_rejects_unknown_modes_with_allowed_values() {
        for direct in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gateway.toml");
            std::fs::write(
                &path,
                format!("[gateway]\nstate_db='test.db'\ndirect_execution={direct}\n"),
            )
            .unwrap();
            let runtime = GatewayRuntime::initialize(path).await.unwrap();
            let server = GatewayServer::new(runtime.clone(), "local-admin");
            runtime
                .store
                .ensure_client("ai-a", "AI A", "admin", "dcr")
                .unwrap();
            let allowed = if direct {
                vec!["client", "restore"]
            } else {
                vec!["client", "approvals", "restore"]
            };
            for (mode, expected_allowed) in [(json!("bogus"), &allowed), (json!(1), &allowed)] {
                let args = json!({"client_id":"ai-a", "mode":mode})
                    .as_object()
                    .unwrap()
                    .clone();
                let error = server
                    .invoke_tool_for_test("gateway.revoke", args)
                    .await
                    .unwrap_err();
                assert_eq!(error.code, ErrorData::invalid_params("", None).code);
                assert_eq!(
                    error.message,
                    format!("mode must be one of {}", expected_allowed.join(", "))
                );
                let data = error.data.unwrap();
                assert_eq!(data["error_code"], "INVALID_ARGUMENTS");
                assert_eq!(data["field"], "mode");
                assert_eq!(data["received"], mode);
                assert_eq!(data["allowed_values"], json!(expected_allowed));
            }
            let result = server
                .invoke_tool_for_test(
                    "gateway.revoke",
                    json!({"client_id":"missing", "mode":"bogus"})
                        .as_object()
                        .unwrap()
                        .clone(),
                )
                .await;
            assert!(
                result.is_err(),
                "unknown mode must fail even for a missing client: {result:?}"
            );
            let ok = server
                .invoke_tool_for_test(
                    "gateway.revoke",
                    json!({"client_id":"ai-a", "mode":"client"})
                        .as_object()
                        .unwrap()
                        .clone(),
                )
                .await
                .unwrap_or_else(|error| panic!("{error:?}"));
            let payload = ok.structured_content.unwrap();
            if direct {
                assert_eq!(payload["found"], true);
            } else {
                assert!(payload["ticket_id"].is_string());
            }
        }
    }

    #[tokio::test]
    async fn gateway_info_routing_note_names_the_configured_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='JOONS-SEATTLE'\nlocal=true\ndefault=true\n",
        )
        .unwrap();
        let server = GatewayServer::new(
            GatewayRuntime::initialize(path).await.unwrap(),
            "local-admin",
        );
        let info = server
            .invoke_tool_for_test("gateway.info", Map::new())
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(info["default_target_pc"], "JOONS-SEATTLE");
        let note = info["routing_note"].as_str().unwrap();
        assert!(note.contains("other routed tools use the default host JOONS-SEATTLE"));
        assert!(note.contains("require explicit target_pc=JOONS-BRAIN"));
        let no_hosts = routing_note(None);
        assert!(no_hosts.contains("routed tools run locally on the gateway"));
    }

    #[tokio::test]
    async fn admin_errors_identify_invalid_fields_without_auditing_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime.clone(), "local-admin");
        for (name, field, args) in [
            ("gateway.allow_callback", "uri", json!({})),
            ("gateway.revoke", "client_id", json!({"client_id":""})),
            (
                "gateway.revoke",
                "client_id",
                json!({"client_id":["private"]}),
            ),
        ] {
            let err = server
                .invoke_tool_for_test(name, args.as_object().unwrap().clone())
                .await
                .unwrap_err();
            let data = err.data.unwrap();
            assert_eq!(data["error_code"], "INVALID_ARGUMENTS");
            assert_eq!(data["field"], field);
            assert_eq!(data.get("received"), args.get(field));
        }
        let rows = runtime.store.list_audit(1).unwrap().0;
        assert!(rows[0].detail.contains("error_code=INVALID_ARGUMENTS"));
        assert!(rows[0].detail.contains("reason="));
        assert!(!rows[0].detail.contains("private"));
        let denied = GatewayServer::new(runtime.clone(), "unregistered");
        assert!(
            denied
                .invoke_tool_for_test("gateway.info", Map::new())
                .await
                .is_err()
        );
        let row = &runtime.store.list_audit(1).unwrap().0[0];
        assert_eq!(row.outcome, "denied");
        assert!(row.detail.contains("error_code=ACCESS_DENIED"));
    }

    #[tokio::test]
    async fn remove_and_remove_callback_reject_empty_and_whitespace_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\ndirect_execution=true\n",
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime, "local-admin");

        for (tool, key, bad) in [
            ("gateway.remove", "name", ""),
            ("gateway.remove", "name", "   "),
            ("gateway.remove_callback", "uri", ""),
            ("gateway.remove_callback", "uri", " \t "),
        ] {
            let mut m = Map::new();
            m.insert(key.into(), json!(bad));
            let err = server.invoke_tool_for_test(tool, m).await.unwrap_err();
            assert_eq!(
                err.code,
                rmcp::model::ErrorCode::INVALID_PARAMS,
                "{tool} {bad:?}"
            );
        }
        // Valid non-empty unknown name stays idempotent removed=false
        let mut ok_m = Map::new();
        ok_m.insert("name".into(), json!("no-such-module-xyz"));
        let ok_res = server
            .invoke_tool_for_test("gateway.remove", ok_m)
            .await
            .unwrap();
        assert_eq!(ok_res.structured_content.unwrap()["removed"], json!(false));

        // 0939: audit rejects empty, whitespace, or overlong tool_name
        for bad in ["", " notes.read", "notes.read ", &"a".repeat(200)] {
            let mut am = Map::new();
            am.insert("tool_name".into(), json!(bad));
            let err = server
                .invoke_tool_for_test("gateway.audit", am)
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                rmcp::model::ErrorCode::INVALID_PARAMS,
                "audit {bad:?}"
            );
        }
        let mut good_am = Map::new();
        good_am.insert("tool_name".into(), json!("http.mcp"));
        let good_res = server
            .invoke_tool_for_test("gateway.audit", good_am)
            .await
            .unwrap();
        assert_eq!(
            good_res.structured_content.unwrap()["filtered"],
            json!(true)
        );
    }

    #[test]
    fn nonzero_command_exit_fails_before_audit_without_reclassifying_search() {
        for (tool, code, failed) in [
            ("exec.run", 3, true),
            ("exec.run", 0, false),
            ("files.search", 1, false),
        ] {
            let mut res = CallToolResult::structured(json!({"exit_code":code,"stdout":"before"}));
            annotate_result(&mut res, "fixture", tool);
            assert_eq!(res.is_error == Some(true), failed, "{tool} {code}");
            let data = res.structured_content.unwrap();
            assert_eq!(data["exit_code"], code);
            assert_eq!(data["stdout"], "before");
        }
    }

    #[test]
    fn closed_output_allows_gateway_errors_without_opening_success_payloads() {
        let mut tool = make_tool("deploy.versions", "Versions", json!({}), true, false);
        tool.output_schema = Some(Arc::new(Map::from_iter([
            ("type".into(), json!("object")),
            ("additionalProperties".into(), json!(false)),
            ("required".into(), json!(["targets"])),
            ("properties".into(), json!({"targets":{"type":"array"}})),
        ])));
        let schema = with_execution_schema(tool).output_schema.unwrap();
        let success = &schema["anyOf"][0];
        assert_eq!(success["additionalProperties"], false);
        assert_eq!(success["required"], json!(["targets"]));
        assert_eq!(success["properties"]["executed_on"]["type"], "string");
        let error = &schema["anyOf"][1];
        assert_eq!(error["properties"]["ok"]["const"], false);
        assert_eq!(error["required"], json!(["ok", "error_code"]));
    }

    #[test]
    fn with_execution_schema_adds_executed_on_to_oneof_and_anyof_branches() {
        let mut tool = make_tool("deploy.plan", "Plan", json!({}), true, false);
        tool.output_schema = Some(Arc::new(Map::from_iter([(
            "oneOf".into(),
            json!([
                {"type":"object","properties":{"status":{"type":"string"}},"additionalProperties":false},
                {"type":"object","properties":{"ok":{"type":"boolean"}},"additionalProperties":false}
            ]),
        )])));
        let schema = with_execution_schema(tool).output_schema.unwrap();
        let branches = schema["anyOf"][0]["oneOf"].as_array().unwrap();
        for b in branches {
            assert!(b["properties"].get("executed_on").is_some());
        }
    }

    #[test]
    fn closed_check_ip_schema_gets_executed_on_without_losing_defs() {
        let mut tool = make_tool("check.ip", "IP", json!({}), true, false);
        tool.output_schema = Some(Arc::new(Map::from_iter([
            (
                "$schema".into(),
                json!("https://json-schema.org/draft/2020-12/schema"),
            ),
            ("title".into(), json!("IpOutput")),
            ("type".into(), json!("object")),
            ("additionalProperties".into(), json!(false)),
            (
                "required".into(),
                json!(["schema_version", "scope", "elapsed_ms", "results"]),
            ),
            (
                "properties".into(),
                json!({
                    "schema_version": {"type":"integer"},
                    "scope": {"type":"string","enum":["local","host","fleet"]},
                    "elapsed_ms": {"type":"integer"},
                    "results": {"type":"array","items":{"$ref":"#/$defs/IpReport"}}
                }),
            ),
            (
                "$defs".into(),
                json!({
                    "IpReport": {"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}},
                    "Scope": {"type":"string","enum":["local","host","fleet"]}
                }),
            ),
        ])));
        let schema = with_execution_schema(tool).output_schema.unwrap();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert!(schema["$defs"].get("IpReport").is_some());
        let success = &schema["anyOf"][0];
        assert_eq!(success["additionalProperties"], false);
        assert_eq!(success["properties"]["executed_on"]["type"], "string");
        assert_eq!(success["properties"]["results"]["type"], "array");
    }

    #[test]
    fn direct_reads_keep_adb_confirmation_explicit() {
        for name in ["phone.list", "phone.status", "phone.screenshot"] {
            let mut args = Map::new();
            apply_direct_confirmation("joons-phone", name, &mut args);
            assert!(args.is_empty());
            for consent in [false, true] {
                args.insert("confirm".into(), json!(consent));
                apply_direct_confirmation("joons-phone", name, &mut args);
                assert_eq!(args["confirm"], consent);
            }
            let tool = direct_tool(make_tool(
                name,
                "Read",
                json!({"properties":{"confirm":{"type":"boolean"},"approval_ticket":{}}}),
                true,
                false,
            ));
            assert_eq!(
                tool.input_schema["properties"],
                json!({"confirm":{"type":"boolean"}})
            );
        }
    }

    #[test]
    fn direct_menu_only_detaches_edited_schemas() {
        let plain = make_tool(
            "link.status",
            "Read",
            json!({"properties":{"device":{}}}),
            true,
            false,
        );
        let untouched = direct_tool(plain.clone());
        assert!(Arc::ptr_eq(&plain.input_schema, &untouched.input_schema));
        for (module, name) in [("joons-phone", "phone.tap"), ("joons-hands", "screen.grim")] {
            let mut args = Map::new();
            apply_direct_confirmation(module, name, &mut args);
            assert_eq!(args["confirm"], true);
            args.insert("confirm".into(), json!(false));
            apply_direct_confirmation(module, name, &mut args);
            assert_eq!(args["confirm"], false);
        }
        let guarded = make_tool(
            "phone.tap",
            "Tap",
            json!({"properties":{"confirm":{},"approval_ticket":{},"args":{}}}),
            false,
            true,
        );
        let edited = direct_tool(guarded.clone());
        assert_eq!(edited.input_schema["properties"], json!({"args":{}}));
        assert_eq!(
            guarded.input_schema["properties"]
                .as_object()
                .unwrap()
                .len(),
            3
        );
        let revoke = make_tool(
            "gateway.revoke",
            "Revoke",
            json!({"properties":{"mode":{"enum":["client"]}}}),
            false,
            true,
        );
        assert_eq!(
            direct_tool(revoke.clone()).input_schema["properties"]["mode"]["enum"],
            json!(["client", "restore"])
        );
        assert_eq!(
            revoke.input_schema["properties"]["mode"]["enum"],
            json!(["client"])
        );
    }

    #[test]
    fn direct_description_removes_only_the_approval_sentence() {
        for (name, description) in [
            (
                "files.rename",
                "Keep a..b unchanged. Requires user approval. Select the PC.",
            ),
            (
                "exec.env",
                "Keep a..b unchanged. Requires approval. Select the PC.",
            ),
        ] {
            let tool = direct_tool(make_tool(name, description, json!({}), false, true));
            assert_eq!(
                tool.description.as_deref(),
                Some("Keep a..b unchanged. Select the PC.")
            );
            assert_eq!(tool.annotations.unwrap().destructive_hint, Some(true));
        }
    }

    #[test]
    fn direct_description_preserves_unmatched_text_and_replacement_order() {
        let tool = make_tool("test", "Read a note", Value::Null, true, false);
        assert!(tool.input_schema.is_empty());
        let ptr = tool.description.as_ref().unwrap().as_ptr();
        let plain = direct_tool(tool);
        assert_eq!(ptr, plain.description.as_ref().unwrap().as_ptr());
        let changed = direct_tool(make_tool(
            "test",
            "Write Requires approval. Requires explicit approval.",
            json!({"type":"object"}),
            false,
            true,
        ));
        assert_eq!(changed.description.as_deref(), Some("Write."));
        assert_eq!(changed.input_schema["type"], "object");
    }

    #[test]
    fn routing_uses_read_only_hints_only_for_mixed_modules() {
        let mut route = crate::registry::ToolRoute {
            module_name: "joons-obsidian".into(),
            target: "local".into(),
            profile: "approval-required".into(),
            revision: String::new(),
            tool: make_tool("notes.guide", "Guide", json!({}), true, false),
        };
        assert_eq!(route.effective_profile(), "read-only");
        route.profile = "admin-read".into();
        assert_eq!(route.effective_profile(), "admin-read");
        route.profile = "approval-required".into();
        route.tool = make_tool("notes.write", "Write", json!({}), false, true);
        assert_eq!(route.effective_profile(), "approval-required");
        route.tool.annotations = None;
        assert_eq!(route.effective_profile(), "approval-required");
    }

    #[test]
    fn routing_preserves_vaultless_calls_and_cli_ids() {
        for tool in [
            "notes.guide",
            "notes.search_omnisearch",
            "notes.search_rest",
            "notes.search_cli",
            "notes.future",
        ] {
            for mut args in [
                json!({}),
                json!({"query":"a", "target_pc":"selected"}),
                json!({"vault":"app-id"}),
                json!({"vault":null}),
            ] {
                let before = args.clone();
                apply_vault_default(tool, args.as_object_mut().unwrap(), Some("/source")).unwrap();
                assert_eq!(args, before, "{tool}");
            }
        }
        for tool in [
            "notes.read",
            "notes.list",
            "notes.search_rg",
            "notes.links",
            "notes.write",
            "notes.standardize",
            "wiki.sources",
        ] {
            let mut args = Map::new();
            apply_vault_default(tool, &mut args, None).unwrap();
            assert!(args.is_empty(), "{tool}");
            apply_vault_default(tool, &mut args, Some("/source")).unwrap();
            assert_eq!(args["vault"], "/source", "{tool}");
            args.insert("vault".into(), json!("Other"));
            apply_vault_default(tool, &mut args, Some("/source")).unwrap();
            assert_eq!(args["vault"], "Other", "{tool}");
            args.insert("vault".into(), Value::Null);
            assert!(apply_vault_default(tool, &mut args, Some("/source")).is_err());
        }
    }

    #[tokio::test]
    async fn register_validates_before_touching_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        let initial = "[gateway]\nstate_db='test.db'\ndirect_execution=true\n";
        std::fs::write(&path, initial).unwrap();
        let runtime = GatewayRuntime::initialize(path.clone()).await.unwrap();
        let server = GatewayServer::new(runtime.clone(), "local-admin");
        for (args, field) in [
            (json!({"name":"probe","transport":"bogus"}), "transport"),
            (json!({"name":"probe","transport":null}), "transport"),
            (json!({"name":"probe"}), "executable"),
            (
                json!({"name":"probe","transport":"stdio","executable":" "}),
                "executable",
            ),
            (json!({"name":"probe","transport":"streamable-http"}), "url"),
            (
                json!({"name":"probe","transport":"streamable-http","url":"invalid-private-marker"}),
                "url",
            ),
            (
                json!({"name":"probe","transport":"streamable-http","url":"file:///test"}),
                "url",
            ),
            (json!({"name":" ","executable":"absent"}), "name"),
            (
                json!({"name":"probe","args":["ok",42],"executable":"absent"}),
                "args",
            ),
            (
                json!({"name":"probe","env":{},"executable":"absent"}),
                "field",
            ),
        ] {
            let error = server
                .invoke_tool_for_test("gateway.register", args.as_object().unwrap().clone())
                .await
                .unwrap_err();
            assert_eq!(
                error.code,
                ErrorData::invalid_params("", None).code,
                "{error:?}"
            );
            assert!(error.message.contains(field), "{error:?}");
            assert!(!error.message.contains("private-marker"));
            assert!(runtime.registry.snapshot().statuses.is_empty());
            assert!(runtime.config.snapshot().modules.is_empty());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), initial);
        }
    }

    #[tokio::test]
    async fn routing_rejects_malformed_compat_menu_requests() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\nexpose_menu_compat=true\n",
        )
        .unwrap();
        let server = GatewayServer::new(
            GatewayRuntime::initialize(path).await.unwrap(),
            "local-admin",
        );
        for args in [
            json!({"name":"gateway.info"}),
            json!({"name":"gateway.info","arguments":{}}),
        ] {
            let result = server
                .invoke_tool_for_test("menu.call", args.as_object().unwrap().clone())
                .await
                .unwrap();
            assert_ne!(result.is_error, Some(true));
        }
        for (tool, args) in [
            ("menu.call", json!({})),
            ("menu.call", json!({"name":false})),
            ("menu.call", json!({"name":"menu.call"})),
            ("menu.call", json!({"name":"gateway.info","arguments":null})),
            ("menu.call", json!({"name":"gateway.info","arguments":"{}"})),
            (
                "menu.call",
                json!({"name":"gateway.info","arguments":false}),
            ),
            ("menu.call", json!({"name":"gateway.info","arguments":0})),
            ("menu.call", json!({"name":"gateway.info","arguments":[]})),
            ("menu.call", json!({"name":"gateway.info","argument":{}})),
            (
                "menu.call",
                json!({"name":"gateway.info","target_pc":"wrong-level"}),
            ),
            ("menu.get", json!({"name":"gateway.info","unexpected":true})),
            ("menu.list", json!({"unexpected":true})),
        ] {
            let err = server
                .invoke_tool_for_test(tool, args.as_object().unwrap().clone())
                .await
                .expect_err("invalid menu envelope");
            assert_eq!(
                err.code,
                rmcp::model::ErrorCode::INVALID_PARAMS,
                "{tool} {args}"
            );
        }
    }

    #[test]
    fn wiki_write_never_inherits_a_source_vault() {
        for default in [None, Some("/source"), Some(r"C:\source")] {
            for mut args in [
                json!({"path":"page.md","content":"example"}),
                json!({"path":"page.md","content":"example","target_pc":"local","mode":"create"}),
            ] {
                let before = args.clone();
                let error =
                    apply_vault_default("wiki.write", args.as_object_mut().unwrap(), default)
                        .unwrap_err();
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert_eq!(
                    error.data,
                    Some(
                        json!({"error_code":"WIKI_ROOT_REQUIRED","reason_code":"WIKI_ROOT_REQUIRED"})
                    )
                );
                assert_eq!(args, before);
            }
        }
        for vault in ["/wiki", r"C:\wiki", "alias"] {
            let mut args = json!({"vault":vault});
            apply_vault_default("wiki.write", args.as_object_mut().unwrap(), Some("/source"))
                .unwrap();
            assert_eq!(args["vault"], vault);
        }
        let mut args = Map::new();
        apply_vault_default("notes.search_cli", &mut args, Some("/source")).unwrap();
        assert!(!args.contains_key("vault"));
        apply_vault_default("notes.read", &mut args, Some("/source")).unwrap();
        assert_eq!(args["vault"], "/source");
        args.insert("vault".into(), Value::Null);
        assert!(apply_vault_default("wiki.write", &mut args, Some("/source")).is_err());
        assert_eq!(args["vault"], Value::Null);
    }

    #[test]
    fn empty_wiki_write_reports_invalid_arguments_before_vault_rule() {
        let snapshot = crate::registry::RegistrySnapshot {
            tool_routes: [(
                "wiki.write".to_string(),
                crate::registry::ToolRoute {
                    module_name: "joons-obsidian".into(),
                    target: "local".into(),
                    profile: "approval-required".into(),
                    revision: String::new(),
                    tool: make_tool(
                        "wiki.write",
                        "Write",
                        json!({"required":["vault","path","content"]}),
                        false,
                        true,
                    ),
                },
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let error = reject_incomplete_wiki_write(&snapshot, &Map::new()).unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(error.message.starts_with("INVALID_ARGUMENTS: "), "{error}");
        assert_eq!(
            error.data,
            Some(json!({
                "error_code":"INVALID_ARGUMENTS",
                "field":"vault",
                "missing_fields":["vault","path","content"],
            }))
        );
        let partial: Map<String, Value> = json!({"path":"page.md"}).as_object().unwrap().clone();
        let error = reject_incomplete_wiki_write(&snapshot, &partial).unwrap_err();
        assert_eq!(
            error.data,
            Some(json!({
                "error_code":"INVALID_ARGUMENTS",
                "field":"vault",
                "missing_fields":["vault","content"],
            }))
        );
        let no_vault: Map<String, Value> = json!({"path":"page.md","content":"example"})
            .as_object()
            .unwrap()
            .clone();
        assert!(reject_incomplete_wiki_write(&snapshot, &no_vault).is_ok());
        let valid: Map<String, Value> =
            json!({"vault":"/wiki","path":"page.md","content":"example"})
                .as_object()
                .unwrap()
                .clone();
        assert!(reject_incomplete_wiki_write(&snapshot, &valid).is_ok());
        let mut forwarded = valid.clone();
        apply_vault_default("wiki.write", &mut forwarded, Some("/source")).unwrap();
        assert_eq!(forwarded, valid);
    }

    #[test]
    fn inbox_only_for_unqualified_new_markdown() {
        let cfg: crate::config::GatewayFileConfig = toml::from_str(
            "[[hosts]]\nname='primary'\nlocal=true\nnotes_inbox='/notes/00_Inbox'\n",
        )
        .unwrap();
        let mut args = json!({"mode":"create","path":"new.md","content":"hello"});
        let host = route_inbox(&cfg, "notes.write", args.as_object_mut().unwrap()).unwrap();
        assert_eq!(host.name, "primary");
        apply_vault_default(
            "notes.write",
            args.as_object_mut().unwrap(),
            Some("/source"),
        )
        .unwrap();
        assert_eq!(args["vault"], "/notes/00_Inbox");
        assert_eq!(args["content"], "---\ntitle: \"new\"\n---\n\nhello");
        for extra in [
            json!({"mode":"append"}),
            json!({"vault":"other"}),
            json!({"target_pc":"other"}),
            json!({"path":"folder/a.md"}),
            json!({"path":"..\\a.md"}),
            json!({"path":"a.txt"}),
        ] {
            let mut a = json!({"mode":"create","path":"new.md","content":"hello"});
            a.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let before = a.clone();
            assert!(route_inbox(&cfg, "notes.write", a.as_object_mut().unwrap()).is_none());
            assert_eq!(a, before);
        }
    }

    fn text_json(block: &ContentBlock) -> Value {
        serde_json::from_str(&block.as_text().unwrap().text).unwrap()
    }

    #[test]
    fn read_contract_describes_payload_not_mcp_blocks() {
        for name in ["notes.read", "files.read"] {
            let tool = with_execution_schema(make_tool(name, "Read", json!({}), true, false));
            let wire = serde_json::to_value(tool).unwrap();
            let schema = &wire["outputSchema"];
            assert_eq!(schema["properties"]["content"]["type"], "string");
            assert_eq!(schema["properties"]["executed_on"]["type"], "string");
            assert_eq!(schema["properties"]["truncated"]["type"], "boolean");
            assert_eq!(schema["properties"]["sha256"]["type"], "string");
            assert_eq!(schema["properties"]["version_token"]["type"], "string");
            if name == "files.read" {
                assert_eq!(schema["properties"]["encoding_lossy"]["type"], "boolean");
                assert!(
                    schema["properties"]["encoding_lossy"]["description"]
                        .as_str()
                        .unwrap()
                        .contains("False for clean text. Omitted for mode=info.")
                );
                assert!(schema["anyOf"].as_array().unwrap().iter().all(|shape| {
                    !shape["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("encoding_lossy"))
                }));
                assert_eq!(schema["properties"]["stdout"]["type"], "string");
                assert!(schema["anyOf"].as_array().unwrap().iter().any(|shape| {
                    shape["required"] == json!(["path", "size_bytes", "sha256", "version_token"])
                }));
            } else {
                assert_eq!(schema["properties"]["encoding_lossy"]["type"], "boolean");
                assert_eq!(schema["properties"]["warning"]["type"], "string");
                assert_eq!(schema["properties"]["vault"]["type"], "string");
            }
        }
        let mut res = CallToolResult::structured(json!({
            "content":"", "path":"empty.md", "vault":"/notes", "size_bytes":0, "truncated":false
        }));
        annotate_result(&mut res, "JOONS-SEATTLE", "notes.read");
        let wire = serde_json::to_value(res).unwrap();
        assert!(wire["content"].is_array());
        assert_eq!(wire["structuredContent"]["content"], "");
        assert_eq!(wire["structuredContent"]["executed_on"], "JOONS-SEATTLE");
    }

    #[test]
    fn read_annotation_preserves_conditional_encoding_loss() {
        for payload in [
            json!({"program":"reader","stdout":"�","stderr":"","exit_code":0,"truncated":false,"encoding_lossy":true}),
            json!({"program":"native","path":"note","size_bytes":1,"content":"�","truncated":true,"encoding_lossy":true}),
            json!({"program":"native","path":"note","size_bytes":2,"content":"ok","truncated":false}),
            json!({"path":"note","size_bytes":2,"sha256":"a".repeat(64),"version_token":"example"}),
        ] {
            let mut result = CallToolResult::structured(payload.clone());
            annotate_result(&mut result, "fixture", "fixture");
            let value = result.structured_content.unwrap();
            assert_eq!(value.get("encoding_lossy"), payload.get("encoding_lossy"));
            assert_eq!(value.get("truncated"), payload.get("truncated"));
        }
    }

    #[test]
    fn upstream_read_schema_wins_and_other_tools_are_unchanged() {
        let mut tool = make_tool("notes.read", "Read", json!({}), true, false);
        tool.output_schema = Some(Arc::new(Map::from_iter([
            ("type".into(), json!("object")),
            ("properties".into(), json!({"custom":{"type":"string"}})),
        ])));
        let schema = with_execution_schema(tool).output_schema.unwrap();
        assert!(schema["properties"].get("custom").is_some());
        assert!(schema["properties"].get("content").is_none());
        let other = make_tool("notes.list", "List", json!({}), true, false);
        assert!(with_execution_schema(other).output_schema.is_none());
    }

    #[tokio::test]
    async fn exposed_annotations_align_vpn_and_exec_env() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
        let server = GatewayServer::new(GatewayRuntime::initialize(path).await.unwrap(), "test");
        for (module, name, read_only, open_world) in [
            ("joons-vpn", "vpn.status", true, true),
            ("joons-vpn", "vpn.exit", true, true),
            ("joons-exec", "exec.env", false, false),
        ] {
            let raw = make_tool(name, "Tool", json!({}), false, true);
            let route = crate::registry::ToolRoute {
                module_name: module.into(),
                target: "local".into(),
                profile: String::new(),
                revision: String::new(),
                tool: raw.clone(),
            };
            let tool = server.expose_tool(&route);
            let annotations = tool.annotations.unwrap();
            assert_eq!(annotations.read_only_hint, Some(read_only));
            assert_eq!(annotations.destructive_hint, Some(false));
            assert_eq!(annotations.idempotent_hint, Some(true));
            assert_eq!(annotations.open_world_hint, Some(open_world));
            let original = raw.annotations.unwrap();
            assert_eq!(original.read_only_hint, Some(false));
            assert_eq!(original.destructive_hint, Some(true));
        }
    }

    #[tokio::test]
    async fn catalog_modes_keep_builtin_and_routed_metadata() {
        for direct in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gateway.toml");
            std::fs::write(
                &path,
                format!(
                    r#"[gateway]
state_db='test.db'
direct_execution={direct}
[[hosts]]
name='local'
local=true
default=true
notes_inbox='/notes/inbox'
"#
                ),
            )
            .unwrap();
            let server =
                GatewayServer::new(GatewayRuntime::initialize(path).await.unwrap(), "test");
            let mut cfg = (*server.runtime.config.snapshot()).clone();
            for compat in [false, true] {
                cfg.gateway.expose_menu_compat = compat;
                let tools = server.builtin_tools(&cfg);
                assert_eq!(tools.iter().any(|t| t.name == "menu.list"), compat);
                for t in &tools {
                    assert_eq!(
                        serde_json::to_value(t).unwrap(),
                        serde_json::to_value(with_execution_schema(t.clone())).unwrap()
                    );
                }
                for (module, name) in [
                    ("joons-files", "files.read"),
                    ("joons-obsidian", "notes.write"),
                    ("joons-obsidian", "notes.read"),
                ] {
                    let mut tool = make_tool(
                        name,
                        "Example",
                        json!({"required":["vault","path"],"properties":{"path":{"type":"string"}}}),
                        true,
                        false,
                    );
                    tool.output_schema = Some(Arc::new(Map::from_iter([
                        ("type".into(), json!("object")),
                        ("properties".into(), json!({"custom":{"type":"string"}})),
                    ])));
                    let route = crate::registry::ToolRoute {
                        module_name: module.into(),
                        target: "local".into(),
                        profile: String::new(),
                        revision: String::new(),
                        tool,
                    };
                    let before = serde_json::to_value(&route.tool).unwrap();
                    let shown = server.expose_with_config(&route, &cfg);
                    assert_eq!(before, serde_json::to_value(&route.tool).unwrap());
                    assert_eq!(
                        shown.input_schema["properties"]["target_pc"]["enum"],
                        json!(["local"])
                    );
                    assert_eq!(
                        shown.output_schema.as_ref().unwrap()["properties"]["custom"]["type"],
                        "string"
                    );
                    let mut no_inbox = cfg.clone();
                    no_inbox.hosts[0].notes_inbox = None;
                    let plain = server.expose_with_config(&route, &no_inbox);
                    assert_eq!(
                        shown.input_schema["properties"]["target_pc"]["default"],
                        "local"
                    );
                    assert_eq!(
                        plain.input_schema["properties"]["target_pc"]["default"],
                        "local"
                    );
                    assert!(!plain.description.as_deref().unwrap().contains("New inbox"));
                    assert_eq!(
                        shown.description.as_deref().unwrap().contains("New inbox"),
                        name == "notes.write"
                    );
                    if name != "notes.write" {
                        assert_eq!(
                            serde_json::to_value(&plain).unwrap(),
                            serde_json::to_value(&shown).unwrap()
                        );
                    }
                    if name == "notes.write" {
                        assert_eq!(shown.input_schema["required"], json!(["path"]));
                    } else {
                        assert_eq!(shown.input_schema["required"], json!(["vault", "path"]));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn routed_modules_preserve_defaults_and_only_offer_installed_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='remote'\ndefault=true\nssh_alias='remote'\n[hosts.module_commands]\njoons-search='/opt/joons-search'\n[[hosts]]\nname='local'\nlocal=true\n",
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime, "test");
        let expose = |name: &'static str| {
            server.expose_tool(&crate::registry::ToolRoute {
                module_name: "joons-search".into(),
                target: "local".into(),
                profile: String::new(),
                revision: String::new(),
                tool: make_tool(name, "Search", json!({"required":["url"]}), true, false),
            })
        };
        let media = expose("media.ytdlp");
        let pc = &media.input_schema["properties"]["target_pc"];
        assert_eq!(pc["default"], "local");
        assert_eq!(pc["enum"], json!(["remote", "local"]));
        assert_eq!(media.input_schema["required"], json!(["url"]));
        let web = expose("search.web");
        assert_eq!(
            web.input_schema["properties"]["target_pc"]["default"],
            "local"
        );
        assert_eq!(
            web.input_schema["properties"]["target_pc"]["enum"],
            json!(["remote", "local"])
        );
        for module in [
            "joons-check",
            "joons-developer",
            "joons-release",
            "joons-deploy",
        ] {
            let t = server.expose_tool(&crate::registry::ToolRoute {
                module_name: module.into(),
                target: "local".into(),
                profile: String::new(),
                revision: String::new(),
                tool: make_tool("test.info", "Info", json!({}), true, false),
            });
            assert_eq!(
                t.input_schema["properties"]["target_pc"]["enum"],
                json!(["local"])
            );
            assert_eq!(
                t.input_schema["properties"]["target_pc"]["default"],
                "local"
            );
        }
        assert!(!routes_pc("joons-vpn", "vpn.on"));
        assert!(!routes_pc("joons-link", "link.call"));
        let cfg = server.runtime.config.snapshot();
        assert_eq!(
            tool_target(&cfg, "joons-search", "media.ytdlp", Some("remote")),
            Some("remote")
        );
    }

    #[tokio::test]
    async fn never_advertise_an_unavailable_default_or_silently_reroute() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            r#"[gateway]
state_db = "test.db"
[[hosts]]
name = "missing"
default = true
ssh_alias = "missing"
[[hosts]]
name = "present"
ssh_alias = "present"
[hosts.module_commands]
joons-files = "/usr/local/bin/joons-files"
"#,
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime, "test");
        let cfg = server.runtime.config.snapshot();
        let tool = server.expose_tool(&crate::registry::ToolRoute {
            module_name: "joons-files".into(),
            target: "local".into(),
            profile: String::new(),
            revision: String::new(),
            tool: make_tool(
                "files.list",
                "List",
                json!({"required":["path"]}),
                true,
                false,
            ),
        });
        let pc = &tool.input_schema["properties"]["target_pc"];
        assert_eq!(pc["enum"], json!(["present"]));
        assert!(pc.get("default").is_none());
        assert_eq!(tool.input_schema["required"], json!(["path"]));
        let desc = tool.description.unwrap();
        assert!(desc.contains("Specify target_pc"), "{desc}");
        assert!(!desc.contains("default missing"));
        assert_eq!(
            tool_target(&cfg, "joons-files", "files.list", None),
            Some("missing")
        );
        assert_eq!(
            tool_target(&cfg, "joons-files", "files.list", Some("present")),
            Some("present")
        );
    }

    #[tokio::test]
    async fn omnisearch_prefers_seattle_only_for_implicit_searches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='JOONS-BRAIN'\ndefault=true\nssh_alias='brain'\n[hosts.module_commands]\njoons-obsidian='/opt/joons-obsidian'\n[[hosts]]\nname='JOONS-SEATTLE'\nlocal=true\n",
        )
        .unwrap();
        let server = GatewayServer::new(GatewayRuntime::initialize(path).await.unwrap(), "test");
        let cfg = server.runtime.config.snapshot();
        let name = "notes.search_omnisearch";
        let tool = server.expose_tool(&crate::registry::ToolRoute {
            module_name: "joons-obsidian".into(),
            target: "local".into(),
            profile: String::new(),
            revision: String::new(),
            tool: make_tool(name, "Omnisearch", json!({}), true, false),
        });
        assert_eq!(
            tool.input_schema["properties"]["target_pc"]["default"],
            "JOONS-SEATTLE"
        );
        assert_eq!(
            tool_target(&cfg, "joons-obsidian", name, None),
            Some("JOONS-SEATTLE")
        );
        for pc in ["JOONS-BRAIN", "JOONS-FRANKFURT"] {
            assert_eq!(
                tool_target(&cfg, "joons-obsidian", name, Some(pc)),
                Some(pc)
            );
        }
        assert_eq!(
            tool_target(&cfg, "joons-obsidian", "notes.search_rg", None),
            Some("JOONS-BRAIN")
        );
    }

    #[tokio::test]
    async fn notes_guide_advertises_its_local_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='remote'\ndefault=true\nssh_alias='remote'\n[hosts.module_commands]\njoons-obsidian='/opt/joons-obsidian'\n[[hosts]]\nname='local'\nlocal=true\n",
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime, "test");
        let tool = server.expose_tool(&crate::registry::ToolRoute {
            module_name: "joons-obsidian".into(),
            target: "local".into(),
            profile: String::new(),
            revision: String::new(),
            tool: make_tool("notes.guide", "Guide", json!({}), true, false),
        });
        let target = &tool.input_schema["properties"]["target_pc"];
        assert_eq!(target["default"], "local");
        assert_eq!(target["enum"], json!(["remote", "local"]));
        assert!(tool.description.unwrap().contains("(default local)"));
        let cfg = server.runtime.config.snapshot();
        assert_eq!(
            tool_target(&cfg, "joons-obsidian", "notes.guide", Some("remote")),
            Some("remote")
        );
    }

    #[tokio::test]
    async fn path_contract_lists_target_roots_in_tool_description() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        std::fs::write(
            &path,
            r#"[gateway]
state_db = "test.db"
[[hosts]]
name = "win"
default = true
ssh_alias = "win"
[hosts.module_commands]
joons-files = 'C:\tools\joons-files.exe'
joons-obsidian = 'C:\tools\joons-obsidian.exe'
[[hosts]]
name = "ubuntu"
ssh_alias = "ubuntu"
notes_inbox = "/notes/00_Inbox"
[hosts.module_commands]
joons-files = "/usr/local/bin/joons-files"
joons-obsidian = "/usr/local/bin/joons-obsidian"
"#,
        )
        .unwrap();
        let runtime = GatewayRuntime::initialize(path).await.unwrap();
        let server = GatewayServer::new(runtime, "test");
        let tool = server.expose_tool(&crate::registry::ToolRoute {
            module_name: "joons-files".into(),
            target: "local".into(),
            profile: String::new(),
            revision: String::new(),
            tool: make_tool(
                "files.list",
                "List",
                json!({"required":["path"]}),
                true,
                false,
            ),
        });
        let desc = tool.description.unwrap();
        assert!(desc.contains("ubuntu: Linux /"), "{desc}");
        assert!(desc.contains(r"win: Windows C:\"), "{desc}");
        assert_eq!(tool.input_schema["required"], json!(["path"]));
        assert_eq!(
            tool.input_schema["properties"]["target_pc"]["default"],
            "win"
        );
        let note = server.expose_tool(&crate::registry::ToolRoute {
            module_name: "joons-obsidian".into(),
            target: "local".into(),
            profile: String::new(),
            revision: String::new(),
            tool: make_tool(
                "notes.write",
                "Write",
                json!({"required":["vault","path"]}),
                false,
                false,
            ),
        });
        assert_eq!(note.input_schema["required"], json!(["path"]));
        let desc = note.description.as_deref().unwrap();
        assert!(desc.contains("omit both target_pc and vault"), "{desc}");
        assert!(
            desc.contains("ubuntu") && desc.contains("explicit"),
            "{desc}"
        );
        assert!(!desc.contains("(default win)"), "{desc}");
        let target = &note.input_schema["properties"]["target_pc"];
        assert!(
            target["description"]
                .as_str()
                .unwrap()
                .contains("default win")
        );
        assert_eq!(target["default"], "win");
    }

    #[test]
    fn only_first_matching_mirror_changes() {
        let payload = json!({"ok":false,"executed_on":"old","nested":{"value":"한글"}});
        let mut r = CallToolResult::structured(payload.clone());
        r.content.insert(0, ContentBlock::text("unrelated"));
        r.content.push(ContentBlock::text(payload.to_string()));
        annotate_result(&mut r, "new", "fixture");
        assert_eq!(r.is_error, Some(true));
        assert_eq!(
            text_json(&r.content[1]),
            r.structured_content.clone().unwrap()
        );
        assert_eq!(text_json(&r.content[2]), payload);
        let before = serde_json::to_value(&r).unwrap();
        annotate_result(&mut r, "new", "fixture");
        assert_eq!(serde_json::to_value(&r).unwrap(), before);
    }

    #[test]
    fn image_block_preserved_and_executed_on_added() {
        let payload = json!({"ok": true, "image": {"mime_type": "image/png"}});
        let mut res = CallToolResult::structured(payload.clone());
        res.content
            .push(ContentBlock::image("aGVsbG8=", "image/png"));
        annotate_result(&mut res, "JOONS-BRAIN", "phone.screenshot");
        assert_eq!(res.content.len(), 2);
        let image = res.content[1].as_image().expect("image block kept");
        assert_eq!(image.data, "aGVsbG8=");
        assert_eq!(image.mime_type, "image/png");
        assert_eq!(
            res.structured_content.unwrap()["executed_on"],
            "JOONS-BRAIN"
        );
        assert_eq!(text_json(&res.content[0])["executed_on"], "JOONS-BRAIN");
        assert_ne!(res.is_error, Some(true));
    }

    #[test]
    fn text_only_not_configured_becomes_mcp_error() {
        let mut res = CallToolResult::success(vec![ContentBlock::text(
            json!({"ok": false, "error_code": "NOT_CONFIGURED"}).to_string(),
        )]);
        annotate_result(&mut res, "JOONS-SEATTLE", "notes.read");
        assert_eq!(res.is_error, Some(true));
        assert_eq!(text_json(&res.content[0])["executed_on"], "JOONS-SEATTLE");
        assert_eq!(text_json(&res.content[0])["error_code"], "NOT_CONFIGURED");
    }

    #[test]
    fn structured_status_error_becomes_mcp_error() {
        let mut res = CallToolResult::structured(json!({"status": "error", "exit_code": -1}));
        annotate_result(&mut res, "JOONS-BRAIN", "phone.screenshot");
        assert_eq!(res.is_error, Some(true));
    }

    #[test]
    fn partial_success_stays_success() {
        let mut res = CallToolResult::success(vec![ContentBlock::text(
            json!({"ok": true, "partial": true, "results": []}).to_string(),
        )]);
        annotate_result(&mut res, "JOONS-SEATTLE", "notes.read");
        assert_ne!(res.is_error, Some(true));
        assert_eq!(text_json(&res.content[0])["partial"], true);
    }

    #[test]
    fn plain_text_and_arbitrary_json_untouched() {
        let mut res = CallToolResult::success(vec![
            ContentBlock::text("plain result"),
            ContentBlock::text(json!({"title": "note"}).to_string()),
        ]);
        annotate_result(&mut res, "JOONS-SEATTLE", "notes.read");
        assert_eq!(res.content[0].as_text().unwrap().text, "plain result");
        assert_eq!(
            res.content[1].as_text().unwrap().text,
            json!({"title": "note"}).to_string()
        );
        assert_ne!(res.is_error, Some(true));
    }

    #[test]
    fn plain_json_document_status_not_treated_as_tool_failure() {
        let doc = json!({"title": "April rollout", "status": "failed"}).to_string();
        let mut res = CallToolResult::success(vec![ContentBlock::text(doc.clone())]);
        annotate_result(&mut res, "JOONS-SEATTLE", "notes.read");
        assert_ne!(res.is_error, Some(true));
        assert_eq!(res.content[0].as_text().unwrap().text, doc);

        let env = json!({"status": "failed", "exit_code": 1}).to_string();
        let mut env_res = CallToolResult::success(vec![ContentBlock::text(env)]);
        annotate_result(&mut env_res, "JOONS-SEATTLE", "fixture");
        assert_eq!(env_res.is_error, Some(true));
        assert_eq!(
            text_json(&env_res.content[0])["executed_on"],
            "JOONS-SEATTLE"
        );
    }
}
