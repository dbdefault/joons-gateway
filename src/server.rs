use std::collections::HashMap;
use std::sync::{Arc, Mutex};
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
use crate::config::{HostConfig, LiveConfig, ModuleConfig, is_routable_module};
use crate::error::GatewayError;
use crate::policy::PolicyEngine;
use crate::registry::ModuleRegistry;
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
        let mut alive = Vec::with_capacity(snapshot.len());
        for peer in snapshot {
            if peer.notify_tool_list_changed().await.is_ok() {
                alive.push(peer);
            } else {
                debug!("pruned closed MCP peer during tools/list_changed broadcast");
            }
        }
        if let Ok(mut guard) = self.peers.lock() {
            *guard = alive;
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

#[derive(Clone)]
pub struct GatewayServer {
    runtime: Arc<GatewayRuntime>,
    fallback_client_id: Option<String>,
}

impl GatewayServer {
    pub fn new(runtime: Arc<GatewayRuntime>, client_id: impl Into<String>) -> Self {
        Self {
            runtime,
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
            fallback_client_id,
        }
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
    fn builtin_tools(&self) -> Vec<Tool> {
        let mut tools = vec![
            make_tool(
                "gateway.info",
                "Read gateway revision, uptime, and runtime status.",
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
                "List installed, running, and exposed MCP modules.",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
                true,
                false,
            ),
            make_tool(
                "gateway.audit",
                "Read gateway tool invocation audit records and summary counts.",
                json!({
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "client_id": { "type": "string" },
                        "tool_name": { "type": "string" },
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

        if self.runtime.config.snapshot().gateway.expose_menu_compat {
            tools.push(make_tool(
                "menu.list",
                "List available tools grouped by module for tool-count-limited clients.",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
                true,
                false,
            ));
            tools.push(make_tool(
                "menu.get",
                "Read the exact input schema and metadata for a single tool.",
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
        tools.into_iter().map(with_execution_schema).collect()
    }

    /// Add `target_pc` to routable-module tool schemas when hosts exist.
    fn expose_tool(&self, route: &crate::registry::ToolRoute) -> Tool {
        let tool = with_execution_schema(self.routed_tool(route));
        if self.runtime.direct_execution {
            direct_tool(tool)
        } else {
            tool
        }
    }
    fn routed_tool(&self, route: &crate::registry::ToolRoute) -> Tool {
        let cfg = self.runtime.config.snapshot();
        if cfg.hosts.is_empty() || !is_routable_module(&route.module_name) {
            return route.tool.clone();
        }
        let default_name = cfg
            .default_host()
            .map(|h| h.name.clone())
            .unwrap_or_default();
        let mut val = match serde_json::to_value(&route.tool) {
            Ok(v) => v,
            Err(_) => return route.tool.clone(),
        };
        if let Some(obj) = val.as_object_mut() {
            let desc = obj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let inbox = cfg
                .hosts
                .iter()
                .find(|h| h.notes_inbox.is_some())
                .filter(|_| {
                    route.module_name == "joons-obsidian" && route.tool.name == "notes.write"
                });
            let mut desc = format!("{desc} target_pc selects the PC (default {default_name}).");
            if let Some(host) = inbox {
                desc.push_str(&format!(
                    " For a new inbox note on {}, omit both target_pc and vault, use mode=create and a plain filename ending in .md. A missing title header is added to plain text.",
                    host.name
                ));
            }
            if route.module_name == "joons-files" {
                let roots = cfg
                    .hosts
                    .iter()
                    .filter_map(files_root_hint)
                    .collect::<Vec<_>>();
                if !roots.is_empty() {
                    desc.push_str(&format!(" Target path examples: {}.", roots.join("; ")));
                }
            }
            obj.insert("description".into(), Value::String(desc));
            if let Some(schema) = obj.get_mut("inputSchema").and_then(Value::as_object_mut) {
                if inbox.is_some()
                    && let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut)
                {
                    required.retain(|name| name != "vault");
                }
                let props = schema
                    .entry("properties".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(props) = props.as_object_mut() {
                    let mut pc = json!({
                        "type": "string",
                        "enum": cfg.hosts.iter().map(|h| h.name.clone()).collect::<Vec<_>>(),
                        "description": "PC to execute on; no fallback to another PC"
                    });
                    if inbox.is_none() {
                        pc["default"] = json!(default_name);
                    }
                    props.insert("target_pc".into(), pc);
                }
            }
        }
        serde_json::from_value(val).unwrap_or_else(|_| route.tool.clone())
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
                        if route.profile == "approval-required"
                            && route
                                .tool
                                .annotations
                                .as_ref()
                                .and_then(|a| a.read_only_hint)
                                .unwrap_or(false)
                        {
                            // Read-only tools run without an approval ticket;
                            // only write/control tools need one.
                            "read-only".to_string()
                        } else {
                            route.profile.clone()
                        },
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
        self.invoke_inner(&caller, tool_name, args_map).await
    }

    async fn invoke_inner(
        &self,
        caller: &VerifiedCaller,
        tool_name: &str,
        mut args_map: Map<String, Value>,
    ) -> Result<CallToolResult, ErrorData> {
        let start = Instant::now();
        let id_tag = caller.audit_identity_tag();

        let client = match self.authorize_client_record(caller) {
            Ok(c) => c,
            Err(err) => {
                let _ = self.runtime.store.record_audit(
                    &caller.client_id,
                    tool_name,
                    "local",
                    "gateway",
                    "denied",
                    None,
                    start.elapsed().as_millis() as i64,
                    &format!("{}; {}", err.message, id_tag),
                );
                return Err(err);
            }
        };

        if tool_name == "menu.call" && self.runtime.config.snapshot().gateway.expose_menu_compat {
            let target_name = args_map
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| ErrorData::invalid_params("missing 'name'", None))?
                .to_string();
            if target_name == "menu.call" {
                return Err(ErrorData::invalid_params(
                    "recursive menu.call is forbidden",
                    None,
                ));
            }
            let inner_args = args_map
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            return Box::pin(self.invoke_inner(caller, &target_name, inner_args)).await;
        }

        let (module_name, mut target, profile, revision) = self.resolve_profile(tool_name);
        // Remote PC routing for Files/Obsidian/Hands/Phone/Exec. The selected host is bound
        // into the approval hash and audit target; failure never falls back.
        let mut selected_host: Option<HostConfig> = None;
        {
            let cfg = self.runtime.config.snapshot();
            if is_routable_module(&module_name) && !cfg.hosts.is_empty() {
                let requested = match args_map.get("target_pc") {
                    None => None,
                    Some(Value::String(v)) => Some(v.clone()),
                    Some(_) => {
                        return Err(ErrorData::invalid_params(
                            "target_pc must be a string",
                            None,
                        ));
                    }
                };
                let inbox = route_inbox(&cfg, tool_name, &mut args_map);
                let host = cfg
                    .resolve_host(inbox.map(|h| h.name.as_str()).or(requested.as_deref()))
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?
                    .expect("hosts non-empty");
                target = host.name.clone();
                args_map.insert("target_pc".into(), Value::String(host.name.clone()));
                if module_name == "joons-obsidian" && tool_name != "notes.search_cli" {
                    let vault_missing = args_map
                        .get("vault")
                        .and_then(Value::as_str)
                        .map(|v| v.trim().is_empty())
                        .unwrap_or(true);
                    if vault_missing && let Some(vault) = &host.default_vault {
                        args_map.insert("vault".into(), Value::String(vault.clone()));
                    }
                }
                selected_host = Some(host);
            } else if args_map.contains_key("target_pc") {
                return Err(ErrorData::invalid_params(
                    "target_pc is only supported for joons-files, joons-obsidian, joons-hands, joons-phone and joons-exec tools",
                    None,
                ));
            }
        }
        let policy = self.runtime.policy.load();
        let allowed = policy
            .is_allowed(&caller.client_id, &client.role, tool_name, &profile)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        if !allowed {
            let _ = self.runtime.store.record_audit(
                &caller.client_id,
                tool_name,
                &target,
                &module_name,
                "denied",
                None,
                start.elapsed().as_millis() as i64,
                &format!("cedar policy denied; {id_tag}"),
            );
            return Err(ErrorData::invalid_request(
                format!("policy denied invocation of '{tool_name}'"),
                None,
            ));
        }

        let supplied_ticket = args_map
            .remove("approval_ticket")
            .and_then(|v| v.as_str().map(ToOwned::to_owned));

        if self.runtime.direct_execution
            && (supplied_ticket.is_some()
                || (tool_name == "gateway.revoke"
                    && args_map.get("mode") == Some(&json!("approvals"))))
        {
            return Err(ErrorData::invalid_params(
                "Direct mode does not accept legacy tickets",
                None,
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
                    let _ = self.runtime.store.record_audit(
                        &caller.client_id,
                        tool_name,
                        &target,
                        &module_name,
                        "approval_pending",
                        Some(&pending.ticket_id),
                        start.elapsed().as_millis() as i64,
                        &format!("async approval ticket issued; {id_tag}"),
                    );
                    let val = serde_json::to_value(pending)
                        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                    return Ok(CallToolResult::structured(val));
                }
                Ok(None) => {}
                Err(GatewayError::ApprovalRejected(reason)) => {
                    let _ = self.runtime.store.record_audit(
                        &caller.client_id,
                        tool_name,
                        &target,
                        &module_name,
                        "denied",
                        supplied_ticket.as_deref(),
                        start.elapsed().as_millis() as i64,
                        &format!("{reason}; {id_tag}"),
                    );
                    return Err(ErrorData::invalid_request(reason, None));
                }
                Err(err) => {
                    return Err(ErrorData::internal_error(err.to_string(), None));
                }
            }
        }

        if self.runtime.direct_execution
            && client.role == "admin"
            && matches!(module_name.as_str(), "joons-phone" | "joons-hands")
        {
            args_map.entry("confirm").or_insert(Value::Bool(true));
        }
        let result = match tool_name {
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
                    "hosts": self.runtime.config.snapshot().hosts.iter().map(|h| json!({
                        "name": h.name,
                        "local": h.local,
                        "default": h.default,
                        "default_vault": h.default_vault,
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
                let activity = self.runtime.store.client_activity().unwrap_or_default();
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
                let limit = args_map
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 200) as usize;
                let (records, summary) = self
                    .runtime
                    .store
                    .list_audit_filtered(
                        limit,
                        args_map.get("client_id").and_then(Value::as_str),
                        args_map.get("tool_name").and_then(Value::as_str),
                        args_map.get("outcome").and_then(Value::as_str),
                    )
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(json!({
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
                let name = args_map
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing 'name'", None))?
                    .to_string();
                let transport = args_map
                    .get("transport")
                    .and_then(Value::as_str)
                    .unwrap_or("stdio")
                    .to_string();
                let executable = args_map
                    .get("executable")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let url = args_map
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let args = args_map
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_else(|| vec!["serve".to_string()]);
                let target_host = args_map
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("local")
                    .to_string();
                let mod_profile = args_map
                    .get("profile")
                    .and_then(Value::as_str)
                    .unwrap_or("read-only")
                    .to_string();
                let mod_rev = args_map
                    .get("revision")
                    .and_then(Value::as_str)
                    .unwrap_or("000000")
                    .to_string();

                let mut modules = self.runtime.config.snapshot().modules.clone();
                modules.retain(|m| m.name != name);
                modules.push(ModuleConfig {
                    name: name.clone(),
                    transport,
                    executable,
                    args,
                    url,
                    header_envs: Default::default(),
                    target: target_host,
                    profile: mod_profile,
                    revision: mod_rev,
                    enabled: true,
                    env: Default::default(),
                });
                let changed = self
                    .runtime
                    .registry
                    .sync_modules(&modules, &self.runtime.config.snapshot().hosts)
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
                for r in reg.tool_routes.values() {
                    if policy
                        .is_allowed(
                            &caller.client_id,
                            &client.role,
                            r.tool.name.as_ref(),
                            &r.profile,
                        )
                        .unwrap_or(false)
                    {
                        items.push(json!({
                            "name": r.tool.name,
                            "module": r.module_name,
                            "profile": r.profile,
                            "description": self.expose_tool(r).description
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
                    .is_allowed(&caller.client_id, &client.role, name, &route.profile)
                    .unwrap_or(false);
                if !target_allowed {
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
                self.runtime
                    .registry
                    .call_downstream(other, args, selected_host.as_ref())
                    .await
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))
            }
        };

        // Show which PC actually ran the tool and surface downstream
        // failures as MCP errors (Astra review: executed_on annotation
        // replaced image content with text, and ok:false payloads kept
        // isError unset so callers mistook failures for success).
        // Thin annotation only: every content block is preserved.
        let mut result = result;
        if let Ok(res) = &mut result {
            let executed_on = if target == "local" {
                "JOONS-SEATTLE"
            } else {
                target.as_str()
            };
            annotate_result(res, executed_on);
        }

        let outcome = match &result {
            Ok(res) if res.is_error == Some(true) => "error",
            Ok(_) => "ok",
            Err(_) => "error",
        };
        let detail = match &result {
            Ok(_) => format!("completed; {id_tag}"),
            Err(e) => format!("{}; {id_tag}", e.message),
        };
        let _ = self.runtime.store.record_audit(
            &caller.client_id,
            tool_name,
            &target,
            &module_name,
            outcome,
            supplied_ticket.as_deref(),
            start.elapsed().as_millis() as i64,
            &detail,
        );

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

        self.runtime.register_peer(context.peer.clone());

        let mut allowed_tools = Vec::new();
        for tool in self.builtin_tools() {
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
                    &route.profile,
                )
                .unwrap_or(false)
            {
                allowed_tools.push(self.expose_tool(route));
            }
        }
        Ok(ListToolsResult::with_all_items(allowed_tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let caller = self.resolve_caller(&context)?;
        self.runtime.register_peer(context.peer.clone());
        let name = request.name.to_string();
        let args_map = request.arguments.unwrap_or_default();
        let res = self.invoke_inner(&caller, &name, args_map).await?;
        Ok(res.into())
    }
}

/// A downstream payload that reports its own failure: `ok:false`, a
/// non-empty `error_code`, or `status:"error"|"failed"` (phone/hands
/// wrappers). Partial successes (`ok:true, partial:true`) stay success.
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
fn annotate_result(res: &mut CallToolResult, executed_on: &str) {
    if let Some(Value::Object(map)) = &mut res.structured_content {
        if payload_is_failure(map) {
            res.is_error = Some(true);
        }
        let before = Value::Object(map.clone());
        map.insert(
            "executed_on".to_string(),
            Value::String(executed_on.to_string()),
        );
        let after = Value::Object(map.clone());
        if after != before {
            for block in &mut res.content {
                if let ContentBlock::Text(text) = block
                    && serde_json::from_str::<Value>(&text.text).ok().as_ref() == Some(&before)
                {
                    text.text = after.to_string();
                    break;
                }
            }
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
        // Only envelope-shaped JSON is annotated; arbitrary JSON text
        // payloads pass through byte-for-byte.
        if !(map.contains_key("ok") || map.contains_key("error_code") || map.contains_key("status"))
        {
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
            schema["properties"]["vault"] = json!({"type":"string"});
            schema["required"] = json!(["vault", "path", "size_bytes", "truncated", "content"]);
        } else {
            let props = &mut schema["properties"];
            props["program"] = json!({"type":"string"});
            props["stdout"] =
                json!({"type":"string","description":"File text from the external reader."});
            props["stderr"] = json!({"type":"string"});
            props["exit_code"] = json!({"type":["integer","null"]});
            schema["required"] = json!(["program", "truncated"]);
            schema["anyOf"] = json!([
                {"required":["stdout","stderr","exit_code"]},
                {"required":["content","path","size_bytes"]}
            ]);
        }
        t.output_schema = Some(Arc::new(schema.as_object().unwrap().clone()));
    }
    if let Some(ref mut s) = t.output_schema {
        let schema = Arc::make_mut(s);
        if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            props.insert(
                "executed_on".into(),
                json!({"type":"string","description":"Execution host selected by the gateway"}),
            );
        }
    }
    t
}
fn direct_tool(mut t: Tool) -> Tool {
    if let Some(desc) = &t.description {
        let mut d = desc.to_string();
        for phrase in [
            " Does not start the adb server unless confirm=true.",
            " Does not start the adb server: if it is not already running, returns status adb_server_not_running unless confirm=true.",
            " Requires user approval",
            " Requires approval",
            " after user password approval",
            " Requires user approval.",
            " Requires approval.",
            " requires approval.",
            " (requires approval)",
            ", requires approval",
            " (approval required)",
            " Approval required.",
            " Requires explicit approval.",
            "; approval required",
        ] {
            d = d.replace(phrase, "");
        }
        t.description = Some(d.into());
    }
    let schema = Arc::make_mut(&mut t.input_schema);
    if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        properties.remove("approval_ticket");
        if ["hands.", "browser.", "screen.", "phone."]
            .iter()
            .any(|prefix| t.name.starts_with(prefix))
        {
            properties.remove("confirm");
        }
        if t.name == "gateway.revoke" {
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
    let schema_map = schema.as_object().cloned().unwrap_or_default();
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
        while let Ok(next_cfg) = rx.recv().await {
            rt_reload.apply_config_reload(&next_cfg).await;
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
    fn inbox_only_for_unqualified_new_markdown() {
        let cfg: crate::config::GatewayFileConfig = toml::from_str(
            "[[hosts]]\nname='primary'\nlocal=true\nnotes_inbox='/notes/00_Inbox'\n",
        )
        .unwrap();
        let mut args = json!({"mode":"create","path":"new.md","content":"hello"});
        let host = route_inbox(&cfg, "notes.write", args.as_object_mut().unwrap()).unwrap();
        assert_eq!(host.name, "primary");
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
            if name == "files.read" {
                assert_eq!(schema["properties"]["stdout"]["type"], "string");
            } else {
                assert_eq!(schema["properties"]["vault"]["type"], "string");
            }
        }
        let mut res = CallToolResult::structured(json!({
            "content":"", "path":"empty.md", "vault":"/notes", "size_bytes":0, "truncated":false
        }));
        annotate_result(&mut res, "JOONS-SEATTLE");
        let wire = serde_json::to_value(res).unwrap();
        assert!(wire["content"].is_array());
        assert_eq!(wire["structuredContent"]["content"], "");
        assert_eq!(wire["structuredContent"]["executed_on"], "JOONS-SEATTLE");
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
[[hosts]]
name = "ubuntu"
ssh_alias = "ubuntu"
notes_inbox = "/notes/00_Inbox"
[hosts.module_commands]
joons-files = "/usr/local/bin/joons-files"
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
        assert!(
            note.input_schema["properties"]["target_pc"]
                .get("default")
                .is_none()
        );
    }

    #[test]
    fn image_block_preserved_and_executed_on_added() {
        let payload = json!({"ok": true, "image": {"mime_type": "image/png"}});
        let mut res = CallToolResult::structured(payload.clone());
        res.content
            .push(ContentBlock::image("aGVsbG8=", "image/png"));
        annotate_result(&mut res, "JOONS-BRAIN");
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
        annotate_result(&mut res, "JOONS-SEATTLE");
        assert_eq!(res.is_error, Some(true));
        assert_eq!(text_json(&res.content[0])["executed_on"], "JOONS-SEATTLE");
        assert_eq!(text_json(&res.content[0])["error_code"], "NOT_CONFIGURED");
    }

    #[test]
    fn structured_status_error_becomes_mcp_error() {
        let mut res = CallToolResult::structured(json!({"status": "error", "exit_code": -1}));
        annotate_result(&mut res, "JOONS-BRAIN");
        assert_eq!(res.is_error, Some(true));
    }

    #[test]
    fn partial_success_stays_success() {
        let mut res = CallToolResult::success(vec![ContentBlock::text(
            json!({"ok": true, "partial": true, "results": []}).to_string(),
        )]);
        annotate_result(&mut res, "JOONS-SEATTLE");
        assert_ne!(res.is_error, Some(true));
        assert_eq!(text_json(&res.content[0])["partial"], true);
    }

    #[test]
    fn plain_text_and_arbitrary_json_untouched() {
        let mut res = CallToolResult::success(vec![
            ContentBlock::text("plain result"),
            ContentBlock::text(json!({"title": "note"}).to_string()),
        ]);
        annotate_result(&mut res, "JOONS-SEATTLE");
        assert_eq!(res.content[0].as_text().unwrap().text, "plain result");
        assert_eq!(
            res.content[1].as_text().unwrap().text,
            json!({"title": "note"}).to_string()
        );
        assert_ne!(res.is_error, Some(true));
    }
}
