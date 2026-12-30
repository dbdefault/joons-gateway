use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ErrorData, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{NotificationContext, RequestContext, RoleClient, RoleServer};
use rmcp::transport::child_process::{TokioChildProcess, process_wrap::tokio::CommandWrap};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ClientHandler, ServerHandler, ServiceExt};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;

use joons_gateway::admin::{AdminCommand, run_admin};
use joons_gateway::http::{build_router, validate_http_bind_security};
use joons_gateway::server::{GatewayRuntime, GatewayServer};

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn toml_escape(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "\\\\")
}

fn echo_example_bin() -> PathBuf {
    static ECHO_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ECHO_BIN
        .get_or_init(|| {
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let example_dir = manifest_dir.join("examples").join("echo-mcp");
            let isolated_target = example_dir.join("target-test");
            let exe_name = if cfg!(windows) {
                "joons-echo-example.exe"
            } else {
                "joons-echo-example"
            };
            let bin_path = isolated_target.join("release").join(exe_name);
            if !bin_path.exists() {
                let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
                let status = std::process::Command::new(cargo)
                    .current_dir(&example_dir)
                    .env_remove("CARGO_TARGET_DIR")
                    .args([
                        "build",
                        "--release",
                        "--locked",
                        "--target-dir",
                        isolated_target
                            .to_str()
                            .expect("isolated target path must be valid UTF-8"),
                    ])
                    .status()
                    .expect("failed to invoke cargo to build examples/echo-mcp");
                assert!(
                    status.success(),
                    "failed to build examples/echo-mcp in isolated target dir: {status}"
                );
            }
            assert!(
                bin_path.exists(),
                "echo example binary missing after build: {}",
                bin_path.display()
            );
            bin_path
        })
        .clone()
}

#[derive(Clone, Default)]
struct NotifyTracker {
    list_changed_count: Arc<AtomicUsize>,
}

impl ClientHandler for NotifyTracker {
    fn on_tool_list_changed(
        &self,
        _context: NotificationContext<RoleClient>,
    ) -> impl Future<Output = ()> + Send + '_ {
        self.list_changed_count.fetch_add(1, Ordering::SeqCst);
        std::future::ready(())
    }
}

/// Completely independent pure Streamable HTTP MCP server (not JOONS Gateway)
/// used to verify third-party MCP protocol compatibility via TOML config only.
#[derive(Clone, Default)]
struct PureExternalHttpMcp {
    call_counter: Arc<AtomicUsize>,
}

impl ServerHandler for PureExternalHttpMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("pure-external-http-mcp", "1.0.0"))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let schema = json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" }
            },
            "additionalProperties": false
        });
        let mut tool = Tool::new(
            "pure_http.hello",
            "Independent non-gateway Streamable HTTP MCP greeting tool.",
            Arc::new(schema.as_object().cloned().unwrap_or_default()),
        );
        tool.annotations = Some(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        );
        // This synthetic legacy tool ignores unknown fields. A guard must
        // never be forwarded to it, even if it would report success.
        let legacy = Tool::new(
            "notes.write",
            "Legacy note fixture",
            Arc::new(
                json!({"type":"object","properties":{"mode":{"type":"string"}}})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        );
        Ok(ListToolsResult::with_all_items(vec![tool, legacy]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if request.name.as_ref() == "notes.write" {
            self.call_counter.fetch_add(1, Ordering::SeqCst);
            return Ok(CallToolResult::structured(json!({"ok":true})).into());
        }
        if request.name.as_ref() != "pure_http.hello" {
            return Err(ErrorData::invalid_params("unknown tool", None));
        }
        let seq = self.call_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let name = request
            .arguments
            .as_ref()
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("world");
        Ok(CallToolResult::structured(json!({
            "server": "pure-external-http-mcp",
            "greeting": format!("hello, {name}"),
            "seq": seq
        }))
        .into())
    }
}

#[tokio::test]
async fn test_oauth_disabled_localhost_guard() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gateway.toml");
    std::fs::write(
        &cfg_path,
        r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"
"#,
    )
    .unwrap();

    let rt = GatewayRuntime::initialize(cfg_path.clone()).await.unwrap();
    let ok_addr: SocketAddr = "127.0.0.1:8780".parse().unwrap();
    assert!(validate_http_bind_security(&rt, ok_addr).is_ok());

    let bad_addr: SocketAddr = "0.0.0.0:8780".parse().unwrap();
    assert!(validate_http_bind_security(&rt, bad_addr).is_err());

    std::fs::write(
        &cfg_path,
        r#"
[gateway]
state_db = "state.db"
public_base_url = "https://gateway.example.com"
owner_id = "owner-test"
"#,
    )
    .unwrap();
    let rt2 = GatewayRuntime::initialize(cfg_path).await.unwrap();
    assert!(validate_http_bind_security(&rt2, ok_addr).is_err());
}

#[tokio::test]
async fn test_owner_password_service_requires_private_credential() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gateway.toml");
    let owner_secret = "super-secret-owner-token-261218";
    let owner_hash = sha256_hex(owner_secret);

    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"
owner_token_sha256 = "{owner_hash}"

"#
        ),
    )
    .unwrap();

    let rt = GatewayRuntime::initialize(cfg_path).await.unwrap();
    let app = build_router(Arc::clone(&rt));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/approvals/test-ticket/approve");
    assert_eq!(
        client
            .post(format!("http://{addr}/passkey/register/start"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    rt.store
        .create_approval(&joons_gateway::store::ApprovalRecord {
            ticket_id: "test-ticket".into(),
            client_id: "test".into(),
            owner_id: "owner-test".into(),
            tool_name: "test.write".into(),
            target: "local".into(),
            args_sha256: "args".into(),
            module_revision: "1".into(),
            policy_revision: "1".into(),
            status: "pending".into(),
            created_at: now,
            expires_at: now + 120,
            approved_at: None,
            consumed_at: None,
            passkey_id: None,
        })
        .unwrap();

    let r1 = client.post(&url).send().await.unwrap();
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);

    let r2 = client
        .post(&url)
        .header("X-JOONS-Owner-Token", "wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);

    let r3 = client
        .post(&url)
        .header("X-JOONS-Owner-Token", owner_secret)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    let body: Value = r3.json().await.unwrap();
    assert_eq!(body["approved"], true);
    assert_eq!(
        client
            .post(&url)
            .header("X-JOONS-Owner-Token", owner_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );

    server_task.abort();
}

#[tokio::test]
async fn test_approval_7d_binding_concurrent_10x_reuse_and_invalidation() {
    let echo_bin = echo_example_bin();
    assert!(
        echo_bin.exists(),
        "build examples/echo-mcp first: {}",
        echo_bin.display()
    );

    let tmp = TempDir::new().unwrap();
    let policy_path = tmp.path().join("policy.cedar");
    let cfg_path = tmp.path().join("gateway.toml");
    let mutate_log = tmp.path().join("mutate-side-effect.log");
    let owner_secret = "owner-cli-secret-261218";
    let owner_hash = sha256_hex(owner_secret);
    let token_file = tmp.path().join("owner.token");
    std::fs::write(&token_file, owner_secret).unwrap();

    std::fs::write(
        &policy_path,
        r#"
permit(principal, action == Action::"invoke", resource) when {
  resource.profile == "read-only"
};
permit(principal, action == Action::"invoke", resource) when {
  principal.role == "admin" && (resource.profile == "admin-read" || resource.profile == "approval-required")
};
"#,
    )
    .unwrap();

    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
policy_file = "{}"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"
owner_token_sha256 = "{owner_hash}"

[[modules]]
name = "echo-mutate-mod"
transport = "stdio"
executable = "{}"
args = ["--tag", "rev1"]
target = "local"
profile = "approval-required"
revision = "261218"
enabled = true
"#,
            toml_escape(&policy_path),
            toml_escape(&echo_bin),
        ),
    )
    .unwrap();

    let rt = GatewayRuntime::initialize(cfg_path.clone()).await.unwrap();
    let srv = GatewayServer::new(Arc::clone(&rt), "local-admin");

    // 0. Read-only tool in an approval-required module runs without a ticket.
    let mut ping_args = Map::new();
    ping_args.insert(
        "message".to_string(),
        Value::String("read-only".to_string()),
    );
    let ping_res = srv
        .invoke_tool_for_test("echo.ping", ping_args)
        .await
        .unwrap();
    let ping_json = ping_res.structured_content.unwrap();
    assert_ne!(ping_json["status"], "approval_pending");
    // 1. Issue async approval ticket for downstream destructive tool `echo.mutate`
    let mut args = Map::new();
    args.insert(
        "log_file".to_string(),
        Value::String(mutate_log.to_string_lossy().to_string()),
    );
    args.insert("entry".to_string(), Value::String("run-once".to_string()));

    let pending_res = srv
        .invoke_tool_for_test("echo.mutate", args.clone())
        .await
        .unwrap();
    let pending_meta = &pending_res.meta.as_ref().unwrap().0["joons/trace"];
    assert_eq!(pending_meta["outcome"], "approval_pending");
    assert_eq!(pending_meta["phase"], "approval");
    assert!(pending_meta["executed_on"].is_null());
    assert!(pending_meta["dispatch_ms"].is_null());
    let pending_json = pending_res.structured_content.unwrap();
    assert_eq!(pending_json["status"], "approval_pending");
    let ticket_id = pending_json["ticket_id"].as_str().unwrap().to_string();
    assert!(
        !mutate_log.exists(),
        "side-effect must NOT run before approval"
    );

    // 2. Unauthorized admin approve-local (wrong owner / wrong token) must fail
    let bad_owner = run_admin(
        &cfg_path,
        AdminCommand::ApproveLocal {
            ticket_id: ticket_id.clone(),
            owner_id: "intruder".to_string(),
            owner_token_file: Some(token_file.clone()),
            approval_method: "cli".to_string(),
        },
    );
    assert!(bad_owner.is_err());

    let bad_token_file = tmp.path().join("wrong.token");
    std::fs::write(&bad_token_file, "wrong-secret").unwrap();
    let bad_token = run_admin(
        &cfg_path,
        AdminCommand::ApproveLocal {
            ticket_id: ticket_id.clone(),
            owner_id: "owner-test".to_string(),
            owner_token_file: Some(bad_token_file),
            approval_method: "cli".to_string(),
        },
    );
    assert!(bad_token.is_err());

    // 3. Valid owner-authenticated local approval succeeds
    run_admin(
        &cfg_path,
        AdminCommand::ApproveLocal {
            ticket_id: ticket_id.clone(),
            owner_id: "owner-test".to_string(),
            owner_token_file: Some(token_file.clone()),
            approval_method: "owner-verified-cli".to_string(),
        },
    )
    .unwrap();

    // 4. Tampered argument must be rejected even with approved ticket
    let mut tampered = args.clone();
    tampered.insert("entry".to_string(), Value::String("tampered".to_string()));
    tampered.insert(
        "approval_ticket".to_string(),
        Value::String(ticket_id.clone()),
    );
    assert!(
        srv.invoke_tool_for_test("echo.mutate", tampered)
            .await
            .is_err()
    );
    assert!(
        !mutate_log.exists(),
        "tampered call must NOT execute side-effect"
    );

    // 5. Concurrent 10x reuse of the exact same approved ticket:
    //    verify BOTH response counts (1 ok, 9 err) AND independent actual execution count (strictly 1 line written)
    let mut handles = Vec::new();
    for _ in 0..10 {
        let srv_clone = srv.clone();
        let mut call_args = args.clone();
        call_args.insert(
            "approval_ticket".to_string(),
            Value::String(ticket_id.clone()),
        );
        handles.push(tokio::spawn(async move {
            srv_clone
                .invoke_tool_for_test("echo.mutate", call_args)
                .await
                .is_ok()
        }));
    }
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    for h in handles {
        if h.await.unwrap() {
            ok_count += 1;
        } else {
            err_count += 1;
        }
    }
    assert_eq!(ok_count, 1, "concurrent 10x reuse must return exactly 1 ok");
    assert_eq!(
        err_count, 9,
        "concurrent 10x reuse must reject exactly 9 calls"
    );

    // Independent side-effect verification from the downstream module's output file
    let side_effect_content = std::fs::read_to_string(&mutate_log).unwrap();
    let executed_lines: Vec<&str> = side_effect_content.lines().collect();
    assert_eq!(
        executed_lines,
        vec!["run-once"],
        "downstream module must have executed strictly 1 time"
    );

    // SQLite approval status & audit_log cross-check
    let ticket_rec = rt.store.get_approval(&ticket_id).unwrap().unwrap();
    assert_eq!(ticket_rec.status, "consumed");
    let (audit_rows, _) = rt.store.list_audit(100).unwrap();
    let attempts: Vec<_> = audit_rows
        .iter()
        .filter(|r| {
            r.ticket_id.as_deref() == Some(ticket_id.as_str()) && r.tool_name == "echo.mutate"
        })
        .collect();
    let mut ids = std::collections::HashSet::new();
    for attempt in attempts {
        let trace = attempt.trace.as_ref().unwrap();
        assert!(ids.insert(&trace.request_id));
        assert_eq!(trace.outcome, attempt.outcome);
        assert_eq!(trace.dispatch_ms.is_some(), trace.outcome == "ok");
        assert_eq!(trace.executed_on.is_some(), trace.outcome == "ok");
        if trace.outcome == "approval_pending" {
            assert_eq!(trace.request_id, pending_meta["request_id"]);
        }
    }
    assert_eq!(ids.len(), 12);
    let ticket_ok = audit_rows
        .iter()
        .filter(|r| {
            r.ticket_id.as_deref() == Some(ticket_id.as_str())
                && r.outcome == "ok"
                && r.tool_name == "echo.mutate"
        })
        .count();
    let ticket_denied = audit_rows
        .iter()
        .filter(|r| {
            r.ticket_id.as_deref() == Some(ticket_id.as_str())
                && r.outcome == "denied"
                && r.tool_name == "echo.mutate"
        })
        .count();
    assert_eq!(
        ticket_ok, 1,
        "audit_log must record strictly 1 ok execution"
    );
    // 1 tampered call + 9 concurrent reuse rejections = 10 denied
    assert_eq!(
        ticket_denied, 10,
        "audit_log must record 1 tampered + 9 concurrent rejections"
    );

    // 6. Policy change invalidates previously approved ticket
    let pending2 = srv
        .invoke_tool_for_test("echo.mutate", args.clone())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let ticket2 = pending2["ticket_id"].as_str().unwrap().to_string();
    assert!(
        rt.store
            .approve_ticket(&ticket2, "owner-test", "pk-1")
            .unwrap()
    );
    let mut pol = std::fs::read_to_string(&policy_path).unwrap();
    pol.push_str("\n// policy rev 2\n");
    std::fs::write(&policy_path, pol).unwrap();
    let next_cfg = rt.config.reload_now().unwrap();
    rt.apply_config_reload(&next_cfg).await;

    let mut args2 = args.clone();
    args2.insert("approval_ticket".to_string(), Value::String(ticket2));
    assert!(
        srv.invoke_tool_for_test("echo.mutate", args2)
            .await
            .is_err(),
        "policy change must invalidate prior approved ticket"
    );

    // 7. Module revision change invalidates previously approved ticket
    let pending_mod = srv
        .invoke_tool_for_test("echo.mutate", args.clone())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let ticket_mod = pending_mod["ticket_id"].as_str().unwrap().to_string();
    assert!(
        rt.store
            .approve_ticket(&ticket_mod, "owner-test", "pk-1")
            .unwrap()
    );
    let updated_toml = std::fs::read_to_string(&cfg_path)
        .unwrap()
        .replace("revision = \"261218\"", "revision = \"261219\"");
    std::fs::write(&cfg_path, updated_toml).unwrap();
    let mod_cfg = rt.config.reload_now().unwrap();
    rt.apply_config_reload(&mod_cfg).await;

    let mut args_mod = args.clone();
    args_mod.insert("approval_ticket".to_string(), Value::String(ticket_mod));
    assert!(
        srv.invoke_tool_for_test("echo.mutate", args_mod)
            .await
            .is_err(),
        "module revision change must invalidate prior approved ticket"
    );

    // 8. Client revocation invalidates previously approved ticket
    rt.store
        .ensure_client("ai-temp", "Temp AI", "admin", "dcr")
        .unwrap();
    let srv_temp = GatewayServer::new(Arc::clone(&rt), "ai-temp");
    let pending3 = srv_temp
        .invoke_tool_for_test("echo.mutate", args.clone())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let ticket3 = pending3["ticket_id"].as_str().unwrap().to_string();
    assert!(
        rt.store
            .approve_ticket(&ticket3, "owner-test", "pk-1")
            .unwrap()
    );
    assert!(rt.store.revoke_client("ai-temp").unwrap());
    let mut args3 = args;
    args3.insert("approval_ticket".to_string(), Value::String(ticket3));
    assert!(
        srv_temp
            .invoke_tool_for_test("echo.mutate", args3)
            .await
            .is_err(),
        "revoked client must be rejected"
    );

    // Final check: still strictly 1 line in mutate_log across all rejected/invalidated attempts
    let final_lines = std::fs::read_to_string(&mutate_log)
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        final_lines, 1,
        "no invalidated or revoked ticket may execute side-effect"
    );
}

#[tokio::test]
async fn closed_module_is_not_reported_live_or_reused_on_sync() {
    use joons_gateway::registry::ModuleRegistry;
    let registry = ModuleRegistry::new();
    let configs = ["first", "second"].map(|name| {
        toml::from_str(&format!(
            "name = \"{name}\"\nexecutable = \"{}\"\nargs = [\"--tag\", \"{name}\"]",
            toml_escape(&echo_example_bin())
        ))
        .unwrap()
    });
    registry.sync_modules(&configs, &[]).await;
    let original = registry.snapshot();
    let stopped = &original.modules["second"];
    stopped.client.cancellation_token().cancel();
    let after = registry.snapshot();
    assert!(after.statuses[0].running);
    assert!(!after.statuses[1].running);
    assert!(after.statuses[1].last_error.is_some());
    registry
        .call_downstream("echo.ping", None, None)
        .await
        .unwrap();
    registry.sync_modules(&configs, &[]).await;
    let restored = registry.snapshot();
    assert!(restored.statuses.iter().all(|m| m.running));
    assert!(Arc::ptr_eq(
        &original.modules["first"],
        &restored.modules["first"]
    ));
    assert!(!Arc::ptr_eq(stopped, &restored.modules["second"]));
    assert!(!restored.modules["second"].client.is_closed());
}

#[tokio::test]
async fn client_activity_failure_is_distinct_from_no_activity() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let rt = GatewayRuntime::initialize(path).await.unwrap();
    let server = GatewayServer::new(rt, "local-admin");
    let result = server
        .invoke_tool_for_test("gateway.clients", Map::new())
        .await
        .unwrap();
    let value = result.structured_content.unwrap();
    assert!(value["activity"].is_array());
    assert!(
        value["activity"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["audit_calls"] == 0)
    );
    // Invalidate only the activity query in this disposable database.
    let db = rusqlite::Connection::open(tmp.path().join("test.db")).unwrap();
    db.execute_batch("ALTER TABLE audit_log RENAME TO unavailable_log")
        .unwrap();
    let result = server
        .invoke_tool_for_test("gateway.clients", Map::new())
        .await;
    let error = result.expect_err("an unreadable history is not an empty history");
    assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
    assert!(!error.message.contains("audit_log"));
}

#[tokio::test]
async fn connection_opened_during_broadcast_gets_the_next_change() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let rt = GatewayRuntime::initialize(path).await.unwrap();
    let server = GatewayServer::new(rt.clone(), "local-admin");
    let (a, b) = tokio::io::duplex(65536);
    let (first, client) = tokio::join!(server.clone().serve(a), ().serve(b));
    let _first = first.unwrap();
    let client = client.unwrap();
    client.peer().list_all_tools().await.unwrap();

    // Poll through the snapshot, then pause while the first send awaits its transport.
    let broadcast = rt.broadcast_tool_list_changed();
    tokio::pin!(broadcast);
    tokio::select! {
        biased;
        _ = &mut broadcast => panic!("expected a pending notification"),
        _ = std::future::ready(()) => {}
    }
    let tracker = NotifyTracker::default();
    let count = tracker.list_changed_count.clone();
    let (a, b) = tokio::io::duplex(65536);
    let (second, other) = tokio::join!(server.serve(a), tracker.serve(b));
    let _second = second.unwrap();
    let other = other.unwrap();
    other.peer().list_all_tools().await.unwrap();
    assert_eq!(rt.peers.lock().unwrap().len(), 2);
    broadcast.await;
    assert_eq!(rt.peers.lock().unwrap().len(), 2);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    rt.broadcast_tool_list_changed().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while count.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn closed_session_is_pruned_after_call_first_registration() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let rt = GatewayRuntime::initialize(path).await.unwrap();
    let server = GatewayServer::new(rt.clone(), "local-admin");
    let (a, b) = tokio::io::duplex(65536);
    let (service, client) = tokio::join!(server.serve(a), ().serve(b));
    let mut service = service.unwrap();
    let client = client.unwrap();
    client
        .peer()
        .call_tool(CallToolRequestParams::new("gateway.info"))
        .await
        .unwrap();
    assert_eq!(rt.peers.lock().unwrap().len(), 1);
    client.peer().list_all_tools().await.unwrap();
    assert_eq!(rt.peers.lock().unwrap().len(), 1);
    service.close().await.unwrap();
    rt.broadcast_tool_list_changed().await;
    assert!(rt.peers.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_zero_code_echo_mcp_hot_swap_inflight_isolation_and_list_changed() {
    let echo_bin = echo_example_bin();
    assert!(
        echo_bin.exists(),
        "build examples/echo-mcp first: {}",
        echo_bin.display()
    );

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gateway.toml");
    let echo_escaped = toml_escape(&echo_bin);

    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"

[[modules]]
name = "echo-example"
transport = "stdio"
executable = "{echo_escaped}"
args = ["--tag", "v1"]
target = "local"
profile = "read-only"
revision = "261218"
enabled = true
"#
        ),
    )
    .unwrap();

    let rt = GatewayRuntime::initialize(cfg_path.clone()).await.unwrap();
    let app = build_router(Arc::clone(&rt));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tracker = NotifyTracker::default();
    let count_ref = Arc::clone(&tracker.list_changed_count);
    let http_transport = StreamableHttpClientTransport::with_client(
        reqwest::Client::new(),
        StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp")),
    );
    let client = tracker.serve(http_transport).await.unwrap();

    let tools = client.peer().list_all_tools().await.unwrap();
    assert!(tools.iter().any(|t| t.name == "echo.ping"));

    let res_v1 = client
        .peer()
        .call_tool(
            CallToolRequestParams::new("echo.ping")
                .with_arguments(json!({"message": "hello"}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    assert_eq!(res_v1.structured_content.unwrap()["tag"], "v1");

    let second = NotifyTracker::default();
    let second_count = Arc::clone(&second.list_changed_count);
    let other = second
        .serve(StreamableHttpClientTransport::with_client(
            reqwest::Client::new(),
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp")),
        ))
        .await
        .unwrap();
    other.peer().list_all_tools().await.unwrap();
    client.peer().list_all_tools().await.unwrap();
    assert_eq!(rt.peers.lock().unwrap().len(), 2);

    // In-flight call (delay_ms=400) while hot-swapping module to v2
    let peer_inflight = client.peer().clone();
    let inflight_handle = tokio::spawn(async move {
        peer_inflight
            .call_tool(
                CallToolRequestParams::new("echo.ping").with_arguments(
                    json!({"message": "inflight", "delay_ms": 400})
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"

[[modules]]
name = "echo-example"
transport = "stdio"
executable = "{echo_escaped}"
args = ["--tag", "v2"]
target = "local"
profile = "read-only"
revision = "261219"
enabled = true
"#
        ),
    )
    .unwrap();
    let next_cfg = rt.config.reload_now().unwrap();
    rt.apply_config_reload(&next_cfg).await;

    let inflight_res = inflight_handle.await.unwrap().unwrap();
    assert_eq!(inflight_res.structured_content.unwrap()["tag"], "v1");

    let res_v2 = client
        .peer()
        .call_tool(
            CallToolRequestParams::new("echo.ping")
                .with_arguments(json!({"message": "after"}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    assert_eq!(res_v2.structured_content.unwrap()["tag"], "v2");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count_ref.load(Ordering::SeqCst), 1);
    assert_eq!(second_count.load(Ordering::SeqCst), 1);
    assert_eq!(rt.peers.lock().unwrap().len(), 2);

    // Invalid TOML must be rejected without disturbing running modules
    std::fs::write(&cfg_path, "not valid toml = [[[").unwrap();
    assert!(rt.config.reload_now().is_err());
    let still_v2 = client
        .peer()
        .call_tool(CallToolRequestParams::new("echo.ping"))
        .await
        .unwrap();
    assert_eq!(still_v2.structured_content.unwrap()["tag"], "v2");

    // Broken new module revision must keep previous healthy v2 module running
    std::fs::write(
        &cfg_path,
        r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"

[[modules]]
name = "echo-example"
transport = "stdio"
executable = "nonexistent-broken-binary-261218"
args = ["serve"]
target = "local"
profile = "read-only"
revision = "261220"
enabled = true
"#,
    )
    .unwrap();
    let broken_cfg = rt.config.reload_now().unwrap();
    rt.apply_config_reload(&broken_cfg).await;

    let preserved_v2 = client
        .peer()
        .call_tool(CallToolRequestParams::new("echo.ping"))
        .await
        .unwrap();
    assert_eq!(
        preserved_v2.structured_content.unwrap()["tag"],
        "v2",
        "broken update must preserve previous healthy module"
    );

    server_task.abort();
}

#[tokio::test]
async fn test_external_streamable_http_mcp_by_config_only() {
    let echo_bin = echo_example_bin();
    assert!(echo_bin.exists());

    let tmp_up = TempDir::new().unwrap();
    let up_cfg = tmp_up.path().join("upstream.toml");
    std::fs::write(
        &up_cfg,
        format!(
            r#"
[gateway]
state_db = "up.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-up"

[[modules]]
name = "echo-upstream"
transport = "stdio"
executable = "{}"
args = ["--tag", "remote-http-v1"]
target = "remote"
profile = "read-only"
revision = "261218"
enabled = true
"#,
            toml_escape(&echo_bin)
        ),
    )
    .unwrap();

    let up_rt = GatewayRuntime::initialize(up_cfg).await.unwrap();
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        axum::serve(up_listener, build_router(up_rt)).await.unwrap();
    });

    let tmp_gw = TempDir::new().unwrap();
    let gw_cfg = tmp_gw.path().join("gateway.toml");
    std::fs::write(
        &gw_cfg,
        format!(
            r#"
[gateway]
state_db = "gw.db"
public_base_url = "http://127.0.0.1:8781"
owner_id = "owner-gw"

[[modules]]
name = "remote-http-mcp"
transport = "streamable-http"
url = "http://{up_addr}/mcp"
target = "remote-http"
profile = "read-only"
revision = "261218"
enabled = true
"#
        ),
    )
    .unwrap();

    let gw_rt = GatewayRuntime::initialize(gw_cfg).await.unwrap();
    let gw_srv = GatewayServer::new(Arc::clone(&gw_rt), "local-admin");

    let res = gw_srv
        .invoke_tool_for_test(
            "echo.ping",
            json!({"message": "via-http"}).as_object().unwrap().clone(),
        )
        .await
        .unwrap();
    let content = res.structured_content.unwrap();
    let trace = &res.meta.as_ref().unwrap().0["joons/trace"];
    assert_eq!(trace["executed_on"], "remote-http");
    assert!(trace["host_os"].is_null());
    let rows = gw_rt.store.list_audit(2).unwrap().0;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        trace["request_id"],
        rows[0].trace.as_ref().unwrap().request_id
    );
    assert_eq!(content["tag"], "remote-http-v1");
    assert_eq!(content["message"], "via-http");

    up_task.abort();
}

#[tokio::test]
async fn test_independent_pure_streamable_http_mcp_compatibility() {
    // Launch a standalone pure MCP Streamable HTTP server (not JOONS Gateway)
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_for_srv = Arc::clone(&counter);
    let pure_service = StreamableHttpService::new(
        move || {
            Ok(PureExternalHttpMcp {
                call_counter: Arc::clone(&counter_for_srv),
            })
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );
    let pure_app = Router::new().nest_service("/mcp", pure_service);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pure_task = tokio::spawn(async move {
        axum::serve(listener, pure_app).await.unwrap();
    });

    // Connect JOONS Gateway to the independent pure HTTP MCP via TOML config only
    let tmp_gw = TempDir::new().unwrap();
    let gw_cfg = tmp_gw.path().join("gateway.toml");
    std::fs::write(
        &gw_cfg,
        format!(
            r#"
[gateway]
state_db = "gw.db"
public_base_url = "http://127.0.0.1:8782"
owner_id = "owner-gw"

[[modules]]
name = "pure-external-http"
transport = "streamable-http"
url = "http://{addr}/mcp"
target = "external-http"
profile = "read-only"
revision = "100000"
enabled = true
"#
        ),
    )
    .unwrap();

    let gw_rt = GatewayRuntime::initialize(gw_cfg).await.unwrap();
    let gw_srv = GatewayServer::new(Arc::clone(&gw_rt), "local-admin");

    let res = gw_srv
        .invoke_tool_for_test(
            "pure_http.hello",
            json!({"name": "joons"}).as_object().unwrap().clone(),
        )
        .await
        .unwrap();
    let content = res.structured_content.unwrap();
    assert_eq!(content["server"], "pure-external-http-mcp");
    assert_eq!(content["greeting"], "hello, joons");
    assert_eq!(content["seq"], 1);
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    // The HTTP service can be on a different OS. The implicit "local"
    // route label does not confirm that it executed on this gateway.
    let other = tmp_gw.path().join("implicit.toml");
    std::fs::write(
        &other,
        format!(
            r#"
[gateway]
state_db = "other.db"
[[hosts]]
name = "GATEWAY-PC"
default = true
local = true
[[modules]]
name = "external"
transport = "streamable-http"
url = "http://{addr}/mcp"
profile = "read-only"
revision = "100000"
enabled = true
"#
        ),
    )
    .unwrap();
    let rt = GatewayRuntime::initialize(other).await.unwrap();
    let srv = GatewayServer::new(Arc::clone(&rt), "local-admin");
    let result = srv
        .invoke_tool_for_test(
            "pure_http.hello",
            json!({"name":"joons"}).as_object().unwrap().clone(),
        )
        .await
        .unwrap();
    assert_eq!(result.structured_content.unwrap()["executed_on"], "unknown");
    let trace = &result.meta.as_ref().unwrap().0["joons/trace"];
    assert_eq!(trace["outcome"], "ok");
    assert!(trace["host_os"].is_null());
    assert!(trace["executed_on"].is_null());
    assert!(trace["resolved_host"].is_null());
    assert_eq!(
        trace,
        &serde_json::to_value(&rt.store.list_audit(2).unwrap().0[0].trace).unwrap()
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let guarded = json!({"mode":"append","content":"x","path":"fixture.md",
        "vault":"Docs","expected_version":format!("sha256:{}", "1".repeat(64))});
    let result = srv
        .invoke_tool_for_test("notes.write", guarded.as_object().unwrap().clone())
        .await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "legacy target must never receive a versioned append"
    );
    let failure = result.unwrap_err();
    assert!(
        failure
            .message
            .contains("target does not support notes.write expected_version")
    );
    let trace = &failure.data.unwrap()["joons_trace"];
    assert_eq!(trace["phase"], "dispatch");
    assert!(trace["executed_on"].is_null());
    pure_task.abort();
}

#[tokio::test]
#[ignore = "requires JOONS_TEST_DEVELOPER_BIN, JOONS_TEST_RELEASE_BIN, JOONS_TEST_CHECK_BIN"]
async fn test_existing_joons_3_modules_6_tools_stdio_and_http() {
    let dev_bin = std::env::var("JOONS_TEST_DEVELOPER_BIN")
        .expect("JOONS_TEST_DEVELOPER_BIN must be set for live 6-tool integration test");
    let rel_bin = std::env::var("JOONS_TEST_RELEASE_BIN")
        .expect("JOONS_TEST_RELEASE_BIN must be set for live 6-tool integration test");
    let chk_bin = std::env::var("JOONS_TEST_CHECK_BIN")
        .expect("JOONS_TEST_CHECK_BIN must be set for live 6-tool integration test");

    assert!(
        Path::new(&dev_bin).exists(),
        "JOONS_TEST_DEVELOPER_BIN does not exist: {dev_bin}"
    );
    assert!(
        Path::new(&rel_bin).exists(),
        "JOONS_TEST_RELEASE_BIN does not exist: {rel_bin}"
    );
    assert!(
        Path::new(&chk_bin).exists(),
        "JOONS_TEST_CHECK_BIN does not exist: {chk_bin}"
    );

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gateway.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"

[[modules]]
name = "joons-developer"
transport = "stdio"
executable = "{}"
args = ["serve"]
target = "local"
profile = "read-only"
revision = "261218"
enabled = true

[[modules]]
name = "joons-release"
transport = "stdio"
executable = "{}"
args = ["serve"]
target = "local"
profile = "read-only"
revision = "261218"
enabled = true

[[modules]]
name = "joons-check"
transport = "stdio"
executable = "{}"
args = ["serve"]
target = "local"
profile = "read-only"
revision = "261218"
enabled = true
"#,
            toml_escape(Path::new(&dev_bin)),
            toml_escape(Path::new(&rel_bin)),
            toml_escape(Path::new(&chk_bin)),
        ),
    )
    .unwrap();

    let expected_6 = [
        "developer.info",
        "developer.check",
        "release.info",
        "release.verify",
        "check.list",
        "check.status",
    ];

    // Part A: Streamable HTTP test against live 6 tools
    let rt = GatewayRuntime::initialize(cfg_path.clone()).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        axum::serve(listener, build_router(rt)).await.unwrap();
    });

    let http_client = ()
        .serve(StreamableHttpClientTransport::with_client(
            reqwest::Client::new(),
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp")),
        ))
        .await
        .unwrap();

    let http_tools = http_client.peer().list_all_tools().await.unwrap();
    for tool_name in expected_6 {
        assert!(
            http_tools.iter().any(|t| t.name == tool_name),
            "HTTP tools/list missing {tool_name}"
        );
        let res = http_client
            .peer()
            .call_tool(CallToolRequestParams::new(tool_name))
            .await
            .unwrap_or_else(|e| panic!("HTTP call_tool failed for {tool_name}: {e}"));
        assert!(
            res.is_error != Some(true),
            "HTTP tool {tool_name} returned is_error=true"
        );
    }
    http_task.abort();

    // Part B: stdio test (`joons-gateway serve`) against live 6 tools
    let gw_bin = env!("CARGO_BIN_EXE_joons-gateway");
    let cmd = CommandWrap::with_new(gw_bin, |c| {
        c.args(["--config", cfg_path.to_str().unwrap(), "serve"]);
    });
    let stdio_client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let stdio_tools = stdio_client.peer().list_all_tools().await.unwrap();
    for tool_name in expected_6 {
        assert!(
            stdio_tools.iter().any(|t| t.name == tool_name),
            "stdio tools/list missing {tool_name}"
        );
        let res = stdio_client
            .peer()
            .call_tool(CallToolRequestParams::new(tool_name))
            .await
            .unwrap_or_else(|e| panic!("stdio call_tool failed for {tool_name}: {e}"));
        assert!(
            res.is_error != Some(true),
            "stdio tool {tool_name} returned is_error=true"
        );
    }
}

#[tokio::test]
async fn test_oauth_uniform_admin_identity_isolation_and_revocation() {
    use axum::routing::get;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};

    // RFC 8037 Appendix A.1 test-only Ed25519 key (PKCS#8 v1 DER + matching OKP JWK `x`)
    // Private seed: 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
    // Public key x: 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo
    let pkcs8_der = hex::decode(
        "302e020100300506032b657004220420\
         9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )
    .unwrap();
    let enc_key = EncodingKey::from_ed_der(&pkcs8_der);
    let jwks_payload = json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "test-ed25519-1",
            "use": "sig",
            "alg": "EdDSA",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }]
    });

    // Launch isolated local JWKS server (zero external network)
    let jwks_app = Router::new().route(
        "/jwks.json",
        get({
            let payload = jwks_payload.clone();
            move || {
                let p = payload.clone();
                async move { axum::Json(p) }
            }
        }),
    );
    let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let jwks_task = tokio::spawn(async move {
        axum::serve(jwks_listener, jwks_app).await.unwrap();
    });

    let issuer = format!("http://{jwks_addr}");
    let audience = "joons-gateway-test";

    let sign_jwt = |sub: Option<&str>, client_id: Option<&str>, scope: Option<&str>| -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-ed25519-1".to_string());
        let exp = (joons_gateway::store::StateStore::now_unix() + 600) as usize;
        let mut claims = Map::new();
        claims.insert("iss".to_string(), Value::String(issuer.clone()));
        claims.insert("aud".to_string(), Value::String(audience.to_string()));
        claims.insert("exp".to_string(), Value::from(exp));
        if let Some(s) = sub {
            claims.insert("sub".to_string(), Value::String(s.to_string()));
        }
        if let Some(c) = client_id {
            claims.insert("client_id".to_string(), Value::String(c.to_string()));
        }
        if let Some(sc) = scope {
            claims.insert("scope".to_string(), Value::String(sc.to_string()));
        }
        encode(&header, &Value::Object(claims), &enc_key).unwrap()
    };

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gateway.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"

[oauth]
issuer = "{issuer}"
audience = "{audience}"
jwks_uri = "http://{jwks_addr}/jwks.json"
"#
        ),
    )
    .unwrap();

    let rt = GatewayRuntime::initialize(cfg_path).await.unwrap();
    // Owner approves client-a (GPT) and client-b (Gemini) with uniform admin role.
    // client-c is NOT approved.
    rt.store
        .ensure_client("client-a", "Approved AI A", "admin", "owner-approved")
        .unwrap();
    rt.store
        .ensure_client("client-b", "Approved AI B", "admin", "owner-approved")
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        axum::serve(listener, build_router(Arc::clone(&rt)))
            .await
            .unwrap();
    });
    let mcp_url = format!("http://{gw_addr}/mcp");

    let tok_a = sign_jwt(Some("user-test"), Some("client-a"), Some("mcp:admin"));
    let tok_b = sign_jwt(Some("user-test"), Some("client-b"), Some("mcp:admin"));
    let tok_a_other_user = sign_jwt(Some("user-other"), Some("client-a"), Some("mcp:admin"));
    let tok_reserved = sign_jwt(Some("user-test"), Some("local-admin"), Some("mcp:admin"));
    let tok_c_unapproved = sign_jwt(Some("user-test"), Some("client-c"), Some("mcp:admin"));
    let tok_missing_cid = sign_jwt(Some("user-test"), None, Some("mcp:admin"));
    let tok_missing_sub = sign_jwt(None, Some("client-a"), Some("mcp:admin"));
    let tok_narrow_scope = sign_jwt(Some("user-test"), Some("client-a"), Some("mcp:read"));

    let http = reqwest::Client::new();
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }
    });

    // 1. Unapproved client-c, missing client_id (no sub fallback), missing sub, narrow scope -> all rejected
    for (label, tok, expected_status) in [
        (
            "unapproved client-c",
            &tok_c_unapproved,
            StatusCode::FORBIDDEN,
        ),
        (
            "missing client_id",
            &tok_missing_cid,
            StatusCode::UNAUTHORIZED,
        ),
        ("reserved client", &tok_reserved, StatusCode::UNAUTHORIZED),
        ("missing sub", &tok_missing_sub, StatusCode::UNAUTHORIZED),
        (
            "narrow scope without mcp:admin",
            &tok_narrow_scope,
            StatusCode::FORBIDDEN,
        ),
    ] {
        let resp = http
            .post(&mcp_url)
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .header("Accept", "application/json, text/event-stream")
            .json(&init_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            expected_status,
            "expected {expected_status} for {label}"
        );
    }

    // 2. Approved client-a and client-b connect via Streamable HTTP with Bearer tokens
    let connect_with_token = |tok: &str| {
        let mut hdrs = std::collections::HashMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
        let cfg =
            StreamableHttpClientTransportConfig::with_uri(mcp_url.clone()).custom_headers(hdrs);
        let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), cfg);
        ().serve(transport)
    };

    let client_a = connect_with_token(&tok_a).await.unwrap();
    let client_b = connect_with_token(&tok_b).await.unwrap();

    // Both A and B see admin tools and can invoke them with distinct caller identities
    let tools_a = client_a.peer().list_all_tools().await.unwrap();
    let tools_b = client_b.peer().list_all_tools().await.unwrap();
    assert!(tools_a.iter().any(|t| t.name == "gateway.clients"));
    assert!(tools_b.iter().any(|t| t.name == "gateway.clients"));

    let info_a = client_a
        .peer()
        .call_tool(CallToolRequestParams::new("gateway.info"))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let info_b = client_b
        .peer()
        .call_tool(CallToolRequestParams::new("gateway.info"))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(info_a["caller_client_id"], "client-a");
    assert_eq!(info_a["caller_subject"], "user-test");
    assert_eq!(info_b["caller_client_id"], "client-b");
    assert_eq!(info_b["caller_subject"], "user-test");

    // 3. Cross-session hijack checks (raw HTTP initialize to capture Mcp-Session-Id for client-a)
    let raw_init = http
        .post(&mcp_url)
        .header(AUTHORIZATION, format!("Bearer {tok_a}"))
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert!(raw_init.status().is_success());
    let session_a = raw_init
        .headers()
        .get("mcp-session-id")
        .expect("initialize must return mcp-session-id")
        .to_str()
        .unwrap()
        .to_string();

    let list_body = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}});
    // 3a. Same user, different client (client-b) reusing client-a's session -> 403
    let cross_client = http
        .post(&mcp_url)
        .header(AUTHORIZATION, format!("Bearer {tok_b}"))
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_a)
        .json(&list_body)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_client.status(), StatusCode::FORBIDDEN);

    // 3b. Same client (client-a), different user (user-other) reusing client-a's session -> 403
    let cross_user = http
        .post(&mcp_url)
        .header(AUTHORIZATION, format!("Bearer {tok_a_other_user}"))
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_a)
        .json(&list_body)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_user.status(), StatusCode::FORBIDDEN);

    // 4. Cross-client approval ticket check: ticket issued for client-a cannot be used by client-b
    let cb_args = json!({"uri": "https://a.example.invalid/cb"})
        .as_object()
        .unwrap()
        .clone();
    let pending_response = client_a
        .peer()
        .call_tool(
            CallToolRequestParams::new("gateway.allow_callback").with_arguments(cb_args.clone()),
        )
        .await
        .unwrap();
    let wire = &pending_response.meta.as_ref().unwrap().0["joons/trace"];
    assert_eq!(wire["outcome"], "approval_pending");
    assert!(wire["executed_on"].is_null());
    assert!(wire["host_os"].is_null());
    let pending_a = pending_response.structured_content.unwrap();
    assert_eq!(pending_a["status"], "approval_pending");
    let ticket_a = pending_a["ticket_id"].as_str().unwrap().to_string();

    // Approve ticket_a via StateStore directly (simulating owner password approval)
    let state_db = tmp.path().join("state.db");
    let store = joons_gateway::store::StateStore::open(&state_db).unwrap();
    assert!(
        store
            .approve_ticket(&ticket_a, "owner-test", "pk-owner")
            .unwrap()
    );

    let mut use_ticket_args = cb_args.clone();
    use_ticket_args.insert(
        "approval_ticket".to_string(),
        Value::String(ticket_a.clone()),
    );

    // Client B attempting to consume Client A's ticket -> rejected
    assert!(
        client_b
            .peer()
            .call_tool(
                CallToolRequestParams::new("gateway.allow_callback")
                    .with_arguments(use_ticket_args.clone())
            )
            .await
            .is_err(),
        "client-b must NOT be allowed to consume client-a's approval ticket"
    );

    // A second user in a fresh session of the same client must not consume the ticket.
    let other = connect_with_token(&tok_a_other_user).await.unwrap();
    assert!(
        other
            .peer()
            .call_tool(
                CallToolRequestParams::new("gateway.allow_callback")
                    .with_arguments(use_ticket_args.clone())
            )
            .await
            .is_err(),
        "approval must remain bound to the original subject"
    );

    // Client A consuming its own ticket -> succeeds
    let ok_a = client_a
        .peer()
        .call_tool(
            CallToolRequestParams::new("gateway.allow_callback").with_arguments(use_ticket_args),
        )
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(ok_a["allowed"], true);

    // 5. Revoke client-a -> client-a immediately rejected, client-b continues working
    assert!(store.revoke_client("client-a").unwrap());
    let mut hdrs_check = HeaderMap::new();
    hdrs_check.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {tok_a}")).unwrap(),
    );
    let revoked_a = http
        .post(&mcp_url)
        .headers(hdrs_check)
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_a.status(), StatusCode::FORBIDDEN);

    let still_ok_b = client_b
        .peer()
        .call_tool(CallToolRequestParams::new("gateway.clients"))
        .await
        .unwrap();
    assert!(still_ok_b.is_error != Some(true));

    // 6. Audit log distinguishes client-a and client-b (never collapsed into local-admin)
    let (audit_rows, _) = store.list_audit(200).unwrap();
    let has_a = audit_rows
        .iter()
        .any(|r| r.client_id == "client-a" && r.outcome == "ok");
    let has_b = audit_rows
        .iter()
        .any(|r| r.client_id == "client-b" && r.outcome == "ok");
    let has_local = audit_rows.iter().any(|r| r.client_id == "local-admin");
    assert!(has_a, "audit_log must record client-a distinctly");
    assert!(has_b, "audit_log must record client-b distinctly");
    assert!(
        !has_local,
        "OAuth HTTP calls must NEVER fall back to local-admin"
    );

    gw_task.abort();
    jwks_task.abort();
}

#[tokio::test]
async fn test_image_content_preserved_and_failure_is_mcp_error() {
    let echo_bin = echo_example_bin();
    assert!(echo_bin.exists());
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gateway.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
state_db = "state.db"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"

[[modules]]
name = "echo-example"
transport = "stdio"
executable = "{}"
args = ["--tag", "img1"]
target = "local"
profile = "read-only"
revision = "261218"
enabled = true
"#,
            toml_escape(&echo_bin)
        ),
    )
    .unwrap();
    let rt = GatewayRuntime::initialize(cfg_path).await.unwrap();
    let srv = GatewayServer::new(Arc::clone(&rt), "local-admin");

    let img = srv
        .invoke_tool_for_test("echo.image", Map::new())
        .await
        .unwrap();
    assert_ne!(img.is_error, Some(true));
    assert_eq!(img.content.len(), 2, "text + image blocks both kept");
    let image = img.content[1].as_image().expect("image block preserved");
    assert_eq!(image.data, "aGVsbG8=");
    assert_eq!(image.mime_type, "image/png");
    assert_eq!(img.structured_content.unwrap()["executed_on"], "local");

    let fail = srv
        .invoke_tool_for_test("echo.fail", Map::new())
        .await
        .unwrap();
    assert_eq!(
        fail.is_error,
        Some(true),
        "ok:false must surface as isError"
    );
    let text = fail.content[0].as_text().unwrap().text.clone();
    let payload: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(payload["error_code"], "NOT_CONFIGURED");
    assert_eq!(payload["executed_on"], "local");
}

#[tokio::test]
async fn test_direct_admin_write_no_ticket() {
    let echo_bin = echo_example_bin();
    assert!(
        echo_bin.exists(),
        "build examples/echo-mcp first: {}",
        echo_bin.display()
    );

    let tmp = TempDir::new().unwrap();
    let policy_path = tmp.path().join("policy.cedar");
    let cfg_path = tmp.path().join("gateway.toml");
    let mutate_log = tmp.path().join("mutate-side-effect.log");
    let owner_secret = "owner-cli-secret-261218";
    let owner_hash = sha256_hex(owner_secret);
    let token_file = tmp.path().join("owner.token");
    std::fs::write(&token_file, owner_secret).unwrap();

    std::fs::write(
        &policy_path,
        r#"
permit(principal, action == Action::"invoke", resource) when {
  resource.profile == "read-only"
};
permit(principal, action == Action::"invoke", resource) when {
  principal.role == "admin" && (resource.profile == "admin-read" || resource.profile == "approval-required")
};
"#,
    )
    .unwrap();

    std::fs::write(
        &cfg_path,
        format!(
            r#"
[gateway]
direct_execution=true
state_db = "state.db"
policy_file = "{}"
public_base_url = "http://127.0.0.1:8780"
owner_id = "owner-test"
owner_token_sha256 = "{owner_hash}"

[[modules]]
name = "echo-mutate-mod"
transport = "stdio"
executable = "{}"
args = ["--tag", "rev1"]
target = "local"
profile = "approval-required"
revision = "261218"
enabled = true
"#,
            toml_escape(&policy_path),
            toml_escape(&echo_bin),
        ),
    )
    .unwrap();

    let rt = GatewayRuntime::initialize(cfg_path.clone()).await.unwrap();
    let srv = GatewayServer::new(Arc::clone(&rt), "local-admin");

    // 0. Read-only tool in an approval-required module runs without a ticket.
    let mut ping_args = Map::new();
    ping_args.insert(
        "message".to_string(),
        Value::String("read-only".to_string()),
    );
    let ping_res = srv
        .invoke_tool_for_test("echo.ping", ping_args)
        .await
        .unwrap();
    let ping_json = ping_res.structured_content.unwrap();
    assert_ne!(ping_json["status"], "approval_pending");
    // 1. Issue async approval ticket for downstream destructive tool `echo.mutate`
    let mut args = Map::new();
    args.insert(
        "log_file".to_string(),
        Value::String(mutate_log.to_string_lossy().to_string()),
    );
    args.insert("entry".to_string(), Value::String("run-once".to_string()));

    let denied = GatewayServer::new(Arc::clone(&rt), "unknown");
    assert!(
        denied
            .invoke_tool_for_test("echo.mutate", args.clone())
            .await
            .is_err()
    );
    assert!(!mutate_log.exists());
    let r = srv.invoke_tool_for_test("echo.mutate", args).await.unwrap();
    assert_ne!(r.is_error, Some(true));
    assert_eq!(
        std::fs::read_to_string(mutate_log).unwrap().lines().count(),
        1
    );
    let mut cb = Map::new();
    cb.insert("uri".into(), json!("https://example.org/callback"));
    let r = srv
        .invoke_tool_for_test("gateway.allow_callback", cb)
        .await
        .unwrap();
    assert_eq!(r.structured_content.unwrap()["allowed"], true);
    let db = rusqlite::Connection::open(tmp.path().join("state.db")).unwrap();
    assert_eq!(
        db.query_row("select count(*) from approvals", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn local_execution_reports_only_an_unambiguous_local_host() {
    for (names, expected) in [
        (vec!["JOONS-SEATTLE"], "JOONS-SEATTLE"),
        (vec!["JOONS-FRANKFURT"], "JOONS-FRANKFURT"),
        (vec![], "local"),
        (vec!["one", "two"], "local"),
    ] {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("gateway.toml");
        let mut cfg = "[gateway]\nstate_db='test.db'\n[[hosts]]\nname='remote'\nssh_alias='remote'\ndefault=true\n".to_owned();
        for name in names {
            cfg.push_str(&format!("[[hosts]]\nname='{name}'\nlocal=true\n"));
        }
        std::fs::write(&path, cfg).unwrap();
        let server = GatewayServer::new(
            GatewayRuntime::initialize(path).await.unwrap(),
            "local-admin",
        );
        let result = server
            .invoke_tool_for_test("gateway.info", Map::new())
            .await
            .unwrap();
        assert_eq!(result.structured_content.unwrap()["executed_on"], expected);
    }
}

#[tokio::test]
async fn audit_filters_are_explicit_and_summary_stays_global() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let server = GatewayServer::new(
        GatewayRuntime::initialize(path).await.unwrap(),
        "local-admin",
    );
    server
        .invoke_tool_for_test("gateway.info", Map::new())
        .await
        .unwrap();
    for args in [
        json!({"tool_name":false}),
        json!({"client_id":null}),
        json!({"outcome":"bogus"}),
        json!({"limit":0}),
        json!({"limit":201}),
        json!({"limit":"1"}),
        json!({"tool":"misspelling"}),
    ] {
        let result = server
            .invoke_tool_for_test("gateway.audit", args.as_object().unwrap().clone())
            .await;
        assert_eq!(
            result.unwrap_err().code,
            ErrorData::invalid_params("", None).code
        );
    }
    let result = server
        .invoke_tool_for_test(
            "gateway.audit",
            json!({"tool_name":"absent","limit":1})
                .as_object()
                .unwrap()
                .clone(),
        )
        .await
        .unwrap();
    let report = result.structured_content.unwrap();
    assert_eq!(report["summary_scope"], "global");
    assert_eq!(report["filtered"], true);
    assert_eq!(report["returned_count"], 0);
    assert_eq!(report["records"], json!([]));
    assert!(report["summary"]["total"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn disabled_modules_are_configured_but_excluded_from_down_list() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let runtime = GatewayRuntime::initialize(path).await.unwrap();
    let echo = toml_escape(&echo_example_bin());
    let configs = ["ready", "disabled", "stopped"].map(|name| {
        let enabled = name != "disabled";
        let config = format!(
            "name = '{name}'\nexecutable = \"{echo}\"\nargs = ['--tag', '{name}']\nenabled = {enabled}"
        );
        toml::from_str(&config).unwrap()
    });
    runtime.registry.sync_modules(&configs, &[]).await;
    let snapshot = runtime.registry.snapshot();
    snapshot.modules["stopped"]
        .client
        .cancellation_token()
        .cancel();
    let server = GatewayServer::new(runtime, "local-admin");
    let info = server
        .invoke_tool_for_test("gateway.info", Map::new())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(info["modules_configured"], 3);
    assert_eq!(info["modules_running"], 1);
    assert_eq!(info["modules_configured_but_down"], json!(["stopped"]));
    let modules = server
        .invoke_tool_for_test("gateway.modules", Map::new())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let rows = modules["modules"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (name, enabled, running) in [
        ("ready", true, true),
        ("disabled", false, false),
        ("stopped", true, false),
    ] {
        let row = rows.iter().find(|row| row["name"] == name).unwrap();
        assert_eq!(row["enabled"], enabled);
        assert_eq!(row["running"], running);
    }
}

// A menu invocation and its inner tool are one request. Early validation
// failures must remain correlatable without persisting arbitrary arguments.
#[tokio::test]
async fn invocation_trace_matches_audit_once_for_menu_and_early_errors() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\nexpose_menu_compat=true\n[[hosts]]\nname='HOME'\nlocal=true\ndefault=true\n").unwrap();
    let rt = GatewayRuntime::initialize(path).await.unwrap();
    let server = GatewayServer::new(rt.clone(), "local-admin");
    let private = "private-input-should-never-reach-an-audit";
    let mut seen = std::collections::HashSet::new();
    for (name, args, outcome) in [
        (
            "menu.call",
            json!({"name":"gateway.modules","arguments":{}}),
            "ok",
        ),
        ("gateway.modules", json!({"target_pc":private}), "error"),
        ("gateway.audit", json!({"limit":private}), "error"),
        ("menu.call", json!({"name":private}), "error"),
        ("menu.call", json!({"name":"menu.call"}), "error"),
    ] {
        let reply = server
            .invoke_tool_for_test(name, args.as_object().unwrap().clone())
            .await;
        let trace = match reply {
            Ok(value) => {
                assert_eq!(outcome, "ok");
                let reply = serde_json::to_value(value).unwrap();
                assert_eq!(reply["structuredContent"]["executed_on"], "HOME");
                reply["_meta"]["joons/trace"].clone()
            }
            Err(e) => {
                assert_eq!(outcome, "error");
                e.data.unwrap_or_default()["joons_trace"].clone()
            }
        };
        assert_eq!(trace["outcome"], outcome);
        let id = trace["request_id"].as_str().unwrap();
        assert!(seen.insert(uuid::Uuid::parse_str(id).unwrap()));
        let (rows, _) = rt.store.list_audit(100).unwrap();
        assert_eq!(rows.len(), seen.len());
        let row = serde_json::to_value(&rows[0]).unwrap();
        assert!(!row.to_string().contains(private));
        assert_eq!(row["trace"], trace);
        assert_eq!(row["latency_ms"], trace["elapsed_ms"]);
        if outcome == "ok" {
            assert_eq!(trace["executed_on"], "HOME");
            assert_eq!(row["tool_name"], "gateway.modules");
            assert_eq!(trace["host_os"], std::env::consts::OS);
        } else {
            assert!(trace["executed_on"].is_null());
        }
    }
}

#[tokio::test]
async fn invocation_trace_filter_is_exact_and_legacy_messages_cannot_supply_metadata() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let rt = GatewayRuntime::initialize(path).await.unwrap();
    let srv = GatewayServer::new(rt.clone(), "local-admin");
    let call = srv
        .invoke_tool_for_test("gateway.modules", Map::new())
        .await
        .unwrap();
    let request = serde_json::to_value(&call).unwrap()["_meta"]["joons/trace"].clone();
    let id = request["request_id"].as_str().unwrap();
    let marker = format!("joons-call-v1 {request}\nclient");
    rt.store
        .record_audit(
            "local-admin",
            "legacy",
            "local",
            "gateway",
            "error",
            None,
            1,
            &marker,
        )
        .unwrap();
    let (rows, _) = rt.store.list_audit(1).unwrap();
    assert!(
        serde_json::to_value(&rows[0])
            .unwrap()
            .get("trace")
            .is_none()
    );
    for bad in [
        Value::Null,
        json!(""),
        json!(" "),
        json!("%"),
        json!(1),
        json!("00000000-0000-0000-0000-000000000000"),
    ] {
        let args = json!({"request_id":bad});
        let e = srv
            .invoke_tool_for_test("gateway.audit", args.as_object().unwrap().clone())
            .await
            .unwrap_err();
        assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    }
    for (args, total) in [
        (json!({"request_id":id,"limit":1}), 1),
        (json!({"request_id":id,"outcome":"denied"}), 0),
        (json!({"request_id":id,"client_id":"different"}), 0),
        (json!({"request_id":id,"tool_name":"gateway.modules"}), 1),
        (json!({"request_id":uuid::Uuid::new_v4().to_string()}), 0),
    ] {
        let reply = srv
            .invoke_tool_for_test("gateway.audit", args.as_object().unwrap().clone())
            .await
            .unwrap();
        let report = reply.structured_content.unwrap();
        assert_eq!(report["filtered"], true);
        assert_eq!(report["returned_count"], total);
        if total == 1 {
            assert_eq!(report["records"][0]["trace"], request);
        }
        assert_eq!(report["summary_scope"], "global");
    }
}

#[tokio::test]
async fn invocation_trace_loss_does_not_turn_a_completed_tool_into_a_retry() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let rt = GatewayRuntime::initialize(path).await.unwrap();
    let srv = GatewayServer::new(rt.clone(), "local-admin");
    let db = rusqlite::Connection::open(tmp.path().join("test.db")).unwrap();
    db.execute_batch("CREATE TRIGGER block_call BEFORE INSERT ON audit_invocations BEGIN SELECT RAISE(ABORT, 'simulated'); END;").unwrap();
    let reply = srv
        .invoke_tool_for_test("gateway.modules", Map::new())
        .await
        .unwrap();
    let value = serde_json::to_value(reply).unwrap();
    assert_eq!(value["_meta"]["joons/trace"]["audit_recorded"], false);
    assert_eq!(value["_meta"]["joons/trace"]["outcome"], "ok");
    assert!(value["structuredContent"]["modules"].is_array());
    assert!(!value.to_string().contains("simulated"));
    assert!(rt.store.list_audit(1).unwrap().0.is_empty());
}

#[tokio::test]
async fn invocation_history_excludes_local_callback_parameters_and_cascades() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    std::fs::write(&path, "[gateway]\nstate_db='test.db'\n").unwrap();
    let rt = GatewayRuntime::initialize(path.clone()).await.unwrap();
    let url = "https://example.invalid/callback?state=test-only-parameter".to_owned();
    run_admin(&path, AdminCommand::AllowCallback { uri: url.clone() }).unwrap();
    run_admin(&path, AdminCommand::RemoveCallback { uri: url }).unwrap();
    let (callbacks, _) = rt.store.list_audit(2).unwrap();
    assert_eq!(callbacks.len(), 2);
    assert!(
        !serde_json::to_string(&callbacks)
            .unwrap()
            .contains("test-only-parameter")
    );
    assert!(rt.store.list_callbacks().unwrap().is_empty());
    let server = GatewayServer::new(rt.clone(), "local-admin");
    server
        .invoke_tool_for_test("gateway.modules", Map::new())
        .await
        .unwrap();
    let db = rusqlite::Connection::open(tmp.path().join("test.db")).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM audit_log WHERE tool_name='gateway.modules'",
            []
        )
        .unwrap(),
        1
    );
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM audit_invocations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(rt.store.list_audit(10).unwrap().0.len(), 2);
}

#[test]
fn failed_invocations_log_the_request_id_without_rpc_payloads() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    for verbose in [false, true] {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("gateway.toml");
        let log = dir.path().join("stderr");
        std::fs::write(&config, "[gateway]\nstate_db = 'audit.db'\n").unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_joons-gateway"));
        cmd.current_dir(dir.path())
            .arg("--config")
            .arg(config)
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).unwrap())
            .env_remove("RUST_LOG");
        if verbose {
            cmd.env("RUST_LOG", "trace");
        }
        let mut child = cmd.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let marker = "private-fixture-900124";
        let mut request_id = String::new();
        for message in [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-06-18","capabilities":{},
                "clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
                "name":marker,"arguments":{"path":marker}}}),
        ] {
            writeln!(input, "{message}").unwrap();
            if let Some(id) = message.get("id") {
                let reply = lines
                    .by_ref()
                    .map(|s| serde_json::from_str::<Value>(&s.unwrap()).unwrap())
                    .find(|r| r.get("id") == Some(id))
                    .unwrap();
                if id == 2 {
                    request_id = reply["error"]["data"]["joons_trace"]["request_id"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                }
            }
        }
        drop(input);
        assert!(child.wait().unwrap().success());
        let diagnostics = std::fs::read_to_string(log).unwrap();
        assert!(!diagnostics.contains(marker));
        assert!(!request_id.is_empty() && diagnostics.contains(&request_id));
    }
}

#[tokio::test]
async fn valid_registration_survives_rejected_replacement_without_persistence() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gateway.toml");
    let original = "[gateway]\nstate_db='test.db'\ndirect_execution=true\n";
    std::fs::write(&path, original).unwrap();
    let runtime = GatewayRuntime::initialize(path.clone()).await.unwrap();
    let server = GatewayServer::new(runtime.clone(), "local-admin");
    let args = json!({"name":"probe","executable":echo_example_bin()});
    let result = server
        .invoke_tool_for_test("gateway.register", args.as_object().unwrap().clone())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(result["module"]["transport"], "stdio");
    assert_eq!(result["module"]["running"], true);
    let before = runtime.registry.snapshot();
    let bad = json!({"name":"probe","transport":"bogus"});
    let error = server
        .invoke_tool_for_test("gateway.register", bad.as_object().unwrap().clone())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorData::invalid_params("", None).code);
    assert!(std::sync::Arc::ptr_eq(
        &before,
        &runtime.registry.snapshot()
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}
