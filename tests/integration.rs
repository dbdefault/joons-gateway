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
        Ok(ListToolsResult::with_all_items(vec![tool]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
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
async fn test_passkey_registration_requires_owner_auth() {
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

[webauthn]
rp_id = "localhost"
rp_origin = "http://localhost:8780"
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
    let url = format!("http://{addr}/passkey/register/start");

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
    assert!(body["publicKey"]["challenge"].is_string());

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
            passkey_id: "cli".to_string(),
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
            passkey_id: "cli".to_string(),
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
            passkey_id: "owner-verified-cli".to_string(),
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
    assert!(
        count_ref.load(Ordering::SeqCst) >= 1,
        "expected tools/list_changed notification on hot swap"
    );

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
