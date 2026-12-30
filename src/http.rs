use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tracing::info;
use url::Url;

use crate::auth::verify_owner_token_str;
use crate::error::GatewayError;
use crate::server::{GatewayRuntime, GatewayServer};
use crate::{BUILD_COMMIT, MODULE, PRODUCT, REVISION};

/// Validates HTTP bind safety before opening a listening socket.
/// OAuth-disabled development mode may only bind to loopback and use a localhost public_base_url.
pub fn validate_http_bind_security(
    runtime: &GatewayRuntime,
    listen: SocketAddr,
) -> Result<(), GatewayError> {
    if !runtime.oauth.is_enabled() {
        if !listen.ip().is_loopback() {
            return Err(GatewayError::Config(format!(
                "refusing to bind non-loopback address '{}' while OAuth is disabled; configure [oauth] or bind 127.0.0.1 / [::1]",
                listen
            )));
        }
        let public_url = runtime.config.snapshot().gateway.public_base_url.clone();
        let parsed = Url::parse(&public_url).map_err(|e| {
            GatewayError::Config(format!(
                "invalid gateway.public_base_url '{public_url}': {e}"
            ))
        })?;
        let host = parsed.host_str().unwrap_or("");
        let is_local_host = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
        if !is_local_host {
            return Err(GatewayError::Config(format!(
                "refusing external public_base_url '{public_url}' while OAuth is disabled"
            )));
        }
    }
    Ok(())
}

pub fn build_router(runtime: Arc<GatewayRuntime>) -> Router {
    let rt_for_mcp = Arc::clone(&runtime);
    let mcp_service = StreamableHttpService::new(
        move || Ok(GatewayServer::new_http(Arc::clone(&rt_for_mcp))),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );

    let protected_mcp =
        Router::new()
            .nest_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                Arc::clone(&runtime),
                oauth_bearer_guard,
            ));

    let base = Router::new().route("/healthz", get(healthz)).route(
        "/.well-known/oauth-protected-resource",
        get(oauth_protected_resource),
    );
    let base = if runtime.direct_execution {
        base
    } else {
        base.route("/approvals/{ticket_id}", get(get_approval_status))
            .route(
                "/approvals/{ticket_id}/approve",
                post(approve_from_owner_service),
            )
    };
    base.merge(protected_mcp).with_state(runtime)
}

async fn oauth_bearer_guard(
    State(runtime): State<Arc<GatewayRuntime>>,
    mut request: Request,
    next: Next,
) -> impl IntoResponse {
    if !runtime.oauth.is_enabled() {
        return next.run(request).await;
    }

    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(token) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                "Bearer resource_metadata=\"/.well-known/oauth-protected-resource\"",
            )],
            Json(json!({ "error": "missing Bearer token" })),
        )
            .into_response();
    };

    let caller = match runtime.oauth.verify_bearer(token).await {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::UNAUTHORIZED,
                [(
                    header::WWW_AUTHENTICATE,
                    "Bearer error=\"invalid_token\", resource_metadata=\"/.well-known/oauth-protected-resource\"",
                )],
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    if !caller.has_scope("mcp:admin") {
        let _ = runtime.store.record_audit(
            &caller.client_id,
            "http.mcp",
            "local",
            "gateway-http",
            "denied",
            None,
            0,
            "missing mcp:admin scope",
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "insufficient_scope: mcp:admin required" })),
        )
            .into_response();
    }

    match runtime.store.get_client(&caller.client_id) {
        Ok(Some(rec)) if !rec.revoked && rec.role == "admin" => {}
        Ok(Some(_)) => {
            let _ = runtime.store.record_audit(
                &caller.client_id,
                "http.mcp",
                "local",
                "gateway-http",
                "denied",
                None,
                0,
                "inactive or unauthorized client",
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "client access denied" })),
            )
                .into_response();
        }
        Ok(None) => {
            let _ = runtime.store.record_audit(
                &caller.client_id,
                "http.mcp",
                "local",
                "gateway-http",
                "denied",
                None,
                0,
                "unapproved or unregistered client",
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "client is not approved by owner" })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    }

    let incoming_session_id = request
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    if let Some(ref sid) = incoming_session_id
        && let Err(err) = runtime.verify_session_caller(sid, &caller)
    {
        let _ = runtime.store.record_audit(
            &caller.client_id,
            "http.mcp",
            "local",
            "gateway-http",
            "denied",
            None,
            0,
            &err.to_string(),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    request.extensions_mut().insert(caller.clone());
    let response = next.run(request).await;

    if incoming_session_id.is_none()
        && let Some(new_sid) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
    {
        runtime.bind_session_caller(new_sid.to_string(), caller);
    }

    response
}

fn verify_owner_header(
    runtime: &GatewayRuntime,
    headers: &HeaderMap,
    action: &str,
) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let cfg = runtime.config.snapshot();
    let owner_id = cfg.gateway.owner_id.clone();
    let Some(raw) = headers
        .get("x-joons-owner-token")
        .and_then(|v| v.to_str().ok())
    else {
        let _ = runtime.store.record_audit(
            &owner_id,
            action,
            "local",
            "gateway-http",
            "denied",
            None,
            0,
            "missing X-JOONS-Owner-Token header",
        );
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "owner authentication required (X-JOONS-Owner-Token)" })),
        ));
    };
    if let Err(err) = verify_owner_token_str(cfg.effective_owner_token_sha256().as_deref(), raw) {
        let _ = runtime.store.record_audit(
            &owner_id,
            action,
            "local",
            "gateway-http",
            "denied",
            None,
            0,
            &err.to_string(),
        );
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        ));
    }
    Ok(owner_id)
}

async fn healthz(State(runtime): State<Arc<GatewayRuntime>>) -> impl IntoResponse {
    let reg = runtime.registry.snapshot();
    Json(json!({
        "status": "ok",
        "product": PRODUCT,
        "module": MODULE,
        "revision": REVISION,
        "commit": BUILD_COMMIT,
        "oauth_mode": runtime.oauth.mode_label(),
        "modules_running": reg.statuses.iter().filter(|m| m.running).count(),
        "modules_down": reg.statuses.iter().filter(|m| m.enabled && !m.running).count(),
        "downstream_tools": reg.tool_routes.len()
    }))
}

async fn oauth_protected_resource(State(runtime): State<Arc<GatewayRuntime>>) -> impl IntoResponse {
    let cfg = runtime.config.snapshot();
    let auth_servers: Vec<String> = if cfg.oauth.issuer.is_empty() {
        vec![]
    } else {
        vec![cfg.oauth.issuer.clone()]
    };
    Json(json!({
        "resource": cfg.gateway.public_base_url,
        "authorization_servers": auth_servers,
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:admin"]
    }))
}

async fn get_approval_status(
    State(runtime): State<Arc<GatewayRuntime>>,
    Path(ticket_id): Path<String>,
) -> impl IntoResponse {
    match runtime.store.get_approval(&ticket_id) {
        Ok(Some(rec)) => (StatusCode::OK, Json(json!(rec))).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "approval ticket not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

// Private endpoint. The owner service verifies a fresh password for this ticket.
// Never expose this route or its service credential through a public proxy.
async fn approve_from_owner_service(
    State(runtime): State<Arc<GatewayRuntime>>,
    Path(ticket_id): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let owner = match verify_owner_header(&runtime, &headers, "owner.approve") {
        Ok(owner) => owner,
        Err(r) => return r.into_response(),
    };
    let ok = match runtime
        .store
        .approve_ticket(&ticket_id, &owner, "owner-password")
    {
        Ok(ok) => ok,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let _ = runtime.store.record_audit(
        &owner,
        "owner.approve",
        "local",
        "gateway-http",
        if ok { "ok" } else { "denied" },
        Some(&ticket_id),
        0,
        "owner service decision",
    );
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::CONFLICT
        },
        Json(json!({"approved":ok})),
    )
        .into_response()
}

pub async fn serve_http(
    runtime: Arc<GatewayRuntime>,
    listen: SocketAddr,
) -> Result<(), GatewayError> {
    validate_http_bind_security(&runtime, listen)?;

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

    let router = build_router(runtime);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!(address = %listen, "JOONS Gateway HTTP server listening");
    axum::serve(listener, router)
        .await
        .map_err(|e| GatewayError::InvalidRequest(format!("http server failed: {e}")))
}
