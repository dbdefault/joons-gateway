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
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, RegisterPublicKeyCredential};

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

    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_protected_resource),
        )
        .route("/passkey/register/start", post(passkey_register_start))
        .route("/passkey/register/finish", post(passkey_register_finish))
        .route("/approvals/{ticket_id}", get(get_approval_status))
        .route(
            "/approvals/{ticket_id}/passkey/start",
            post(approval_passkey_start),
        )
        .route(
            "/approvals/{ticket_id}/passkey/finish",
            post(approval_passkey_finish),
        )
        .merge(protected_mcp)
        .with_state(runtime)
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
            &format!("missing mcp:admin scope; {}", caller.audit_identity_tag()),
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
                &format!(
                    "inactive or unauthorized client; {}",
                    caller.audit_identity_tag()
                ),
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
                &format!(
                    "unapproved or unregistered client; {}",
                    caller.audit_identity_tag()
                ),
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
            &format!("{}; {}", err, caller.audit_identity_tag()),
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

fn load_owner_passkeys(
    runtime: &GatewayRuntime,
    owner_id: &str,
) -> Result<Vec<Passkey>, GatewayError> {
    let raw_list = runtime.store.list_passkeys_for_owner(owner_id)?;
    raw_list
        .into_iter()
        .map(|s| {
            serde_json::from_str::<Passkey>(&s)
                .map_err(|e| GatewayError::Storage(format!("corrupt passkey record: {e}")))
        })
        .collect()
}

async fn passkey_register_start(
    State(runtime): State<Arc<GatewayRuntime>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let owner_id = match verify_owner_header(&runtime, &headers, "passkey.register_start") {
        Ok(id) => id,
        Err(resp) => return resp.into_response(),
    };
    let existing = match load_owner_passkeys(&runtime, &owner_id) {
        Ok(list) => list,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };
    match runtime.passkeys.start_registration(&owner_id, &existing) {
        Ok(ccr) => (StatusCode::OK, Json(json!(ccr))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn passkey_register_finish(
    State(runtime): State<Arc<GatewayRuntime>>,
    headers: HeaderMap,
    Json(reg): Json<RegisterPublicKeyCredential>,
) -> impl IntoResponse {
    let owner_id = match verify_owner_header(&runtime, &headers, "passkey.register_finish") {
        Ok(id) => id,
        Err(resp) => return resp.into_response(),
    };
    match runtime.passkeys.finish_registration(&owner_id, &reg) {
        Ok(passkey) => {
            let cred_id = hex::encode(passkey.cred_id());
            let json_str = match serde_json::to_string(&passkey) {
                Ok(s) => s,
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
            };
            if let Err(err) = runtime.store.save_passkey(&cred_id, &owner_id, &json_str) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": err.to_string() })),
                )
                    .into_response();
            }
            let _ = runtime.store.record_audit(
                &owner_id,
                "passkey.register_finish",
                "local",
                "gateway-http",
                "ok",
                None,
                0,
                &format!("registered credential_id={cred_id}"),
            );
            (
                StatusCode::OK,
                Json(json!({ "registered": true, "credential_id": cred_id })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn approval_passkey_start(
    State(runtime): State<Arc<GatewayRuntime>>,
    Path(ticket_id): Path<String>,
) -> impl IntoResponse {
    let rec = match runtime.store.get_approval(&ticket_id) {
        Ok(Some(r)) if r.status == "pending" => r,
        Ok(Some(_)) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "ticket is not pending" })),
            )
                .into_response();
        }
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "ticket not found" })),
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
    };
    let passkeys = match load_owner_passkeys(&runtime, &rec.owner_id) {
        Ok(list) => list,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };
    match runtime.passkeys.start_approval_auth(&ticket_id, &passkeys) {
        Ok(rcr) => (StatusCode::OK, Json(json!(rcr))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn approval_passkey_finish(
    State(runtime): State<Arc<GatewayRuntime>>,
    Path(ticket_id): Path<String>,
    Json(auth): Json<PublicKeyCredential>,
) -> impl IntoResponse {
    let rec = match runtime.store.get_approval(&ticket_id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "ticket not found" })),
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
    };
    match runtime.passkeys.finish_approval_auth(&ticket_id, &auth) {
        Ok(cred_id) => {
            match runtime
                .store
                .approve_ticket(&ticket_id, &rec.owner_id, &cred_id)
            {
                Ok(true) => {
                    let _ = runtime.store.record_audit(
                        &rec.owner_id,
                        "passkey.approve_ticket",
                        &rec.target,
                        "gateway-http",
                        "ok",
                        Some(&ticket_id),
                        0,
                        &format!("approved via passkey_id={cred_id}"),
                    );
                    (
                    StatusCode::OK,
                    Json(json!({ "ticket_id": ticket_id, "approved": true, "passkey_id": cred_id })),
                )
                    .into_response()
                }
                Ok(false) => (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "ticket expired or already processed" })),
                )
                    .into_response(),
                Err(err) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": err.to_string() })),
                )
                    .into_response(),
            }
        }
        Err(err) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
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
        while let Ok(next_cfg) = rx.recv().await {
            rt_reload.apply_config_reload(&next_cfg).await;
        }
    });

    let router = build_router(runtime);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!(address = %listen, "JOONS Gateway HTTP server listening");
    axum::serve(listener, router)
        .await
        .map_err(|e| GatewayError::InvalidRequest(format!("http server failed: {e}")))
}
