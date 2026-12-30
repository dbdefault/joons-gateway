use std::path::Path;

use crate::auth::verify_owner_token_str;
use clap::Subcommand;
use serde_json::json;

use crate::config::GatewayFileConfig;
use crate::error::GatewayError;
use crate::store::StateStore;
use crate::{BUILD_COMMIT, MODULE, PRODUCT, REVISION};

#[derive(Subcommand)]
pub enum AdminCommand {
    /// Print gateway build and state database summary.
    Info,
    /// List registered AI clients and allowed OAuth callbacks.
    Clients,
    /// Register or seed an AI client directly from the local server.
    AddClient {
        client_id: String,
        #[arg(long, default_value = "admin")]
        role: String,
        #[arg(long, default_value = "pre-registered")]
        mode: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Revoke an AI client (mode: client, approvals, or restore).
    Revoke {
        client_id: String,
        #[arg(long, default_value = "client")]
        mode: String,
    },
    /// Allow an OAuth callback URI directly from the local server.
    AllowCallback { uri: String },
    /// Remove an allowed OAuth callback URI directly from the local server.
    RemoveCallback { uri: String },
    /// Inspect recent audit records and summary counters.
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        client_id: Option<String>,
        #[arg(long)]
        tool_name: Option<String>,
        #[arg(long)]
        outcome: Option<String>,
        /// Exact lowercase UUID v4 from gateway response metadata.
        #[arg(long)]
        request_id: Option<String>,
    },
    /// Approve a pending ticket locally with independent owner token verification and audit logging.
    ApproveLocal {
        ticket_id: String,
        /// Owner identifier matching gateway.owner_id.
        #[arg(long)]
        owner_id: String,
        /// Path to a server-local owner token file (or set JOONS_OWNER_TOKEN env var).
        #[arg(long)]
        owner_token_file: Option<std::path::PathBuf>,
        #[arg(long, default_value = "local-owner-cli")]
        approval_method: String,
    },
    /// Invalidate all unused pending/approved tickets (failover promotion guard).
    InvalidateApprovals,
}

fn verify_owner_token(
    expected_sha256: Option<&str>,
    token_file: Option<&Path>,
) -> Result<(), GatewayError> {
    let raw_token = if let Some(path) = token_file {
        std::fs::read_to_string(path).map_err(|e| {
            GatewayError::Unauthorized(format!(
                "failed to read owner token file '{}': {e}",
                path.display()
            ))
        })?
    } else {
        std::env::var("JOONS_OWNER_TOKEN").map_err(|_| {
            GatewayError::Unauthorized(
                "owner authentication required: provide --owner-token-file or JOONS_OWNER_TOKEN"
                    .to_string(),
            )
        })?
    };
    verify_owner_token_str(expected_sha256, &raw_token)
}
pub fn run_admin(config_path: &Path, cmd: AdminCommand) -> Result<(), GatewayError> {
    let cfg = GatewayFileConfig::load(config_path)?;
    let store = StateStore::open(&cfg.gateway.state_db)?;

    match cmd {
        AdminCommand::Info => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "product": PRODUCT,
                    "module": MODULE,
                    "revision": REVISION,
                    "commit": BUILD_COMMIT,
                    "state_db": cfg.gateway.state_db,
                    "owner_id": cfg.gateway.owner_id,
                    "modules_configured": cfg.modules.len(),
                    "approval_ttl_secs": cfg.gateway.approval_ttl_secs,
                    "stats": store.stats().ok()
                }))
                .unwrap()
            );
        }
        AdminCommand::Clients => {
            let clients = store.list_clients()?;
            let callbacks = store.list_callbacks()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "clients": clients,
                    "activity": store.client_activity().unwrap_or_default(),
                    "allowed_callbacks": callbacks
                }))
                .unwrap()
            );
        }
        AdminCommand::AddClient {
            client_id,
            role,
            mode,
            name,
        } => {
            let display = name.unwrap_or_else(|| client_id.clone());
            store.ensure_client(&client_id, &display, &role, &mode)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "added": true,
                    "client_id": client_id,
                    "role": role,
                    "mode": mode
                }))
                .unwrap()
            );
        }
        AdminCommand::Revoke { client_id, mode } => {
            let (revoked, invalidated) = store.revoke_client_mode(&client_id, &mode)?;
            let _ = store.record_audit(
                &cfg.gateway.owner_id,
                "admin.revoke",
                "local",
                "gateway-cli",
                "ok",
                None,
                0,
                &format!("revoked client_id={client_id}"),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "client_id": client_id,
                    "mode": mode,
                    "found": revoked,
                    "approvals_invalidated": invalidated
                }))
                .unwrap()
            );
        }
        AdminCommand::AllowCallback { uri } => {
            store.allow_callback(&uri, "local-admin-cli")?;
            let _ = store.record_audit(
                &cfg.gateway.owner_id,
                "admin.allow_callback",
                "local",
                "gateway-cli",
                "ok",
                None,
                0,
                "allowed callback",
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "allowed": true,
                    "uri": uri
                }))
                .unwrap()
            );
        }
        AdminCommand::RemoveCallback { uri } => {
            let removed = store.remove_callback(&uri)?;
            let _ = store.record_audit(
                &cfg.gateway.owner_id,
                "admin.remove_callback",
                "local",
                "gateway-cli",
                "ok",
                None,
                0,
                if removed {
                    "removed callback"
                } else {
                    "callback was absent"
                },
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "uri": uri,
                    "removed": removed
                }))
                .unwrap()
            );
        }
        AdminCommand::Audit {
            limit,
            client_id,
            tool_name,
            outcome,
            request_id,
        } => {
            let (records, summary) = store.list_audit_matching(
                limit,
                client_id.as_deref(),
                tool_name.as_deref(),
                outcome.as_deref(),
                request_id.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "summary": summary,
                    "records": records
                }))
                .unwrap()
            );
        }
        AdminCommand::ApproveLocal {
            ticket_id,
            owner_id,
            owner_token_file,
            approval_method,
        } => {
            if cfg.gateway.direct_execution || owner_id != cfg.gateway.owner_id {
                let _ = store.record_audit(
                    &owner_id,
                    "admin.approve_local",
                    "local",
                    "gateway-cli",
                    "denied",
                    Some(&ticket_id),
                    0,
                    "owner_id mismatch",
                );
                return Err(GatewayError::Unauthorized(
                    "owner_id does not match configured gateway.owner_id".to_string(),
                ));
            }
            if let Err(err) = verify_owner_token(
                cfg.effective_owner_token_sha256().as_deref(),
                owner_token_file.as_deref(),
            ) {
                let _ = store.record_audit(
                    &owner_id,
                    "admin.approve_local",
                    "local",
                    "gateway-cli",
                    "denied",
                    Some(&ticket_id),
                    0,
                    &err.to_string(),
                );
                return Err(err);
            }
            let approved = store.approve_ticket(&ticket_id, &owner_id, &approval_method)?;
            let _ = store.record_audit(
                &owner_id,
                "admin.approve_local",
                "local",
                "gateway-cli",
                if approved { "ok" } else { "denied" },
                Some(&ticket_id),
                0,
                if approved {
                    "owner-authenticated local approval succeeded"
                } else {
                    "ticket missing, expired, or not pending"
                },
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ticket_id": ticket_id,
                    "owner_id": owner_id,
                    "approved": approved
                }))
                .unwrap()
            );
        }
        AdminCommand::InvalidateApprovals => {
            let invalidated = store.invalidate_all_unused_approvals()?;
            let _ = store.record_audit(
                &cfg.gateway.owner_id,
                "admin.invalidate_approvals",
                "local",
                "gateway-cli",
                "ok",
                None,
                0,
                &format!("invalidated={invalidated}"),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "invalidated": invalidated
                }))
                .unwrap()
            );
        }
    }
    Ok(())
}
