use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::warn;
use uuid::Uuid;

use crate::config::NtfySection;
use crate::error::GatewayError;
use crate::store::{ApprovalRecord, StateStore};

/// Canonicalizes a JSON value (sorted object keys recursively) and returns its SHA-256 hex digest.
/// Changing any argument key or value invalidates any previously approved ticket.
pub fn canonical_args_sha256(value: &Value) -> String {
    let canonical = canonicalize(value);
    let serialized = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&serialized);
    hex::encode(digest)
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalResponse {
    pub status: String,
    pub ticket_id: String,
    pub expires_at: i64,
    pub approval_url: String,
    pub tool_name: String,
    pub target: String,
    pub message: String,
}

#[derive(Clone)]
pub struct ApprovalManager {
    store: Arc<StateStore>,
    http_client: reqwest::Client,
}

impl ApprovalManager {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self {
            store,
            http_client: reqwest::Client::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enforce_or_issue(
        &self,
        supplied_ticket: Option<&str>,
        client_id: &str,
        owner_id: &str,
        tool_name: &str,
        target: &str,
        args_without_ticket: &Value,
        module_revision: &str,
        policy_revision: &str,
        ttl_secs: u64,
        public_base_url: &str,
        ntfy: &NtfySection,
    ) -> Result<Option<PendingApprovalResponse>, GatewayError> {
        let args_hash = canonical_args_sha256(args_without_ticket);

        if let Some(ticket_id) = supplied_ticket {
            let consumed = self.store.consume_approved_ticket(
                ticket_id,
                client_id,
                owner_id,
                tool_name,
                target,
                &args_hash,
                module_revision,
                policy_revision,
            )?;
            if consumed {
                return Ok(None);
            }
            let existing = self.store.get_approval(ticket_id)?;
            let reason = match existing {
                None => "unknown approval ticket".to_string(),
                Some(rec) if rec.status == "consumed" => {
                    "approval ticket has already been consumed (single-use)".to_string()
                }
                Some(rec) if rec.status == "denied" => "approval ticket was denied".to_string(),
                Some(rec) if rec.status == "revoked" => {
                    "approval ticket was invalidated by client revocation".to_string()
                }
                Some(rec) if rec.status == "expired" || rec.expires_at < StateStore::now_unix() => {
                    "approval ticket has expired".to_string()
                }
                Some(rec) if rec.status == "pending" => {
                    "approval ticket is still pending password confirmation".to_string()
                }
                Some(_) => {
                    "approval ticket does not match client, owner, tool, target, arguments, module revision, or policy revision"
                        .to_string()
                }
            };
            return Err(GatewayError::ApprovalRejected(reason));
        }

        let now = StateStore::now_unix();
        let expires_at = now + ttl_secs as i64;
        let ticket_id = format!("apr_{}", Uuid::new_v4().simple());
        let record = ApprovalRecord {
            ticket_id: ticket_id.clone(),
            client_id: client_id.to_string(),
            owner_id: owner_id.to_string(),
            tool_name: tool_name.to_string(),
            target: target.to_string(),
            args_sha256: args_hash,
            module_revision: module_revision.to_string(),
            policy_revision: policy_revision.to_string(),
            status: "pending".to_string(),
            created_at: now,
            expires_at,
            approved_at: None,
            consumed_at: None,
            passkey_id: None,
        };
        self.store.create_approval(&record)?;

        let approval_url = format!(
            "{}/approvals/{}",
            public_base_url.trim_end_matches('/'),
            ticket_id
        );

        if !ntfy.server_url.is_empty() && !ntfy.topic.is_empty() {
            let url = format!("{}/{}", ntfy.server_url.trim_end_matches('/'), ntfy.topic);
            let body = format!(
                "JOONS Gateway approval required\nOwner: {owner_id}\nClient: {client_id}\nTool: {tool_name}\nTarget: {target}\nTicket: {ticket_id}\nURL: {approval_url}"
            );
            let client = self.http_client.clone();
            tokio::spawn(async move {
                if let Err(err) = client
                    .post(&url)
                    .header("Title", "JOONS Gateway Approval")
                    .header("Priority", "high")
                    .body(body)
                    .send()
                    .await
                {
                    warn!(error = %err, "failed to deliver ntfy approval notification");
                }
            });
        }

        Ok(Some(PendingApprovalResponse {
            status: "approval_pending".to_string(),
            ticket_id,
            expires_at,
            approval_url,
            tool_name: tool_name.to_string(),
            target: target.to_string(),
            message: "Password approval required. Approve the ticket and re-submit the exact same request with approval_ticket.".to_string(),
        }))
    }
}
