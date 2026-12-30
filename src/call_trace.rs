//! Small, gateway-owned call metadata. Arguments, raw targets, downstream
//! error messages and response bodies never enter the audit description.
use std::time::Instant;

use rmcp::model::{CallToolResult, ContentBlock, ErrorCode, ErrorData};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::VerifiedCaller;
use crate::store::{AuditTrace, StateStore};

fn failure_code(result: &Result<CallToolResult, ErrorData>) -> &'static str {
    let payload;
    let data = match result {
        Err(error) => error.data.as_ref(),
        Ok(reply) => {
            payload = reply.content.iter().find_map(|block| match block {
                ContentBlock::Text(text) if reply.structured_content.is_none() => {
                    serde_json::from_str::<Value>(&text.text).ok()
                }
                _ => None,
            });
            reply.structured_content.as_ref().or(payload.as_ref())
        }
    };
    if let Some(code) = data
        .and_then(|d| d.get("error_code"))
        .and_then(Value::as_str)
        && let Some(known) = match code {
            "INVALID_ARGUMENTS" => Some("INVALID_ARGUMENTS"),
            "INVALID_TARGET_PC" => Some("INVALID_TARGET_PC"),
            "NON_ZERO_EXIT" => Some("NON_ZERO_EXIT"),
            other => crate::registry::file_error_code(other),
        }
    {
        return known;
    }
    match result {
        Err(err) if err.code == ErrorCode::INVALID_PARAMS => "INVALID_ARGUMENTS",
        Err(err) if err.code == ErrorCode::INTERNAL_ERROR => "INTERNAL_ERROR",
        _ => "TOOL_ERROR",
    }
}

pub(crate) struct Invocation {
    started: Instant,
    pub tool: String,
    pub module: String,
    pub requested: Option<String>,
    pub resolved: Option<String>,
    pub local: bool,
    pub phase: &'static str,
    pub denied: bool,
    pub pending: bool,
    pub replied: bool,
    pub ticket: Option<String>,
    pub dispatch: Option<Instant>,
}

impl Invocation {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            tool: "unknown".into(),
            module: "unknown".into(),
            requested: None,
            resolved: None,
            local: false,
            phase: "authorization",
            denied: false,
            pending: false,
            replied: false,
            ticket: None,
            dispatch: None,
        }
    }

    pub fn finish(
        self,
        store: &StateStore,
        caller: &VerifiedCaller,
        result: &mut Result<CallToolResult, ErrorData>,
    ) {
        let end = Instant::now();
        let elapsed = (end - self.started).as_millis() as i64;
        let outcome = match result {
            _ if self.denied => "denied",
            Ok(_) if self.pending => "approval_pending",
            Ok(reply) if reply.is_error != Some(true) => "ok",
            _ => "error",
        };
        let executed = self.resolved.as_deref().filter(|_| self.replied);
        let mut trace = AuditTrace {
            request_id: Uuid::new_v4().to_string(),
            requested_host: self.requested,
            resolved_host: self.resolved.clone(),
            executed_on: executed.map(str::to_owned),
            host_os: (self.local && executed.is_some()).then(|| std::env::consts::OS.to_owned()),
            phase: self.phase.into(),
            outcome: outcome.into(),
            dispatch_ms: self.dispatch.map(|t| (end - t).as_millis() as i64),
            elapsed_ms: elapsed,
            audit_recorded: false,
        };
        let ticket = self.ticket.as_deref().filter(|s| {
            s.strip_prefix("apr_")
                .is_some_and(|id| id.len() == 32 && id.bytes().all(|ch| ch.is_ascii_hexdigit()))
        });
        let mut detail = outcome.to_string();
        if matches!(outcome, "error" | "denied") {
            let code = if self.denied {
                "ACCESS_DENIED"
            } else {
                failure_code(result)
            };
            let reason = match code {
                "INVALID_ARGUMENTS" | "INVALID_TARGET_PC" => "invalid_input",
                "NON_ZERO_EXIT" => "command_failed",
                "ACCESS_DENIED" => "access_denied",
                _ => "tool_failed",
            };
            detail.push_str(&format!(" error_code={code} reason={reason}"));
        }
        // A completed write must never look retryable because its audit failed.
        // Keep the call row and correlation fields in the same transaction.
        trace.audit_recorded = store
            .record_correlated(
                &caller.client_id,
                &self.tool,
                self.resolved.as_deref().unwrap_or("unresolved"),
                &self.module,
                outcome,
                ticket,
                elapsed,
                &detail,
                Some(&trace),
            )
            .is_ok();
        if matches!(outcome, "error" | "denied") {
            tracing::warn!(request_id = %trace.request_id, phase = self.phase, outcome, "gateway invocation failed");
        }
        if !trace.audit_recorded {
            tracing::warn!(request_id = %trace.request_id, "could not store gateway audit record");
        }
        let trace = json!(trace);
        match result {
            Ok(reply) => {
                reply
                    .meta
                    .get_or_insert_default()
                    .0
                    .insert("joons/trace".into(), trace);
            }
            Err(err) => {
                let data = err.data.get_or_insert_with(|| json!({}));
                if let Some(map) = data.as_object_mut() {
                    map.insert("joons_trace".into(), trace);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_detail_is_compact_and_preserves_error_code() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(&dir.path().join("state.db")).unwrap();
        let caller = VerifiedCaller {
            issuer: "https://issuer.example.com/realms/joons".into(),
            subject: "web-user-identifier".into(),
            client_id: "web-client-identifier".into(),
            scopes: vec!["mcp:admin".into()],
        };
        let mut ok = Ok(CallToolResult::structured(json!({"ok": true})));
        Invocation::new().finish(&store, &caller, &mut ok);
        let mut failed = Err(ErrorData {
            code: ErrorCode::INTERNAL_ERROR,
            message: "failed".into(),
            data: Some(json!({"error_code": "NON_ZERO_EXIT"})),
        });
        Invocation::new().finish(&store, &caller, &mut failed);

        let (rows, _) = store.list_audit(2).unwrap();
        assert_eq!(
            rows[0].detail,
            "error error_code=NON_ZERO_EXIT reason=command_failed"
        );
        assert_eq!(rows[1].detail, "ok");
        for row in rows {
            assert!(row.detail.len() <= 64);
            assert!(!row.detail.contains("iss="));
            assert!(!row.detail.contains("sub="));
            assert!(!row.detail.contains("client_id="));
            assert_eq!(row.client_id, "web-client-identifier");
        }
    }
}
