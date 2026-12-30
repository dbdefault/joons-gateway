use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::GatewayError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    pub display_name: String,
    pub role: String,
    pub registration_mode: String,
    pub revoked: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallbackRecord {
    pub uri: String,
    pub added_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub ticket_id: String,
    pub client_id: String,
    pub owner_id: String,
    pub tool_name: String,
    pub target: String,
    pub args_sha256: String,
    pub module_revision: String,
    pub policy_revision: String,
    pub status: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub approved_at: Option<i64>,
    pub consumed_at: Option<i64>,
    pub passkey_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditTrace {
    pub request_id: String,
    pub requested_host: Option<String>,
    pub resolved_host: Option<String>,
    pub executed_on: Option<String>,
    pub host_os: Option<String>,
    pub phase: String,
    pub outcome: String,
    pub elapsed_ms: i64,
    pub dispatch_ms: Option<i64>,
    pub audit_recorded: bool,
}

impl AuditTrace {
    pub fn valid_id(value: &str) -> bool {
        uuid::Uuid::parse_str(value).is_ok_and(|id| {
            id.get_version_num() == 4
                && id.get_variant() == uuid::Variant::RFC4122
                && id.to_string() == value
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub ts: i64,
    pub client_id: String,
    pub tool_name: String,
    pub target: String,
    pub module_name: String,
    pub outcome: String,
    pub ticket_id: Option<String>,
    pub latency_ms: i64,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<AuditTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientActivity {
    pub client_id: String,
    pub active_approvals: i64,
    pub audit_calls: i64,
    pub last_seen_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayStats {
    pub clients: i64,
    pub clients_revoked: i64,
    pub allowed_callbacks: i64,
    pub approvals_pending: i64,
    pub approvals_approved: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total: i64,
    pub ok: i64,
    pub denied: i64,
    pub approval_pending: i64,
    pub error: i64,
}

pub struct StateStore {
    conn: Mutex<Connection>,
}

impl StateStore {
    pub fn open(path: &Path) -> Result<Self, GatewayError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .map_err(|e| GatewayError::Storage(format!("failed to open sqlite db: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL,
                registration_mode TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS allowed_callbacks (
                uri TEXT PRIMARY KEY,
                added_by TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS approvals (
                ticket_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                target TEXT NOT NULL,
                args_sha256 TEXT NOT NULL,
                module_revision TEXT NOT NULL,
                policy_revision TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                approved_at INTEGER,
                consumed_at INTEGER,
                passkey_id TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
                ON approvals(status, expires_at);

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                client_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                target TEXT NOT NULL,
                module_name TEXT NOT NULL,
                outcome TEXT NOT NULL,
                ticket_id TEXT,
                latency_ms INTEGER NOT NULL,
                detail TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

            CREATE TABLE IF NOT EXISTS audit_invocations (
                audit_id INTEGER PRIMARY KEY REFERENCES audit_log(id) ON DELETE CASCADE,
                request_id TEXT NOT NULL UNIQUE,
                requested_host TEXT,
                resolved_host TEXT,
                executed_on TEXT,
                host_os TEXT,
                phase TEXT NOT NULL,
                dispatch_ms INTEGER
            );
            ",
        )
        .map_err(|e| GatewayError::Storage(format!("failed to initialize schema: {e}")))?;

        let store = Self {
            conn: Mutex::new(conn),
        };
        store.ensure_client("local-admin", "Local Operator", "admin", "pre-registered")?;
        Ok(store)
    }

    pub fn now_unix() -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }

    pub fn ensure_client(
        &self,
        client_id: &str,
        display_name: &str,
        role: &str,
        registration_mode: &str,
    ) -> Result<(), GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.execute(
            "INSERT OR IGNORE INTO clients (client_id, display_name, role, registration_mode, revoked, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![client_id, display_name, role, registration_mode, Self::now_unix()],
        )
        .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_client(&self, client_id: &str) -> Result<Option<ClientRecord>, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.query_row(
            "SELECT client_id, display_name, role, registration_mode, revoked, created_at
             FROM clients WHERE client_id = ?1",
            params![client_id],
            |row| {
                Ok(ClientRecord {
                    client_id: row.get(0)?,
                    display_name: row.get(1)?,
                    role: row.get(2)?,
                    registration_mode: row.get(3)?,
                    revoked: row.get::<_, i64>(4)? != 0,
                    created_at: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn list_clients(&self) -> Result<Vec<ClientRecord>, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT client_id, display_name, role, registration_mode, revoked, created_at
                 FROM clients ORDER BY created_at ASC",
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ClientRecord {
                    client_id: row.get(0)?,
                    display_name: row.get(1)?,
                    role: row.get(2)?,
                    registration_mode: row.get(3)?,
                    revoked: row.get::<_, i64>(4)? != 0,
                    created_at: row.get(5)?,
                })
            })
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn revoke_client(&self, client_id: &str) -> Result<bool, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let changed = conn
            .execute(
                "UPDATE clients SET revoked = 1 WHERE client_id = ?1",
                params![client_id],
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let _ = conn.execute(
            "UPDATE approvals SET status = 'revoked'
             WHERE client_id = ?1 AND status IN ('pending', 'approved')",
            params![client_id],
        );
        Ok(changed > 0)
    }

    pub fn revoke_client_mode(
        &self,
        client_id: &str,
        mode: &str,
    ) -> Result<(bool, usize), GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM clients WHERE client_id = ?1",
                params![client_id],
                |row| row.get(0),
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        if exists == 0 {
            return Ok((false, 0));
        }
        let invalidated = match mode {
            "approvals" | "client" => conn
                .execute(
                    "UPDATE approvals SET status = 'revoked'
                     WHERE client_id = ?1 AND status IN ('pending', 'approved')",
                    params![client_id],
                )
                .map_err(|e| GatewayError::Storage(e.to_string()))?,
            "restore" => 0,
            other => {
                return Err(GatewayError::Storage(format!(
                    "unknown revoke mode '{other}'"
                )));
            }
        };
        match mode {
            "client" => {
                conn.execute(
                    "UPDATE clients SET revoked = 1 WHERE client_id = ?1",
                    params![client_id],
                )
                .map_err(|e| GatewayError::Storage(e.to_string()))?;
            }
            "restore" => {
                conn.execute(
                    "UPDATE clients SET revoked = 0 WHERE client_id = ?1",
                    params![client_id],
                )
                .map_err(|e| GatewayError::Storage(e.to_string()))?;
            }
            _ => {}
        }
        Ok((true, invalidated))
    }

    pub fn remove_callback(&self, uri: &str) -> Result<bool, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let changed = conn
            .execute("DELETE FROM allowed_callbacks WHERE uri = ?1", params![uri])
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(changed > 0)
    }

    pub fn client_activity(&self) -> Result<Vec<ClientActivity>, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT c.client_id,
                        (SELECT COUNT(*) FROM approvals a
                          WHERE a.client_id = c.client_id
                            AND a.status IN ('pending', 'approved')
                            AND a.expires_at >= ?1),
                        (SELECT COUNT(*) FROM audit_log l WHERE l.client_id = c.client_id),
                        (SELECT MAX(ts) FROM audit_log l WHERE l.client_id = c.client_id)
                 FROM clients c ORDER BY c.created_at ASC",
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![Self::now_unix()], |row| {
                Ok(ClientActivity {
                    client_id: row.get(0)?,
                    active_approvals: row.get(1)?,
                    audit_calls: row.get(2)?,
                    last_seen_at: row.get(3)?,
                })
            })
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn stats(&self) -> Result<GatewayStats, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.query_row(
            "SELECT
                (SELECT COUNT(*) FROM clients),
                (SELECT COUNT(*) FROM clients WHERE revoked = 1),
                (SELECT COUNT(*) FROM allowed_callbacks),
                (SELECT COUNT(*) FROM approvals WHERE status = 'pending' AND expires_at >= ?1),
                (SELECT COUNT(*) FROM approvals WHERE status = 'approved' AND expires_at >= ?1)",
            params![Self::now_unix()],
            |row| {
                Ok(GatewayStats {
                    clients: row.get(0)?,
                    clients_revoked: row.get(1)?,
                    allowed_callbacks: row.get(2)?,
                    approvals_pending: row.get(3)?,
                    approvals_approved: row.get(4)?,
                })
            },
        )
        .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn allow_callback(&self, uri: &str, added_by: &str) -> Result<(), GatewayError> {
        validate_callback_uri(uri)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.execute(
            "INSERT OR REPLACE INTO allowed_callbacks (uri, added_by, created_at) VALUES (?1, ?2, ?3)",
            params![uri, added_by, Self::now_unix()],
        )
        .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_callbacks(&self) -> Result<Vec<CallbackRecord>, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT uri, added_by, created_at FROM allowed_callbacks ORDER BY created_at ASC",
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(CallbackRecord {
                    uri: row.get(0)?,
                    added_by: row.get(1)?,
                    created_at: row.get(2)?,
                })
            })
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn create_approval(&self, record: &ApprovalRecord) -> Result<(), GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.execute(
            "INSERT INTO approvals
             (ticket_id, client_id, owner_id, tool_name, target, args_sha256, module_revision, policy_revision, status, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.ticket_id,
                record.client_id,
                record.owner_id,
                record.tool_name,
                record.target,
                record.args_sha256,
                record.module_revision,
                record.policy_revision,
                record.status,
                record.created_at,
                record.expires_at
            ],
        )
        .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_approval(&self, ticket_id: &str) -> Result<Option<ApprovalRecord>, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.query_row(
            "SELECT ticket_id, client_id, owner_id, tool_name, target, args_sha256,
                    module_revision, policy_revision, status, created_at, expires_at,
                    approved_at, consumed_at, passkey_id
             FROM approvals WHERE ticket_id = ?1",
            params![ticket_id],
            |row| {
                Ok(ApprovalRecord {
                    ticket_id: row.get(0)?,
                    client_id: row.get(1)?,
                    owner_id: row.get(2)?,
                    tool_name: row.get(3)?,
                    target: row.get(4)?,
                    args_sha256: row.get(5)?,
                    module_revision: row.get(6)?,
                    policy_revision: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    expires_at: row.get(10)?,
                    approved_at: row.get(11)?,
                    consumed_at: row.get(12)?,
                    passkey_id: row.get(13)?,
                })
            },
        )
        .optional()
        .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn approve_ticket(
        &self,
        ticket_id: &str,
        owner_id: &str,
        passkey_id: &str,
    ) -> Result<bool, GatewayError> {
        let now = Self::now_unix();
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let changed = conn
            .execute(
                "UPDATE approvals
                 SET status = 'approved', approved_at = ?1, passkey_id = ?2
                 WHERE ticket_id = ?3
                   AND owner_id = ?4
                   AND status = 'pending'
                   AND expires_at >= ?1",
                params![now, passkey_id, ticket_id, owner_id],
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(changed == 1)
    }

    pub fn deny_ticket(&self, ticket_id: &str) -> Result<bool, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let changed = conn
            .execute(
                "UPDATE approvals SET status = 'denied'
                 WHERE ticket_id = ?1 AND status = 'pending'",
                params![ticket_id],
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(changed == 1)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_approved_ticket(
        &self,
        ticket_id: &str,
        client_id: &str,
        owner_id: &str,
        tool_name: &str,
        target: &str,
        args_sha256: &str,
        module_revision: &str,
        policy_revision: &str,
    ) -> Result<bool, GatewayError> {
        let now = Self::now_unix();
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let changed = conn
            .execute(
                "UPDATE approvals
                 SET status = 'consumed', consumed_at = ?1
                 WHERE ticket_id = ?2
                   AND status = 'approved'
                   AND expires_at >= ?1
                   AND client_id = ?3
                   AND owner_id = ?4
                   AND tool_name = ?5
                   AND target = ?6
                   AND args_sha256 = ?7
                   AND module_revision = ?8
                   AND policy_revision = ?9",
                params![
                    now,
                    ticket_id,
                    client_id,
                    owner_id,
                    tool_name,
                    target,
                    args_sha256,
                    module_revision,
                    policy_revision
                ],
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(changed == 1)
    }

    pub fn invalidate_all_unused_approvals(&self) -> Result<usize, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let changed = conn
            .execute(
                "UPDATE approvals SET status = 'expired'
                 WHERE status IN ('pending', 'approved')",
                [],
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(changed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        client_id: &str,
        tool_name: &str,
        target: &str,
        module_name: &str,
        outcome: &str,
        ticket_id: Option<&str>,
        latency_ms: i64,
        detail: &str,
    ) -> Result<(), GatewayError> {
        self.record_correlated(
            client_id,
            tool_name,
            target,
            module_name,
            outcome,
            ticket_id,
            latency_ms,
            detail,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_correlated(
        &self,
        client_id: &str,
        tool_name: &str,
        target: &str,
        module_name: &str,
        outcome: &str,
        ticket_id: Option<&str>,
        latency_ms: i64,
        detail: &str,
        trace: Option<&AuditTrace>,
    ) -> Result<(), GatewayError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let tx = conn
            .transaction()
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO audit_log (ts, client_id, tool_name, target, module_name, outcome, ticket_id, latency_ms, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                Self::now_unix(),
                client_id,
                tool_name,
                target,
                module_name,
                outcome,
                ticket_id,
                latency_ms,
                detail
            ],
        )
        .map_err(|e| GatewayError::Storage(e.to_string()))?;
        if let Some(trace) = trace {
            let audit_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO audit_invocations
                 (audit_id,request_id,requested_host,resolved_host,executed_on,host_os,phase,dispatch_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    audit_id,
                    trace.request_id,
                    trace.requested_host,
                    trace.resolved_host,
                    trace.executed_on,
                    trace.host_os,
                    trace.phase,
                    trace.dispatch_ms,
                ],
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| GatewayError::Storage(e.to_string()))
    }

    pub fn list_audit(
        &self,
        limit: usize,
    ) -> Result<(Vec<AuditRecord>, AuditSummary), GatewayError> {
        self.list_audit_filtered(limit, None, None, None)
    }

    pub fn list_audit_filtered(
        &self,
        limit: usize,
        client_id: Option<&str>,
        tool_name: Option<&str>,
        outcome: Option<&str>,
    ) -> Result<(Vec<AuditRecord>, AuditSummary), GatewayError> {
        self.list_audit_matching(limit, client_id, tool_name, outcome, None)
    }

    pub fn list_audit_matching(
        &self,
        limit: usize,
        client_id: Option<&str>,
        tool_name: Option<&str>,
        outcome: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<(Vec<AuditRecord>, AuditSummary), GatewayError> {
        if request_id.is_some_and(|value| !AuditTrace::valid_id(value)) {
            return Err(GatewayError::InvalidRequest("invalid request_id".into()));
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        // Apply the exact, indexed lookup before the caller's limit.
        let lookup = if request_id.is_some() {
            "AND a.id = (SELECT audit_id FROM audit_invocations WHERE request_id = ?5)"
        } else {
            "AND ?5 IS NULL"
        };
        let sql = format!(
                "SELECT a.id, ts, client_id, tool_name, target, module_name, outcome, ticket_id, latency_ms, detail,
                         t.request_id, t.requested_host, t.resolved_host, t.executed_on, t.host_os, t.phase, t.dispatch_ms
                 FROM audit_log a LEFT JOIN audit_invocations t ON t.audit_id=a.id
                 WHERE (?2 IS NULL OR client_id = ?2)
                   AND (?3 IS NULL OR tool_name = ?3)
                   AND (?4 IS NULL OR outcome = ?4)
                   {lookup}
                 ORDER BY a.id DESC LIMIT ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(
                params![limit as i64, client_id, tool_name, outcome, request_id],
                |row| {
                    let trace = if let Some(request_id) = row.get::<_, Option<String>>(10)? {
                        Some(AuditTrace {
                            request_id,
                            requested_host: row.get(11)?,
                            resolved_host: row.get(12)?,
                            executed_on: row.get(13)?,
                            host_os: row.get(14)?,
                            phase: row.get(15)?,
                            outcome: row.get(6)?,
                            elapsed_ms: row.get(8)?,
                            dispatch_ms: row.get(16)?,
                            audit_recorded: true,
                        })
                    } else {
                        None
                    };
                    Ok(AuditRecord {
                        id: row.get(0)?,
                        ts: row.get(1)?,
                        client_id: row.get(2)?,
                        tool_name: row.get(3)?,
                        target: row.get(4)?,
                        module_name: row.get(5)?,
                        outcome: row.get(6)?,
                        ticket_id: row.get(7)?,
                        latency_ms: row.get(8)?,
                        trace,
                        detail: row.get(9)?,
                    })
                },
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let records = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::Storage(e.to_string()))?;

        let summary = conn
            .query_row(
                "SELECT
                    COUNT(*),
                    SUM(CASE WHEN outcome = 'ok' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN outcome = 'denied' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN outcome = 'approval_pending' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN outcome = 'error' THEN 1 ELSE 0 END)
                 FROM audit_log",
                [],
                |row| {
                    Ok(AuditSummary {
                        total: row.get(0)?,
                        ok: row.get::<_, Option<i64>>(1)?.unwrap_or(0),
                        denied: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                        approval_pending: row.get::<_, Option<i64>>(3)?.unwrap_or(0),
                        error: row.get::<_, Option<i64>>(4)?.unwrap_or(0),
                    })
                },
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;

        Ok((records, summary))
    }
}

/// Callback URIs must be HTTPS, or HTTP on loopback only (RFC 8252 native-app
/// practice). Parsing is delegated to the `url` crate; no hand-rolled parser.
pub fn validate_callback_uri(uri: &str) -> Result<(), GatewayError> {
    let parsed = url::Url::parse(uri)
        .map_err(|e| GatewayError::Storage(format!("invalid callback uri: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::Storage(
            "callback uri must not contain credentials".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(GatewayError::Storage(
            "callback uri must not contain a fragment".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| GatewayError::Storage("callback uri has no host".into()))?;
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(GatewayError::Storage(
            "callback uri must be https, or http on loopback".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(&dir.path().join("state.db")).unwrap();
        (dir, store)
    }

    #[test]
    fn callback_validation_and_removal() {
        let (_dir, store) = temp_store();
        assert!(
            store
                .allow_callback("https://example.com/cb", "test")
                .is_ok()
        );
        assert!(
            store
                .allow_callback("http://127.0.0.1:33418/", "test")
                .is_ok()
        );
        assert!(
            store
                .allow_callback("http://example.com/cb", "test")
                .is_err()
        );
        assert!(
            store
                .allow_callback("https://user:pw@example.com/cb", "test")
                .is_err()
        );
        assert!(store.allow_callback("not a uri", "test").is_err());
        assert!(store.remove_callback("https://example.com/cb").unwrap());
        assert!(!store.remove_callback("https://example.com/cb").unwrap());
        assert_eq!(store.list_callbacks().unwrap().len(), 1);
    }

    #[test]
    fn revoke_modes_and_restore() {
        let (_dir, store) = temp_store();
        store.ensure_client("ai-a", "AI A", "admin", "dcr").unwrap();
        let (found, _) = store.revoke_client_mode("ai-a", "approvals").unwrap();
        assert!(found);
        assert!(!store.get_client("ai-a").unwrap().unwrap().revoked);
        store.revoke_client_mode("ai-a", "client").unwrap();
        assert!(store.get_client("ai-a").unwrap().unwrap().revoked);
        store.revoke_client_mode("ai-a", "restore").unwrap();
        assert!(!store.get_client("ai-a").unwrap().unwrap().revoked);
        assert!(!store.revoke_client_mode("missing", "client").unwrap().0);
        assert!(store.revoke_client_mode("ai-a", "bogus").is_err());
    }

    #[test]
    fn audit_filters_activity_and_stats() {
        let (_dir, store) = temp_store();
        store.ensure_client("ai-a", "AI A", "admin", "dcr").unwrap();
        store
            .record_audit(
                "ai-a",
                "gateway.info",
                "local",
                "gateway",
                "ok",
                None,
                1,
                "",
            )
            .unwrap();
        store
            .record_audit(
                "ai-a",
                "gateway.revoke",
                "local",
                "gateway",
                "denied",
                None,
                1,
                "",
            )
            .unwrap();
        let (records, _) = store
            .list_audit_filtered(10, Some("ai-a"), None, Some("denied"))
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tool_name, "gateway.revoke");
        let activity = store.client_activity().unwrap();
        let a = activity.iter().find(|x| x.client_id == "ai-a").unwrap();
        assert_eq!(a.audit_calls, 2);
        assert!(a.last_seen_at.is_some());
        let stats = store.stats().unwrap();
        assert_eq!(stats.clients_revoked, 0);
        assert!(stats.clients >= 2);
    }
}
