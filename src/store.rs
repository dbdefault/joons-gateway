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

            CREATE TABLE IF NOT EXISTS passkey_credentials (
                credential_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                passkey_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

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

    pub fn allow_callback(&self, uri: &str, added_by: &str) -> Result<(), GatewayError> {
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

    pub fn save_passkey(
        &self,
        credential_id: &str,
        owner_id: &str,
        passkey_json: &str,
    ) -> Result<(), GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.execute(
            "INSERT OR REPLACE INTO passkey_credentials (credential_id, owner_id, passkey_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![credential_id, owner_id, passkey_json, Self::now_unix()],
        )
        .map_err(|e| GatewayError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_passkeys_for_owner(&self, owner_id: &str) -> Result<Vec<String>, GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare("SELECT passkey_json FROM passkey_credentials WHERE owner_id = ?1")
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![owner_id], |row| row.get::<_, String>(0))
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::Storage(e.to_string()))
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
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        conn.execute(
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
        Ok(())
    }

    pub fn list_audit(
        &self,
        limit: usize,
    ) -> Result<(Vec<AuditRecord>, AuditSummary), GatewayError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, client_id, tool_name, target, module_name, outcome, ticket_id, latency_ms, detail
                 FROM audit_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| GatewayError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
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
                    detail: row.get(9)?,
                })
            })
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
