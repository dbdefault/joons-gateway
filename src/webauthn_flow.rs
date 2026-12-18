use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::error::GatewayError;
use crate::store::{PasskeyRecord, StateStore};

struct PendingRegistration {
    user_id: String,
    label: String,
    state: PasskeyRegistration,
    created_at: Instant,
}

struct PendingAuthentication {
    ticket_id: String,
    user_id: String,
    state: PasskeyAuthentication,
    created_at: Instant,
}

#[derive(Debug, Deserialize)]
pub struct RegisterStartRequest {
    pub user_id: String,
    pub display_name: String,
    #[serde(default = "default_label")]
    pub label: String,
}

fn default_label() -> String {
    "Primary Passkey".to_string()
}

#[derive(Debug, Serialize)]
pub struct RegisterStartResponse {
    pub session_id: String,
    pub challenge: CreationChallengeResponse,
}

#[derive(Debug, Deserialize)]
pub struct RegisterFinishRequest {
    pub session_id: String,
    pub credential: RegisterPublicKeyCredential,
}

#[derive(Debug, Serialize)]
pub struct AuthStartResponse {
    pub session_id: String,
    pub challenge: RequestChallengeResponse,
}

#[derive(Debug, Deserialize)]
pub struct AuthFinishRequest {
    pub session_id: String,
    pub credential: PublicKeyCredential,
}

pub struct PasskeyService {
    webauthn: Webauthn,
    store: Arc<StateStore>,
    reg_states: Mutex<HashMap<String, PendingRegistration>>,
    auth_states: Mutex<HashMap<String, PendingAuthentication>>,
}

impl PasskeyService {
    pub fn new(rp_id: &str, rp_origin: &str, store: Arc<StateStore>) -> Result<Self, GatewayError> {
        let origin = Url::parse(rp_origin).map_err(|e| {
            GatewayError::Config(format!("invalid webauthn_rp_origin '{rp_origin}': {e}"))
        })?;
        let builder = WebauthnBuilder::new(rp_id, &origin)
            .map_err(|e| GatewayError::Config(format!("webauthn builder failed: {e}")))?
            .rp_name("JOONS 3.0 Gateway");
        let webauthn = builder
            .build()
            .map_err(|e| GatewayError::Config(format!("webauthn build failed: {e}")))?;

        Ok(Self {
            webauthn,
            store,
            reg_states: Mutex::new(HashMap::new()),
            auth_states: Mutex::new(HashMap::new()),
        })
    }

    pub fn start_registration(
        &self,
        req: RegisterStartRequest,
    ) -> Result<RegisterStartResponse, GatewayError> {
        let existing = self.store.list_passkeys_for_user(&req.user_id)?;
        let exclude: Vec<CredentialID> = existing
            .iter()
            .filter_map(|p| serde_json::from_str::<Passkey>(&p.passkey_json).ok())
            .map(|pk| pk.cred_id().clone())
            .collect();
        let exclude_opt = if exclude.is_empty() {
            None
        } else {
            Some(exclude)
        };

        let user_uuid = Uuid::new_v4();
        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(user_uuid, &req.user_id, &req.display_name, exclude_opt)
            .map_err(|e| GatewayError::Unauthorized(format!("passkey registration start failed: {e}")))?;

        let session_id = format!("reg_{}", Uuid::new_v4().simple());
        let mut guard = self
            .reg_states
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        guard.retain(|_, v| v.created_at.elapsed() < Duration::from_secs(120));
        guard.insert(
            session_id.clone(),
            PendingRegistration {
                user_id: req.user_id,
                label: req.label,
                state: reg_state,
                created_at: Instant::now(),
            },
        );
        Ok(RegisterStartResponse {
            session_id,
            challenge: ccr,
        })
    }

    pub fn finish_registration(&self, req: RegisterFinishRequest) -> Result<String, GatewayError> {
        let pending = {
            let mut guard = self
                .reg_states
                .lock()
                .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
            guard.remove(&req.session_id)
        }
        .ok_or_else(|| GatewayError::Unauthorized("unknown or expired registration session".into()))?;

        if pending.created_at.elapsed() >= Duration::from_secs(120) {
            return Err(GatewayError::Unauthorized(
                "registration session expired".into(),
            ));
        }

        let passkey = self
            .webauthn
            .finish_passkey_registration(&req.credential, &pending.state)
            .map_err(|e| GatewayError::Unauthorized(format!("passkey verification failed: {e}")))?;

        let cred_id = hex::encode(passkey.cred_id().as_ref());
        let passkey_json = serde_json::to_string(&passkey)
            .map_err(|e| GatewayError::Storage(format!("passkey serialize error: {e}")))?;

        self.store.save_passkey(&PasskeyRecord {
            cred_id: cred_id.clone(),
            user_id: pending.user_id,
            label: pending.label,
            passkey_json,
            created_at: StateStore::now_unix(),
        })?;

        Ok(cred_id)
    }

    pub fn start_approval_auth(&self, ticket_id: &str) -> Result<AuthStartResponse, GatewayError> {
        let ticket = self
            .store
            .get_approval(ticket_id)?
            .ok_or_else(|| GatewayError::ApprovalRejected("approval ticket not found".into()))?;
        if ticket.status != "pending" || ticket.expires_at < StateStore::now_unix() {
            return Err(GatewayError::ApprovalRejected(
                "approval ticket is no longer pending".into(),
            ));
        }

        let stored = self.store.list_passkeys_for_user(&ticket.user_id)?;
        let allow_creds: Vec<Passkey> = stored
            .iter()
            .filter_map(|p| serde_json::from_str::<Passkey>(&p.passkey_json).ok())
            .collect();
        if allow_creds.is_empty() {
            return Err(GatewayError::Unauthorized(format!(
                "no passkeys registered for user '{}'",
                ticket.user_id
            )));
        }

        let (rcr, auth_state) = self
            .webauthn
            .start_passkey_authentication(&allow_creds)
            .map_err(|e| GatewayError::Unauthorized(format!("passkey auth start failed: {e}")))?;

        let session_id = format!("auth_{}", Uuid::new_v4().simple());
        let mut guard = self
            .auth_states
            .lock()
            .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
        guard.retain(|_, v| v.created_at.elapsed() < Duration::from_secs(120));
        guard.insert(
            session_id.clone(),
            PendingAuthentication {
                ticket_id: ticket_id.to_string(),
                user_id: ticket.user_id,
                state: auth_state,
                created_at: Instant::now(),
            },
        );
        Ok(AuthStartResponse {
            session_id,
            challenge: rcr,
        })
    }

    pub fn finish_approval_auth(
        &self,
        ticket_id: &str,
        req: AuthFinishRequest,
    ) -> Result<bool, GatewayError> {
        let pending = {
            let mut guard = self
                .auth_states
                .lock()
                .map_err(|_| GatewayError::Storage("lock poisoned".into()))?;
            guard.remove(&req.session_id)
        }
        .ok_or_else(|| GatewayError::Unauthorized("unknown or expired auth session".into()))?;

        if pending.ticket_id != ticket_id || pending.created_at.elapsed() >= Duration::from_secs(120)
        {
            return Err(GatewayError::Unauthorized(
                "approval auth session mismatch or expired".into(),
            ));
        }

        let auth_result = self
            .webauthn
            .finish_passkey_authentication(&req.credential, &pending.state)
            .map_err(|e| GatewayError::Unauthorized(format!("passkey auth failed: {e}")))?;

        let cred_id = hex::encode(auth_result.cred_id().as_ref());
        let approved = self
            .store
            .approve_ticket(ticket_id, &cred_id, &pending.user_id)?;
        let _ = self.store.record_audit(
            &format!("passkey:{}", pending.user_id),
            "approval.passkey",
            "local",
            "gateway",
            if approved { "ok" } else { "denied" },
            Some(ticket_id),
            0,
            &format!("webauthn passkey_id={cred_id}"),
        );
        Ok(approved)
    }
}
