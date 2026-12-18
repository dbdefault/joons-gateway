use std::collections::HashMap;
use std::sync::Mutex;

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::config::{OAuthSection, WebAuthnSection};
use crate::error::GatewayError;

/// Verified OAuth 2.1 caller identity extracted from a validated Bearer JWT.
/// `subject` (`sub`) and `client_id` are kept strictly distinct and never substituted for each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCaller {
    pub issuer: String,
    pub subject: String,
    pub client_id: String,
    pub scopes: Vec<String>,
}

impl VerifiedCaller {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes.iter().any(|s| s == required)
    }

    pub fn audit_identity_tag(&self) -> String {
        format!(
            "iss={} sub={} client_id={}",
            self.issuer, self.subject, self.client_id
        )
    }
}

/// Upstream OAuth 2.1 / OIDC Bearer JWT verifier backed by `jsonwebtoken` and external JWKS.
pub struct OAuthVerifier {
    config: OAuthSection,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct StandardClaims {
    iss: Option<String>,
    sub: Option<String>,
    client_id: Option<String>,
    scope: Option<String>,
    scp: Option<Vec<String>>,
    #[allow(dead_code)]
    exp: usize,
}

impl OAuthVerifier {
    pub fn new(config: OAuthSection) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.config.issuer.trim().is_empty() && !self.config.jwks_uri.trim().is_empty()
    }

    pub fn mode_label(&self) -> &'static str {
        if self.is_enabled() {
            "external-jwks"
        } else {
            "disabled-local-dev"
        }
    }

    /// Verifies a Bearer JWT against the configured upstream Authorization Server JWKS.
    /// Requires non-empty `iss`, `sub`, and `client_id` claims (never substitutes `sub` for `client_id`).
    pub async fn verify_bearer(&self, token: &str) -> Result<VerifiedCaller, GatewayError> {
        if !self.is_enabled() {
            return Err(GatewayError::Unauthorized(
                "OAuth verifier is not configured".to_string(),
            ));
        }

        let header = decode_header(token)
            .map_err(|e| GatewayError::Unauthorized(format!("invalid JWT header: {e}")))?;
        let kid = header.kid.ok_or_else(|| {
            GatewayError::Unauthorized("JWT missing 'kid' header for JWKS lookup".to_string())
        })?;

        let jwks: JwkSet = self
            .http
            .get(&self.config.jwks_uri)
            .send()
            .await
            .map_err(|e| GatewayError::Unauthorized(format!("failed to fetch JWKS: {e}")))?
            .json()
            .await
            .map_err(|e| GatewayError::Unauthorized(format!("invalid JWKS JSON: {e}")))?;

        let jwk = jwks.find(&kid).ok_or_else(|| {
            GatewayError::Unauthorized(format!("no matching JWK found for kid '{kid}'"))
        })?;

        let decoding_key = DecodingKey::from_jwk(jwk)
            .map_err(|e| GatewayError::Unauthorized(format!("unsupported JWK: {e}")))?;

        let alg = match header.alg {
            Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA => header.alg,
            other => {
                return Err(GatewayError::Unauthorized(format!(
                    "disallowed JWT algorithm '{other:?}'"
                )));
            }
        };

        let mut validation = Validation::new(alg);
        validation.set_issuer(&[&self.config.issuer]);
        if !self.config.audience.is_empty() {
            validation.set_audience(&[&self.config.audience]);
        }

        let data = decode::<StandardClaims>(token, &decoding_key, &validation)
            .map_err(|e| GatewayError::Unauthorized(format!("JWT verification failed: {e}")))?;

        let issuer = data
            .claims
            .iss
            .filter(|s| !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control))
            .ok_or_else(|| GatewayError::Unauthorized("JWT missing 'iss' claim".to_string()))?;
        let subject = data
            .claims
            .sub
            .filter(|s| !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control))
            .ok_or_else(|| GatewayError::Unauthorized("JWT missing 'sub' claim".to_string()))?;
        let client_id = data
            .claims
            .client_id
            .filter(|s| !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control))
            .ok_or_else(|| {
                GatewayError::Unauthorized("JWT missing explicit 'client_id' claim".to_string())
            })?;

        if client_id == "local-admin" {
            return Err(GatewayError::Unauthorized(
                "Reserved client identity".into(),
            ));
        }
        let mut scopes = Vec::new();
        if let Some(scope_str) = data.claims.scope {
            for s in scope_str.split_whitespace() {
                if !s.is_empty() {
                    scopes.push(s.to_string());
                }
            }
        }
        if let Some(scp_list) = data.claims.scp {
            for s in scp_list {
                if !s.is_empty() && !scopes.contains(&s) {
                    scopes.push(s);
                }
            }
        }

        Ok(VerifiedCaller {
            issuer,
            subject,
            client_id,
            scopes,
        })
    }
}

/// Server-side WebAuthn / FIDO2 passkey coordinator backed by upstream `webauthn-rs`.
pub struct PasskeyService {
    webauthn: Webauthn,
    reg_states: Mutex<HashMap<String, PasskeyRegistration>>,
    auth_states: Mutex<HashMap<String, PasskeyAuthentication>>,
}

impl PasskeyService {
    pub fn new(cfg: &WebAuthnSection) -> Result<Self, GatewayError> {
        let origin = Url::parse(&cfg.rp_origin).map_err(|e| {
            GatewayError::Config(format!(
                "invalid webauthn.rp_origin '{}': {e}",
                cfg.rp_origin
            ))
        })?;
        let webauthn = WebauthnBuilder::new(&cfg.rp_id, &origin)
            .map_err(|e| GatewayError::Config(format!("webauthn builder error: {e}")))?
            .rp_name("JOONS 3.0 Gateway")
            .build()
            .map_err(|e| GatewayError::Config(format!("webauthn build error: {e}")))?;
        Ok(Self {
            webauthn,
            reg_states: Mutex::new(HashMap::new()),
            auth_states: Mutex::new(HashMap::new()),
        })
    }

    pub fn start_registration(
        &self,
        owner_id: &str,
        existing_passkeys: &[Passkey],
    ) -> Result<CreationChallengeResponse, GatewayError> {
        let user_uuid = Uuid::new_v4();
        let exclude: Vec<CredentialID> = existing_passkeys
            .iter()
            .map(|p| p.cred_id().clone())
            .collect();
        let (ccr, state) = self
            .webauthn
            .start_passkey_registration(user_uuid, owner_id, owner_id, Some(exclude))
            .map_err(|e| {
                GatewayError::Unauthorized(format!("passkey registration start failed: {e}"))
            })?;
        let mut map = self
            .reg_states
            .lock()
            .map_err(|_| GatewayError::Unauthorized("reg state lock poisoned".into()))?;
        map.insert(owner_id.to_string(), state);
        Ok(ccr)
    }

    pub fn finish_registration(
        &self,
        owner_id: &str,
        reg: &RegisterPublicKeyCredential,
    ) -> Result<Passkey, GatewayError> {
        let state = {
            let mut map = self
                .reg_states
                .lock()
                .map_err(|_| GatewayError::Unauthorized("reg state lock poisoned".into()))?;
            map.remove(owner_id).ok_or_else(|| {
                GatewayError::Unauthorized("no pending passkey registration challenge".into())
            })?
        };
        self.webauthn
            .finish_passkey_registration(reg, &state)
            .map_err(|e| {
                GatewayError::Unauthorized(format!("passkey registration verification failed: {e}"))
            })
    }

    pub fn start_approval_auth(
        &self,
        ticket_id: &str,
        passkeys: &[Passkey],
    ) -> Result<RequestChallengeResponse, GatewayError> {
        if passkeys.is_empty() {
            return Err(GatewayError::Unauthorized(
                "no registered passkeys for owner".to_string(),
            ));
        }
        let (rcr, state) = self
            .webauthn
            .start_passkey_authentication(passkeys)
            .map_err(|e| GatewayError::Unauthorized(format!("passkey auth start failed: {e}")))?;
        let mut map = self
            .auth_states
            .lock()
            .map_err(|_| GatewayError::Unauthorized("auth state lock poisoned".into()))?;
        map.insert(ticket_id.to_string(), state);
        Ok(rcr)
    }

    pub fn finish_approval_auth(
        &self,
        ticket_id: &str,
        auth: &PublicKeyCredential,
    ) -> Result<String, GatewayError> {
        let state = {
            let mut map = self
                .auth_states
                .lock()
                .map_err(|_| GatewayError::Unauthorized("auth state lock poisoned".into()))?;
            map.remove(ticket_id).ok_or_else(|| {
                GatewayError::Unauthorized("no pending passkey auth challenge for ticket".into())
            })?
        };
        let auth_result = self
            .webauthn
            .finish_passkey_authentication(auth, &state)
            .map_err(|e| GatewayError::Unauthorized(format!("passkey verification failed: {e}")))?;
        Ok(hex::encode(auth_result.cred_id()))
    }
}

/// Verifies an owner secret token against an expected SHA-256 hex digest using constant-time comparison.
pub fn verify_owner_token_str(
    expected_sha256: Option<&str>,
    raw_token: &str,
) -> Result<(), GatewayError> {
    use sha2::{Digest, Sha256};

    let expected = expected_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            GatewayError::Unauthorized(
                "owner_token_sha256 is not configured; owner-authenticated action is disabled"
                    .to_string(),
            )
        })?;
    let actual = hex::encode(Sha256::digest(raw_token.trim().as_bytes()));
    let exp_bytes = expected.to_ascii_lowercase().into_bytes();
    let act_bytes = actual.as_bytes();
    if act_bytes.len() != exp_bytes.len() {
        return Err(GatewayError::Unauthorized(
            "invalid owner authentication token".to_string(),
        ));
    }
    let mut diff = 0u8;
    for (x, y) in act_bytes.iter().zip(exp_bytes.iter()) {
        diff |= x ^ y;
    }
    if diff != 0 {
        return Err(GatewayError::Unauthorized(
            "invalid owner authentication token".to_string(),
        ));
    }
    Ok(())
}
