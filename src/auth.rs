use crate::config::OAuthSection;
use crate::error::GatewayError;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;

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
