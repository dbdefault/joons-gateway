use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::RwLock;

use crate::config::OAuthSection;
use crate::error::GatewayError;

#[derive(Debug, Clone)]
pub struct VerifiedIdentity {
    pub client_id: String,
    pub user_id: String,
}

#[derive(Debug, Deserialize)]
struct TokenClaims {
    sub: String,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
}

struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
}

pub struct OAuthVerifier {
    http: reqwest::Client,
    cache: Arc<RwLock<Option<CachedJwks>>>,
}

impl Default for OAuthVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl OAuthVerifier {
    pub fn new() -> Self {
        Self {
            http: reqwest::Client::new(),
            cache: Arc::new(RwLock::new(None)),
        }
    }

    pub fn is_enforced(cfg: &OAuthSection) -> bool {
        !cfg.issuer.trim().is_empty() && !cfg.jwks_uri.trim().is_empty()
    }

    async fn fetch_jwks(&self, jwks_uri: &str, force: bool) -> Result<JwkSet, GatewayError> {
        if !force {
            let guard = self.cache.read().await;
            if let Some(cached) = &*guard
                && cached.fetched_at.elapsed() < Duration::from_secs(300)
            {
                return Ok(cached.jwks.clone());
            }
        }
        let jwks: JwkSet = self
            .http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| GatewayError::Unauthorized(format!("JWKS fetch failed: {e}")))?
            .error_for_status()
            .map_err(|e| GatewayError::Unauthorized(format!("JWKS HTTP error: {e}")))?
            .json()
            .await
            .map_err(|e| GatewayError::Unauthorized(format!("invalid JWKS JSON: {e}")))?;

        let mut guard = self.cache.write().await;
        *guard = Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: Instant::now(),
        });
        Ok(jwks)
    }

    pub async fn verify_bearer(
        &self,
        token: &str,
        cfg: &OAuthSection,
    ) -> Result<VerifiedIdentity, GatewayError> {
        let header = decode_header(token)
            .map_err(|e| GatewayError::Unauthorized(format!("invalid JWT header: {e}")))?;
        let kid = header
            .kid
            .ok_or_else(|| GatewayError::Unauthorized("JWT missing 'kid' header".to_string()))?;

        let mut jwks = self.fetch_jwks(&cfg.jwks_uri, false).await?;
        let jwk = match jwks.find(&kid) {
            Some(found) => found.clone(),
            None => {
                jwks = self.fetch_jwks(&cfg.jwks_uri, true).await?;
                jwks.find(&kid)
                    .ok_or_else(|| {
                        GatewayError::Unauthorized(format!("unknown JWKS key id '{kid}'"))
                    })?
                    .clone()
            }
        };

        let alg = match &jwk.algorithm {
            AlgorithmParameters::RSA(_) => Algorithm::RS256,
            AlgorithmParameters::EllipticCurve(_) => Algorithm::ES256,
            AlgorithmParameters::OctetKeyPair(_) => Algorithm::EdDSA,
            _ => {
                return Err(GatewayError::Unauthorized(
                    "unsupported JWK algorithm".to_string(),
                ));
            }
        };

        let decoding_key = DecodingKey::from_jwk(&jwk)
            .map_err(|e| GatewayError::Unauthorized(format!("invalid JWK key: {e}")))?;

        let mut validation = Validation::new(alg);
        validation.set_issuer(&[cfg.issuer.as_str()]);
        if !cfg.audience.is_empty() {
            validation.set_audience(&[cfg.audience.as_str()]);
        } else {
            validation.validate_aud = false;
        }

        let data = decode::<TokenClaims>(token, &decoding_key, &validation)
            .map_err(|e| GatewayError::Unauthorized(format!("JWT verification failed: {e}")))?;

        let client_id = data
            .claims
            .client_id
            .or(data.claims.azp)
            .unwrap_or_else(|| data.claims.sub.clone());

        Ok(VerifiedIdentity {
            client_id,
            user_id: data.claims.sub,
        })
    }
}
