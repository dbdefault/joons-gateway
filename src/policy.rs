use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression,
};
use sha2::{Digest, Sha256};

use crate::error::GatewayError;

const DEFAULT_POLICY: &str = r#"
permit(
  principal,
  action == Action::"invoke",
  resource
) when {
  resource.profile == "read-only"
};

permit(
  principal,
  action == Action::"invoke",
  resource
) when {
  principal.role == "admin" &&
  (resource.profile == "admin-read" || resource.profile == "approval-required")
};
"#;

pub struct PolicyEngine {
    policy_set: PolicySet,
    authorizer: Authorizer,
    revision: String,
}

impl PolicyEngine {
    pub fn load(path: Option<&Path>) -> Result<Self, GatewayError> {
        let src = match path {
            Some(p) if p.exists() => std::fs::read_to_string(p).map_err(|e| {
                GatewayError::Policy(format!("failed to read policy '{}': {e}", p.display()))
            })?,
            _ => DEFAULT_POLICY.to_string(),
        };
        let policy_set = PolicySet::from_str(&src)
            .map_err(|e| GatewayError::Policy(format!("invalid cedar policy: {e}")))?;
        let revision = hex::encode(Sha256::digest(src.as_bytes()));
        Ok(Self {
            policy_set,
            authorizer: Authorizer::new(),
            revision,
        })
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn is_allowed(
        &self,
        client_id: &str,
        client_role: &str,
        tool_name: &str,
        tool_profile: &str,
    ) -> Result<bool, GatewayError> {
        let principal_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Client").map_err(|e| GatewayError::Policy(e.to_string()))?,
            EntityId::new(client_id),
        );
        let action_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Action").map_err(|e| GatewayError::Policy(e.to_string()))?,
            EntityId::new("invoke"),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Tool").map_err(|e| GatewayError::Policy(e.to_string()))?,
            EntityId::new(tool_name),
        );

        let mut p_attrs = HashMap::new();
        p_attrs.insert(
            "role".to_string(),
            RestrictedExpression::new_string(client_role.to_string()),
        );
        let principal_entity = Entity::new(principal_uid.clone(), p_attrs, HashSet::new())
            .map_err(|e| GatewayError::Policy(e.to_string()))?;

        let mut r_attrs = HashMap::new();
        r_attrs.insert(
            "profile".to_string(),
            RestrictedExpression::new_string(tool_profile.to_string()),
        );
        let resource_entity = Entity::new(resource_uid.clone(), r_attrs, HashSet::new())
            .map_err(|e| GatewayError::Policy(e.to_string()))?;

        let entities = Entities::from_entities([principal_entity, resource_entity], None)
            .map_err(|e| GatewayError::Policy(e.to_string()))?;

        let request = Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            Context::empty(),
            None,
        )
        .map_err(|e| GatewayError::Policy(e.to_string()))?;

        let response = self
            .authorizer
            .is_authorized(&request, &self.policy_set, &entities);
        Ok(response.decision() == Decision::Allow)
    }
}
