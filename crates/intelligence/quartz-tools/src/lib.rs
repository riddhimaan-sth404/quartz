//! Phase 7: Typed tool registry, proposal-to-action validation, and loop circuit breaker (§11, §21, INV-08).

use std::collections::HashMap;

use quartz_core::ContentDigest;
use quartz_identity::AuthenticationContext;
use quartz_policy::{CapabilityOp, CapabilityToken, PolicyService, check_rule_of_two};
use quartz_types::{
    DomainId, ErrorClass, ExternalEffectClass, QuartzError, QuartzResult, TrustClass,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolRiskClass {
    ReadOnly,
    WorkspaceWrite,
    ExternalNetwork,
    PrivilegedShell,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchema {
    pub name: String,
    pub required_capability: CapabilityOp,
    pub risk_class: ToolRiskClass,
    pub effect_class: ExternalEffectClass,
    pub accesses_private_data: bool,
}

/// Untrusted model-generated tool call proposal (§21, INV-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallProposal {
    pub tool_name: String,
    pub args: serde_json::Value,
    pub origin_trust: TrustClass,
    pub human_approved: bool,
}

/// Typed tool registry enforcing proposal-to-action validation and loop circuit breaking (§11, §21).
pub struct ToolRegistry {
    schemas: HashMap<String, ToolSchema>,
    consecutive_identical_calls: HashMap<String, (ContentDigest, u32)>,
    loop_limit: u32,
}

impl ToolRegistry {
    pub fn new(loop_limit: u32) -> Self {
        Self {
            schemas: HashMap::new(),
            consecutive_identical_calls: HashMap::new(),
            loop_limit,
        }
    }

    pub fn register(&mut self, schema: ToolSchema) {
        self.schemas.insert(schema.name.clone(), schema);
    }

    /// Validate an untrusted tool call proposal against policy, Rule of Two, and loop breaker (INV-08, INV-25).
    pub fn authorize_proposal(
        &mut self,
        policy: &PolicyService,
        auth: &AuthenticationContext,
        token: &CapabilityToken,
        target_domain: Option<DomainId>,
        proposal: &ToolCallProposal,
    ) -> QuartzResult<&ToolSchema> {
        let schema = self.schemas.get(&proposal.tool_name).ok_or_else(|| {
            QuartzError::new(
                ErrorClass::InvalidInput,
                format!("unknown tool {}", proposal.tool_name),
            )
        })?;

        // Check repeated-identical-tool-call circuit breaker (§11)
        let call_digest = ContentDigest::of_canonical(&(&proposal.tool_name, &proposal.args))?;
        let entry = self
            .consecutive_identical_calls
            .entry(proposal.tool_name.clone())
            .or_insert_with(|| (call_digest.clone(), 0));
        if entry.0 == call_digest {
            entry.1 += 1;
            if entry.1 > self.loop_limit {
                return Err(QuartzError::new(
                    ErrorClass::BudgetExceeded,
                    format!(
                        "tool-call loop circuit breaker tripped for {}",
                        proposal.tool_name
                    ),
                ));
            }
        } else {
            *entry = (call_digest, 1);
        }

        // Rule of Two check (INV-25)
        let external_or_irreversible = matches!(
            schema.effect_class,
            ExternalEffectClass::ExternalIdempotent | ExternalEffectClass::ExternalIrreversible
        );
        check_rule_of_two(
            schema.accesses_private_data,
            proposal.origin_trust,
            external_or_irreversible,
            proposal.human_approved,
        )?;

        // Platform capability token check (INV-04, INV-08)
        policy.authorize(
            auth,
            token,
            schema.required_capability,
            target_domain,
            None,
            proposal.human_approved,
        )?;

        Ok(schema)
    }

    /// Authorize and execute a tool call via a caller-supplied sandboxed handler (§18.2, §21).
    pub fn execute_proposal<F>(
        &mut self,
        policy: &PolicyService,
        auth: &AuthenticationContext,
        token: &CapabilityToken,
        target_domain: Option<DomainId>,
        proposal: &ToolCallProposal,
        handler: F,
    ) -> QuartzResult<serde_json::Value>
    where
        F: FnOnce(&ToolSchema, &serde_json::Value) -> QuartzResult<serde_json::Value>,
    {
        let schema = self
            .authorize_proposal(policy, auth, token, target_domain, proposal)?
            .clone();
        handler(&schema, &proposal.args)
    }
}
