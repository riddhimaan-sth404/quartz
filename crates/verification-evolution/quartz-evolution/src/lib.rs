//! Phase 9: Genome extraction and gated evolution (§17.12, §25, §51, INV-19).
//! Candidates CANNOT mutate identity, security grants, or verification gates.

use quartz_architecture::{Architecture, MemoryStrategy, PlannerStrategy};
use quartz_types::{ErrorClass, QuartzError, QuartzResult};
use quartz_verification::evaluate_promotion_gate;
use serde::{Deserialize, Serialize};

/// Explicitly evolvable subset of an Architecture (§17.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genome {
    pub model_name: String,
    pub planner: PlannerStrategy,
    pub memory: MemoryStrategy,
}

impl Genome {
    pub fn extract(arch: &Architecture) -> Self {
        Self {
            model_name: arch.model_name.clone(),
            planner: arch.planner,
            memory: arch.memory,
        }
    }

    /// Apply evolvable genome fields to a candidate copy without altering security grants or identity (INV-19).
    pub fn apply_to_candidate(&self, base: &Architecture) -> Architecture {
        let mut candidate = base.clone();
        candidate.model_name = self.model_name.clone();
        candidate.planner = self.planner;
        candidate.memory = self.memory;
        candidate
    }
}

/// Promote a candidate only if security boundaries are unchanged and verification gates pass (INV-19, INV-20).
pub fn promote_candidate(
    trusted_base: &Architecture,
    candidate: &Architecture,
    deterministic_checks_passed: bool,
    llm_judge_approved: bool,
) -> QuartzResult<Architecture> {
    if candidate.required_capabilities != trusted_base.required_capabilities
        || candidate.requested_tier != trusted_base.requested_tier
        || candidate.model_provider != trusted_base.model_provider
        || candidate.context_policy != trusted_base.context_policy
        || candidate.execution_policy != trusted_base.execution_policy
        || candidate.resource_request != trusted_base.resource_request
        || candidate.role_profile != trusted_base.role_profile
    {
        return Err(QuartzError::new(
            ErrorClass::PromotionDenied,
            "candidate evolution cannot alter security, provider, context, execution, resource, or role policy",
        ));
    }

    evaluate_promotion_gate(deterministic_checks_passed, llm_judge_approved)?;
    Ok(candidate.clone())
}

/// Generate mutated candidate genomes from a base Architecture (§17.12, §25, §51).
pub fn mutate_candidates(
    base: &Architecture,
    models: &[&str],
    planners: &[PlannerStrategy],
    memories: &[MemoryStrategy],
) -> Vec<Architecture> {
    let mut out = Vec::new();
    for &m in models {
        for &p in planners {
            for &mem in memories {
                let g = Genome {
                    model_name: m.to_string(),
                    planner: p,
                    memory: mem,
                };
                out.push(g.apply_to_candidate(base));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evolution_rejects_security_policy_mutation() {
        let base = Architecture {
            id: quartz_types::ArchitectureId::new(),
            version: "0.1.0".into(),
            model_provider: "anthropic".into(),
            model_name: "claude".into(),
            planner: PlannerStrategy::Adaptive,
            memory: MemoryStrategy::Hybrid,
            context_policy: quartz_architecture::ContextPolicy::default(),
            execution_policy: quartz_architecture::ExecutionPolicy::default(),
            required_capabilities: std::collections::BTreeSet::new(),
            resource_request: Default::default(),
            requested_tier: quartz_types::SecurityTier::Standard,
            role_profile: "implementer".into(),
        };
        let mut bad = base.clone();
        bad.requested_tier = quartz_types::SecurityTier::Degraded;
        assert!(promote_candidate(&base, &bad, true, true).is_err());
    }
}
