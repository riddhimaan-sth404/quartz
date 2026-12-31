//! Phase 6: Declarative agent Architecture models (§17.2, INV-07).
//! Architecture data is declarative, not arbitrary executable code.

use std::collections::BTreeSet;

use quartz_policy::CapabilityOp;
use quartz_resource::ResourceBudget;
use quartz_types::{ArchitectureId, SecurityTier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlannerStrategy {
    Reactive,
    TreeSearch,
    Adaptive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemoryStrategy {
    Episodic,
    Semantic,
    Hybrid,
    ProvenanceGraph,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPolicy {
    pub max_context_tokens: usize,
    pub deduplicate: bool,
    pub require_provenance_tags: bool,
}

impl Default for ContextPolicy {
    fn default() -> Self {
        Self {
            max_context_tokens: 32_768,
            deduplicate: true,
            require_provenance_tags: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub max_turns: u32,
    pub max_tool_calls: u32,
    pub identical_tool_loop_limit: u32,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            max_turns: 32,
            max_tool_calls: 64,
            identical_tool_loop_limit: 5,
        }
    }
}

/// Versioned declarative agent architecture (§17.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Architecture {
    pub id: ArchitectureId,
    pub version: String,
    pub model_provider: String,
    pub model_name: String,
    pub planner: PlannerStrategy,
    pub memory: MemoryStrategy,
    pub context_policy: ContextPolicy,
    pub execution_policy: ExecutionPolicy,
    pub required_capabilities: BTreeSet<CapabilityOp>,
    pub resource_request: ResourceBudget,
    pub requested_tier: SecurityTier,
    pub role_profile: String,
}
