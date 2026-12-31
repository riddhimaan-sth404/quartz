//! Phase 6 & 8: Bounded dynamic construction, ConstructionPolicy,
//! AgentTopology, and non-recursive AgentResult (§19).

use std::collections::{BTreeSet, HashMap, HashSet};

use quartz_core::ContentDigest;
use quartz_policy::CapabilityOp;
use quartz_resource::ResourceBudget;
use quartz_types::{AgentId, ArchitectureId, ErrorClass, ExecutionId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSpec {
    pub role: String,
    pub architecture_id: ArchitectureId,
    pub requested_ops: BTreeSet<CapabilityOp>,
    pub budget: ResourceBudget,
    pub lifetime_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstructionPolicy {
    pub max_children_per_parent: usize,
    pub max_total_descendants: usize,
    pub max_depth: u32,
    pub max_lifetime_secs: u64,
    pub allowed_roles: BTreeSet<String>,
    pub capability_ceiling: BTreeSet<CapabilityOp>,
    pub budget_ceiling: ResourceBudget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentResult {
    pub execution_id: ExecutionId,
    pub agent_id: AgentId,
    pub success: bool,
    /// Non-recursive reference to output artifact/ChangeSet (§19.3).
    pub output_digest: ContentDigest,
    pub verified: bool,
}

/// Bounded parent/child topology (§19.2). Topology never confers authority.
#[derive(Default)]
pub struct AgentTopology {
    children: HashMap<AgentId, Vec<AgentId>>,
    parents: HashMap<AgentId, AgentId>,
    depths: HashMap<AgentId, u32>,
}

impl AgentTopology {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_root(&mut self, root: AgentId) {
        self.depths.insert(root, 0);
    }

    /// Validate and register a child spawn against `ConstructionPolicy` (§19.1, INV-06, INV-09).
    pub fn spawn_child(
        &mut self,
        parent: AgentId,
        child: AgentId,
        spec: &AgentSpec,
        policy: &ConstructionPolicy,
    ) -> QuartzResult<()> {
        if parent == child || self.parents.contains_key(&child) || self.depths.contains_key(&child)
        {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                "cycle or duplicate child in agent topology",
            ));
        }

        let parent_depth = *self.depths.get(&parent).ok_or_else(|| {
            QuartzError::new(
                ErrorClass::ObjectNotFound,
                "parent agent is not registered in the topology",
            )
        })?;
        let child_depth = parent_depth + 1;
        if child_depth > policy.max_depth {
            return Err(QuartzError::new(
                ErrorClass::QuotaExceeded,
                format!(
                    "spawn depth {child_depth} exceeds max_depth {}",
                    policy.max_depth
                ),
            ));
        }

        let siblings = self.children.get(&parent).map(Vec::len).unwrap_or(0);
        if siblings >= policy.max_children_per_parent {
            return Err(QuartzError::new(
                ErrorClass::QuotaExceeded,
                "max_children_per_parent exceeded",
            ));
        }

        if self.count_descendants(parent) >= policy.max_total_descendants {
            return Err(QuartzError::new(
                ErrorClass::QuotaExceeded,
                "max_total_descendants exceeded",
            ));
        }

        if !policy.allowed_roles.contains(&spec.role) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!("role {} not permitted by ConstructionPolicy", spec.role),
            ));
        }

        if !spec.requested_ops.is_subset(&policy.capability_ceiling) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "child requested capabilities exceed parent capability ceiling",
            ));
        }

        if spec.lifetime_secs > policy.max_lifetime_secs {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                "child lifetime exceeds max_lifetime_secs",
            ));
        }

        policy.budget_ceiling.validate_child_request(&spec.budget)?;

        self.children.entry(parent).or_default().push(child);
        self.parents.insert(child, parent);
        self.depths.insert(child, child_depth);
        Ok(())
    }

    pub fn children_of(&self, parent: AgentId) -> &[AgentId] {
        self.children.get(&parent).map(Vec::as_slice).unwrap_or(&[])
    }

    fn count_descendants(&self, root: AgentId) -> usize {
        let mut visited = HashSet::new();
        let mut stack = vec![root];
        let mut count = 0;
        while let Some(cur) = stack.pop() {
            if let Some(kids) = self.children.get(&cur) {
                for &k in kids {
                    if visited.insert(k) {
                        count += 1;
                        stack.push(k);
                    }
                }
            }
        }
        count
    }
}

/// Unique spawn request identifier.
pub type SpawnRequestId = Uuid;

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ConstructionPolicy {
        ConstructionPolicy {
            max_children_per_parent: 4,
            max_total_descendants: 8,
            max_depth: 4,
            max_lifetime_secs: 60,
            allowed_roles: ["worker".to_string()].into_iter().collect(),
            capability_ceiling: BTreeSet::new(),
            budget_ceiling: ResourceBudget::default(),
        }
    }

    fn spec() -> AgentSpec {
        AgentSpec {
            role: "worker".into(),
            architecture_id: ArchitectureId::new(),
            requested_ops: BTreeSet::new(),
            budget: ResourceBudget::default(),
            lifetime_secs: 10,
        }
    }

    #[test]
    fn topology_rejects_cycles_and_unknown_parents() {
        let policy = policy();
        let mut topology = AgentTopology::new();
        let root = AgentId::new();
        topology.register_root(root);
        let child = AgentId::new();
        topology.spawn_child(root, child, &spec(), &policy).unwrap();

        // A root that is already an ancestor must not become a child of its
        // own descendant: that would create a cycle in the topology.
        assert!(topology.spawn_child(child, root, &spec(), &policy).is_err());
        // Unknown parents are rejected instead of silently treated as depth 0.
        assert!(
            topology
                .spawn_child(AgentId::new(), AgentId::new(), &spec(), &policy)
                .is_err()
        );
        // The valid edge is still there.
        assert_eq!(topology.children_of(root), &[child]);
    }
}
