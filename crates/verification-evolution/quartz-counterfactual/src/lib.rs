//! Phase 9: Isolated CounterfactualEnv branch environments (§17.11).

use quartz_types::{DomainId, SnapshotId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualEnv {
    pub id: Uuid,
    pub base_snapshot: SnapshotId,
    pub isolated_domain: DomainId,
    pub intervention_label: String,
    pub can_mutate_production: bool,
}

impl CounterfactualEnv {
    pub fn new(
        base_snapshot: SnapshotId,
        isolated_domain: DomainId,
        intervention_label: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            base_snapshot,
            isolated_domain,
            intervention_label: intervention_label.into(),
            can_mutate_production: false, // §17.11: isolated from production state
        }
    }

    /// Execute an isolated counterfactual intervention with guaranteed cleanup (§17.11, §51).
    pub fn run_intervention<T, F, C>(&self, run_fn: F, cleanup_fn: C) -> T
    where
        F: FnOnce(&Self) -> T,
        C: FnOnce(DomainId),
    {
        let out = run_fn(self);
        cleanup_fn(self.isolated_domain);
        out
    }
}
