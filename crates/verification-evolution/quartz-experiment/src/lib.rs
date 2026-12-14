//! Phase 9: Controlled experiment lifecycle (§17.11, §51).

use quartz_evaluation::MultiObjectiveScore;
use quartz_types::ArchitectureId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Experiment {
    pub id: Uuid,
    pub hypothesis: String,
    pub control_arch: ArchitectureId,
    pub candidate_arch: ArchitectureId,
    pub control_score: Option<MultiObjectiveScore>,
    pub candidate_score: Option<MultiObjectiveScore>,
}

impl Experiment {
    pub fn new(
        hypothesis: impl Into<String>,
        control_arch: ArchitectureId,
        candidate_arch: ArchitectureId,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            hypothesis: hypothesis.into(),
            control_arch,
            candidate_arch,
            control_score: None,
            candidate_score: None,
        }
    }

    pub fn run<F>(&mut self, mut eval_fn: F) -> bool
    where
        F: FnMut(ArchitectureId) -> MultiObjectiveScore,
    {
        let ctrl = eval_fn(self.control_arch);
        let cand = eval_fn(self.candidate_arch);
        let wins = cand.pareto_dominates(&ctrl);
        self.control_score = Some(ctrl);
        self.candidate_score = Some(cand);
        wins
    }
}
