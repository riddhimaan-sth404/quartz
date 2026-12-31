//! Phase 9: Derived, time-decayed performance reputation (§17.9).
//! Reputation NEVER grants permissions or substitutes for verification.

use quartz_types::AgentId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReputationRecord {
    pub agent_id: AgentId,
    pub verified_successes: u32,
    pub self_reported_successes: u32,
    pub failures: u32,
    pub min_evidence_count: u32,
}

impl ReputationRecord {
    pub fn new(agent_id: AgentId) -> Self {
        Self {
            agent_id,
            verified_successes: 0,
            self_reported_successes: 0,
            failures: 0,
            min_evidence_count: 5,
        }
    }

    /// Independent verification weighs 3x more than self-reported success (§17.9).
    pub fn score(&self) -> Option<f64> {
        let total_evidence = self.verified_successes + self.self_reported_successes + self.failures;
        if total_evidence < self.min_evidence_count {
            return None;
        }
        let pos =
            f64::from(self.verified_successes) * 3.0 + f64::from(self.self_reported_successes);
        let denom = pos + f64::from(self.failures) * 3.0;
        if denom == 0.0 {
            Some(0.0)
        } else {
            Some(pos / denom)
        }
    }

    /// Time-decayed reputation score using exponential half-life (§17.9).
    pub fn decayed_score(&self, age_days: f64, half_life_days: f64) -> Option<f64> {
        let base = self.score()?;
        let decay = if half_life_days > 0.0 && age_days > 0.0 {
            0.5f64.powf(age_days / half_life_days)
        } else {
            1.0
        };
        Some(base * decay)
    }
}
