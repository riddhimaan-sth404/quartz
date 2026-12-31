//! Phase 9: EvaluationProfile, Pareto comparison, and holdout isolation/rate-limiting (§17.10, §25).

use std::collections::HashMap;

use quartz_types::{AgentId, ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DatasetSplit {
    Train,
    Validation,
    Holdout,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiObjectiveScore {
    pub accuracy: f64,
    pub cost_usd: f64,
    pub latency_ms: u64,
}

impl MultiObjectiveScore {
    /// True if `self` Pareto-dominates `other` (better or equal on all, strictly better on >= 1).
    pub fn pareto_dominates(&self, other: &Self) -> bool {
        let ge = self.accuracy >= other.accuracy
            && self.cost_usd <= other.cost_usd
            && self.latency_ms <= other.latency_ms;
        let gt = self.accuracy > other.accuracy
            || self.cost_usd < other.cost_usd
            || self.latency_ms < other.latency_ms;
        ge && gt
    }
}

/// Mediated evaluator protecting holdout tasks and thresholds from candidate probing (§17.10, §25).
pub struct HoldoutEvaluator {
    pub profile_id: Uuid,
    pub min_accuracy_threshold: f64,
    pub max_holdout_probes: u32,
    probe_counts: HashMap<AgentId, u32>,
}

impl HoldoutEvaluator {
    pub fn new(min_accuracy_threshold: f64, max_holdout_probes: u32) -> Self {
        Self {
            profile_id: Uuid::now_v7(),
            min_accuracy_threshold,
            max_holdout_probes,
            probe_counts: HashMap::new(),
        }
    }

    /// Candidates cannot read the holdout set or raw thresholds directly (§17.10).
    pub fn request_holdout_read(&self, is_candidate: bool) -> QuartzResult<()> {
        if is_candidate {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "candidate architectures are forbidden from reading holdout sets or thresholds",
            ));
        }
        Ok(())
    }

    /// Rate-limited holdout evaluation returning only a bounded pass/fail result (§17.10, §25).
    pub fn evaluate_candidate(
        &mut self,
        candidate: AgentId,
        observed_accuracy: f64,
    ) -> QuartzResult<bool> {
        let count = self.probe_counts.entry(candidate).or_insert(0);
        if *count >= self.max_holdout_probes {
            return Err(QuartzError::new(
                ErrorClass::QuotaExceeded,
                "holdout evaluation probe rate limit exceeded",
            ));
        }
        *count += 1;
        Ok(observed_accuracy >= self.min_accuracy_threshold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holdout_evaluator_blocks_direct_reads_and_rate_limits_probes() {
        let mut eval = HoldoutEvaluator::new(0.85, 2);
        assert!(eval.request_holdout_read(true).is_err());
        let cand = AgentId::new();
        assert!(!eval.evaluate_candidate(cand, 0.7).unwrap());
        assert!(eval.evaluate_candidate(cand, 0.9).unwrap());
        assert!(eval.evaluate_candidate(cand, 0.95).is_err());
    }
}
