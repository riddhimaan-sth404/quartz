//! Phase 9: Bounded critic execution and evidence-linked critiques (§23).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Critique {
    pub claim_id: Uuid,
    pub concern: String,
    pub rationale: String,
    pub evidence_ids: Vec<Uuid>,
    pub blocking: bool,
}

/// Bounded critic loop collecting evidence-linked critiques (§18.3, §23, §51).
#[derive(Default)]
pub struct CriticRunner {
    pub max_rounds: usize,
    pub critiques: Vec<Critique>,
}

impl CriticRunner {
    pub fn new(max_rounds: usize) -> Self {
        Self {
            max_rounds,
            critiques: Vec::new(),
        }
    }

    pub fn run_critique<F>(&mut self, claim_id: Uuid, mut evaluator: F) -> Vec<Critique>
    where
        F: FnMut(usize, Uuid) -> Option<Critique>,
    {
        let mut produced = Vec::new();
        for round in 0..self.max_rounds {
            if let Some(c) = evaluator(round, claim_id) {
                let blocking = c.blocking;
                self.critiques.push(c.clone());
                produced.push(c);
                if blocking {
                    break;
                }
            } else {
                break;
            }
        }
        produced
    }

    pub fn has_blocking_concern(&self, claim_id: Uuid) -> bool {
        self.critiques.iter().any(|c| c.claim_id == claim_id && c.blocking)
    }
}
