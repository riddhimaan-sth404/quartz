//! Phase 9: Epistemic types, typed claims, and support/contradiction evidence graph (§23).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpistemicKind {
    Observation,
    ExternalClaim,
    Inference,
    Hypothesis,
    Prediction,
    Decision,
    VerifiedResult,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub id: Uuid,
    pub kind: EpistemicKind,
    pub statement: String,
    pub confidence: f32,
    pub supporting_evidence: Vec<Uuid>,
    pub contradicting_evidence: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: Uuid,
    pub deterministic: bool,
    pub summary: String,
}

#[derive(Default)]
pub struct EvidenceGraph {
    pub claims: HashMap<Uuid, Claim>,
    pub evidence: HashMap<Uuid, EvidenceItem>,
}

impl EvidenceGraph {
    pub fn add_claim(
        &mut self,
        kind: EpistemicKind,
        statement: impl Into<String>,
        confidence: f32,
    ) -> Uuid {
        let id = Uuid::now_v7();
        self.claims.insert(
            id,
            Claim {
                id,
                kind,
                statement: statement.into(),
                confidence: confidence.clamp(0.0, 1.0),
                supporting_evidence: Vec::new(),
                contradicting_evidence: Vec::new(),
            },
        );
        id
    }

    pub fn add_evidence(&mut self, deterministic: bool, summary: impl Into<String>) -> Uuid {
        let id = Uuid::now_v7();
        self.evidence.insert(
            id,
            EvidenceItem {
                id,
                deterministic,
                summary: summary.into(),
            },
        );
        id
    }

    pub fn link_support(&mut self, claim_id: Uuid, evidence_id: Uuid) -> bool {
        if self.evidence.contains_key(&evidence_id)
            && let Some(claim) = self.claims.get_mut(&claim_id)
        {
            claim.supporting_evidence.push(evidence_id);
            return true;
        }
        false
    }

    pub fn link_contradiction(&mut self, claim_id: Uuid, evidence_id: Uuid) -> bool {
        if self.evidence.contains_key(&evidence_id)
            && let Some(claim) = self.claims.get_mut(&claim_id)
        {
            claim.contradicting_evidence.push(evidence_id);
            return true;
        }
        false
    }

    pub fn is_claim_contested(&self, claim_id: Uuid) -> bool {
        self.claims
            .get(&claim_id)
            .is_some_and(|c| !c.contradicting_evidence.is_empty())
    }
}
