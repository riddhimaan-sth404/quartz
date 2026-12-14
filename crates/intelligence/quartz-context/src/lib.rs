//! Phase 7: Provenance-aware context budgeting, trust/taint propagation,
//! and quarantined readers (§22, INV-25).

use quartz_types::{ErrorClass, QuartzError, QuartzResult, TrustClass};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextItem {
    pub source_id: String,
    pub content: String,
    pub trust: TrustClass,
    pub estimated_tokens: usize,
}

/// Budgeted, provenance-aware context package (§22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPackage {
    pub items: Vec<ContextItem>,
    pub effective_trust: TrustClass,
    pub total_tokens: usize,
}

pub struct ContextBuilder {
    max_tokens: usize,
}

impl ContextBuilder {
    pub fn new(max_tokens: usize) -> Self {
        Self { max_tokens }
    }

    /// Build context within token budget; effective trust is the least-trusted item (INV-25).
    pub fn build(&self, candidates: Vec<ContextItem>) -> QuartzResult<ContextPackage> {
        let mut items = Vec::new();
        let mut total_tokens = 0usize;
        let mut effective_trust = TrustClass::Platform;

        for item in candidates {
            if total_tokens + item.estimated_tokens > self.max_tokens {
                continue;
            }
            effective_trust = effective_trust.combine(item.trust);
            total_tokens += item.estimated_tokens;
            items.push(item);
        }

        if items.is_empty() && self.max_tokens == 0 {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                "zero context token budget",
            ));
        }
        if items.is_empty() {
            effective_trust = TrustClass::Verified;
        }

        Ok(ContextPackage {
            items,
            effective_trust,
            total_tokens,
        })
    }

    /// Build context with deduplication by `source_id`, trust prioritization (highest trust first),
    /// and optional exclusion of untrusted external items for quarantined readers (§18.2, §22).
    pub fn build_prioritized(
        &self,
        mut candidates: Vec<ContextItem>,
        allow_external: bool,
    ) -> QuartzResult<ContextPackage> {
        let mut seen = std::collections::HashSet::new();
        candidates.retain(|c| (allow_external || c.trust != TrustClass::External) && seen.insert(c.source_id.clone()));
        candidates.sort_by_key(|c| std::cmp::Reverse(c.trust as u8));
        self.build(candidates)
    }
}
