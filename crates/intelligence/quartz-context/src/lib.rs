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
        candidates.retain(|c| {
            (allow_external || c.trust != TrustClass::External) && seen.insert(c.source_id.clone())
        });
        candidates.sort_by_key(|c| std::cmp::Reverse(c.trust as u8));
        self.build(candidates)
    }
}

/// Quarantined reader: ingests untrusted EXTERNAL text with zero tools/private data
/// and returns only schema-validated typed values (§22, INV-25).
pub struct QuarantinedReader;

impl QuarantinedReader {
    pub fn extract_typed_json<T: serde::de::DeserializeOwned>(
        untrusted_item: &ContextItem,
    ) -> QuartzResult<T> {
        if untrusted_item.content.len() > 64 * 1024 {
            return Err(QuartzError::new(
                ErrorClass::InvalidInput,
                "quarantined reader payload exceeds 64 KiB limit",
            ));
        }
        serde_json::from_str::<T>(&untrusted_item.content).map_err(|e| {
            QuartzError::new(
                ErrorClass::InvalidInput,
                format!("quarantined reader schema validation failed: {e}"),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    struct ExtractedSummary {
        status: String,
        count: u32,
    }

    #[test]
    fn quarantined_reader_validates_schema_and_builder_propagates_taint() {
        let item = ContextItem {
            source_id: "web-1".into(),
            content: r#"{"status":"ok","count":3}"#.into(),
            trust: TrustClass::External,
            estimated_tokens: 10,
        };
        let parsed: ExtractedSummary = QuarantinedReader::extract_typed_json(&item).unwrap();
        assert_eq!(parsed.count, 3);

        let pkg = ContextBuilder::new(100)
            .build(vec![
                ContextItem {
                    source_id: "sys".into(),
                    content: "policy".into(),
                    trust: TrustClass::Platform,
                    estimated_tokens: 5,
                },
                item,
            ])
            .unwrap();
        assert_eq!(pkg.effective_trust, TrustClass::External);
    }
}
