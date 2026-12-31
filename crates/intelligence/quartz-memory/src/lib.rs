//! Phase 7: Provenance-aware memory store with contradiction links,
//! time-T belief queries, and untrusted-source weight guards (§17.7, INV-25).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use quartz_types::{ErrorClass, EventId, QuartzError, QuartzResult, TrustClass};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemorySourceKind {
    ObservedFact,
    Inference,
    Correction,
    ExternalSource,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryItem {
    pub id: Uuid,
    pub key: String,
    pub value: String,
    pub source_kind: MemorySourceKind,
    pub trust: TrustClass,
    pub confidence: f32,
    pub provenance_events: Vec<EventId>,
    pub supersedes: Option<Uuid>,
    pub contradicts: Vec<Uuid>,
    pub recorded_at: DateTime<Utc>,
}

/// Provenance-aware knowledge store (§17.7).
#[derive(Default, Serialize, Deserialize)]
pub struct MemoryStore {
    items: HashMap<Uuid, MemoryItem>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a memory item. Untrusted external sources are capped at low confidence (§17.7).
    pub fn write(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
        source_kind: MemorySourceKind,
        trust: TrustClass,
        requested_confidence: f32,
        provenance_events: Vec<EventId>,
    ) -> MemoryItem {
        let confidence = match trust {
            TrustClass::External | TrustClass::Model => requested_confidence.min(0.35),
            _ => requested_confidence.clamp(0.0, 1.0),
        };
        let item = MemoryItem {
            id: Uuid::now_v7(),
            key: key.into(),
            value: value.into(),
            source_kind,
            trust,
            confidence,
            provenance_events,
            supersedes: None,
            contradicts: Vec::new(),
            recorded_at: Utc::now(),
        };
        self.items.insert(item.id, item.clone());
        item
    }

    /// Link a contradiction between two beliefs (§17.7).
    pub fn mark_contradiction(&mut self, a: Uuid, b: Uuid) -> QuartzResult<()> {
        if !self.items.contains_key(&a) || !self.items.contains_key(&b) {
            return Err(QuartzError::new(
                ErrorClass::ObjectNotFound,
                "memory item not found for contradiction link",
            ));
        }
        self.items.get_mut(&a).unwrap().contradicts.push(b);
        self.items.get_mut(&b).unwrap().contradicts.push(a);
        Ok(())
    }

    /// Query what the agent believed for `key` at time `t` (§17.7).
    pub fn belief_at(&self, key: &str, t: DateTime<Utc>) -> Vec<&MemoryItem> {
        let mut matches: Vec<&MemoryItem> = self
            .items
            .values()
            .filter(|m| m.key == key && m.recorded_at <= t)
            .collect();
        matches.sort_by_key(|m| m.recorded_at);
        matches
    }

    /// Record a superseding memory item linked to `prior_id` (§17.7).
    #[allow(clippy::too_many_arguments)]
    pub fn supersede(
        &mut self,
        prior_id: Uuid,
        key: impl Into<String>,
        value: impl Into<String>,
        source_kind: MemorySourceKind,
        trust: TrustClass,
        requested_confidence: f32,
        provenance_events: Vec<EventId>,
    ) -> QuartzResult<MemoryItem> {
        if !self.items.contains_key(&prior_id) {
            return Err(QuartzError::new(
                ErrorClass::ObjectNotFound,
                "prior memory item not found for supersession",
            ));
        }
        let mut item = self.write(
            key,
            value,
            source_kind,
            trust,
            requested_confidence,
            provenance_events,
        );
        item.supersedes = Some(prior_id);
        self.items.insert(item.id, item.clone());
        Ok(item)
    }

    /// Keyword/relevance search with exponential age decay and exclusion of superseded items (§17.7, §49).
    pub fn search(
        &self,
        query: &str,
        now: DateTime<Utc>,
        half_life_days: f32,
    ) -> Vec<(&MemoryItem, f32)> {
        let superseded: std::collections::HashSet<Uuid> =
            self.items.values().filter_map(|m| m.supersedes).collect();
        let q_lower = query.to_ascii_lowercase();
        let terms: Vec<&str> = q_lower.split_whitespace().collect();
        let mut scored = Vec::new();
        for item in self.items.values() {
            if superseded.contains(&item.id) {
                continue;
            }
            let hay = format!("{} {}", item.key, item.value).to_ascii_lowercase();
            let hits = terms.iter().filter(|t| hay.contains(**t)).count();
            if !terms.is_empty() && hits == 0 {
                continue;
            }
            let age_days = (now - item.recorded_at).num_seconds().max(0) as f32 / 86_400.0;
            let decay = if half_life_days > 0.0 {
                0.5f32.powf(age_days / half_life_days)
            } else {
                1.0
            };
            let score = item.confidence * decay * (1.0 + hits as f32);
            scored.push((item, score));
        }
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
    }

    pub fn save_to_file(&self, path: &std::path::Path) -> QuartzResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        }
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        std::fs::write(path, data)
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))
    }

    pub fn load_from_file(path: &std::path::Path) -> QuartzResult<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let data = std::fs::read(path)
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        serde_json::from_slice(&data)
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))
    }
}
