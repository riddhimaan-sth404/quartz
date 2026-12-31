//! Advisory metadata-only persistence classifier with holdout drift monitoring (§14.7).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceTier {
    FrequentSnapshot,
    ArchivalSnapshot,
    EphemeralNoRetention,
}

/// Metadata-only input features; file content is never read (§14.7).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MetadataFeatures {
    pub size_bytes: u64,
    pub age_secs: u64,
    pub mtime_age_secs: u64,
    pub is_build_or_cache_ext: bool,
    pub domain_role_priority: u8, // 0=ephemeral, 1=standard, 2=critical
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceRecommendation {
    pub model_version: String,
    pub proposed_tier: PersistenceTier,
    pub confidence: f32,
    pub advisory_only: bool,
    pub degraded_to_default: bool,
}

/// Boosted decision-stump ensemble for advisory persistence scoring (§14.7).
#[derive(Debug, Clone)]
pub struct PersistenceClassifier {
    pub model_version: String,
    pub enabled: bool,
    pub min_holdout_accuracy: f32,
}

impl Default for PersistenceClassifier {
    fn default() -> Self {
        Self {
            model_version: "gbdt-meta-v0.1".into(),
            enabled: true,
            min_holdout_accuracy: 0.75,
        }
    }
}

impl PersistenceClassifier {
    pub fn classify(&self, f: MetadataFeatures) -> PersistenceRecommendation {
        if !self.enabled {
            return PersistenceRecommendation {
                model_version: self.model_version.clone(),
                proposed_tier: PersistenceTier::ArchivalSnapshot,
                confidence: 1.0,
                advisory_only: true,
                degraded_to_default: true,
            };
        }

        // Additive tree-stump score: positive => frequent, negative => ephemeral
        let mut score: f32 = 0.0;
        score += if f.is_build_or_cache_ext { -1.8 } else { 0.4 };
        score += if f.mtime_age_secs < 3600 {
            1.1
        } else if f.mtime_age_secs > 86_400 * 30 {
            -0.7
        } else {
            0.1
        };
        score += match f.domain_role_priority {
            2 => 1.2,
            1 => 0.3,
            _ => -1.0,
        };
        score += if f.size_bytes > 512 * 1024 * 1024 {
            -0.6
        } else {
            0.2
        };

        let (proposed_tier, confidence) = if score >= 1.0 {
            (
                PersistenceTier::FrequentSnapshot,
                (score / 3.0).clamp(0.5, 0.99),
            )
        } else if score <= -0.8 {
            (
                PersistenceTier::EphemeralNoRetention,
                ((-score) / 3.0).clamp(0.5, 0.99),
            )
        } else {
            (PersistenceTier::ArchivalSnapshot, 0.65)
        };

        PersistenceRecommendation {
            model_version: self.model_version.clone(),
            proposed_tier,
            confidence,
            advisory_only: true,
            degraded_to_default: false,
        }
    }

    /// Evaluate against fixed holdout; below-threshold accuracy disables classifier and restores default (§14.7).
    pub fn evaluate_holdout(&mut self, holdout: &[(MetadataFeatures, PersistenceTier)]) -> f32 {
        if holdout.is_empty() {
            return 1.0;
        }
        let correct = holdout
            .iter()
            .filter(|(feat, expected)| self.classify(*feat).proposed_tier == *expected)
            .count();
        let acc = correct as f32 / holdout.len() as f32;
        if acc < self.min_holdout_accuracy {
            self.enabled = false;
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_is_advisory_and_disables_on_holdout_drift() {
        let mut clf = PersistenceClassifier::default();
        let active_src = MetadataFeatures {
            size_bytes: 4096,
            age_secs: 600,
            mtime_age_secs: 30,
            is_build_or_cache_ext: false,
            domain_role_priority: 2,
        };
        let rec = clf.classify(active_src);
        assert!(rec.advisory_only);
        assert_eq!(rec.proposed_tier, PersistenceTier::FrequentSnapshot);

        // Simulate severe drift on holdout -> disables classifier and falls back to default
        let drifted = vec![(active_src, PersistenceTier::EphemeralNoRetention); 4];
        let acc = clf.evaluate_holdout(&drifted);
        assert!(acc < clf.min_holdout_accuracy);
        assert!(!clf.enabled);
        let fallback = clf.classify(active_src);
        assert!(fallback.degraded_to_default);
        assert_eq!(fallback.proposed_tier, PersistenceTier::ArchivalSnapshot);
    }
}
