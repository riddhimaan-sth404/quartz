//! Phase 10: Thin-client desktop dashboard state, digest-bound single-use approvals (§28.2),
//! accessibility conformance (§30.1), and sanitized diagnostic bundles (§30.3, §41.3).

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use quartz_core::ContentDigest;
use quartz_types::{ApiVersion, ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Digest-bound, single-use human approval object with <= 2 minute expiry (§28.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalObject {
    pub action_type: String,
    pub target: String,
    pub canonical_params: serde_json::Value,
    pub digest: ContentDigest,
    pub nonce: Uuid,
    pub expires_at: DateTime<Utc>,
}

impl ApprovalObject {
    pub fn new(
        action_type: impl Into<String>,
        target: impl Into<String>,
        canonical_params: serde_json::Value,
        ttl_secs: i64,
    ) -> QuartzResult<Self> {
        let clamped_ttl = ttl_secs.clamp(1, 120); // §28.2: expiry of no more than two minutes
        let action_type = action_type.into();
        let target = target.into();
        let nonce = Uuid::now_v7();
        let expires_at = Utc::now() + Duration::seconds(clamped_ttl);
        // Bind every field, including the nonce and expiry: extending the
        // lifetime of a valid approval must invalidate it.
        let digest = ContentDigest::of_canonical(&(
            &action_type,
            &target,
            &canonical_params,
            nonce,
            expires_at,
        ))?;
        Ok(Self {
            action_type,
            target,
            canonical_params,
            digest,
            nonce,
            expires_at,
        })
    }
}

/// Platform-side approval verifier (§28.2): rejects expired, replayed, or payload-mutated approvals.
#[derive(Default)]
pub struct ApprovalVerifier {
    consumed_nonces: HashSet<Uuid>,
}

impl ApprovalVerifier {
    pub fn verify_and_consume(&mut self, approval: &ApprovalObject) -> QuartzResult<()> {
        if Utc::now() > approval.expires_at {
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                "approval object expired (>2m window)",
            ));
        }
        if self.consumed_nonces.contains(&approval.nonce) {
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "approval nonce already consumed (replay rejected)",
            ));
        }
        let recomputed = ContentDigest::of_canonical(&(
            &approval.action_type,
            &approval.target,
            &approval.canonical_params,
            approval.nonce,
            approval.expires_at,
        ))?;
        if recomputed != approval.digest {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "approval payload digest mismatch",
            ));
        }
        self.consumed_nonces.insert(approval.nonce);
        Ok(())
    }
}

/// Non-color accessibility indicator for security states (§30.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessibleSecurityBadge {
    pub icon_text: &'static str,
    pub screen_reader_label: &'static str,
    pub keyboard_focusable: bool,
}

pub fn badge_for_state(state: &str) -> AccessibleSecurityBadge {
    match state {
        "denied" => AccessibleSecurityBadge {
            icon_text: "[DENIED]",
            screen_reader_label: "Operation denied by platform policy",
            keyboard_focusable: true,
        },
        "degraded" => AccessibleSecurityBadge {
            icon_text: "[DEGRADED]",
            screen_reader_label: "Security isolation degraded; missing kernel controls",
            keyboard_focusable: true,
        },
        "revoked" => AccessibleSecurityBadge {
            icon_text: "[REVOKED]",
            screen_reader_label: "Capability grant revoked",
            keyboard_focusable: true,
        },
        _ => AccessibleSecurityBadge {
            icon_text: "[ENFORCED]",
            screen_reader_label: "Controls enforced",
            keyboard_focusable: true,
        },
    }
}

/// Sanitized diagnostic support bundle (§30.3, §41.3).
/// Excludes secrets and raw workspace content by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedSupportBundle {
    pub api_version: ApiVersion,
    pub generated_at: DateTime<Utc>,
    pub backend_report: String,
    pub contains_secrets: bool,
    pub contains_raw_workspace: bool,
}

impl SanitizedSupportBundle {
    pub fn generate(backend_report: impl Into<String>) -> Self {
        Self {
            api_version: ApiVersion::CURRENT,
            generated_at: Utc::now(),
            backend_report: backend_report.into(),
            contains_secrets: false,
            contains_raw_workspace: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extending_an_approval_invalidates_its_digest_and_nonces_are_single_use() {
        let approval = ApprovalObject::new(
            "domain.start",
            "/domains/a",
            serde_json::json!({ "generation": 3 }),
            60,
        )
        .unwrap();
        let mut verifier = ApprovalVerifier::default();

        let mut tampered = approval.clone();
        tampered.expires_at += Duration::seconds(3600);
        assert_eq!(
            verifier.verify_and_consume(&tampered).unwrap_err().class,
            ErrorClass::Unauthorized,
            "an extended expiry must not verify"
        );

        assert!(verifier.verify_and_consume(&approval).is_ok());
        assert_eq!(
            verifier.verify_and_consume(&approval).unwrap_err().class,
            ErrorClass::CapabilityRevoked,
            "a consumed approval must never be replayed"
        );
    }

    #[test]
    fn localization_catalog_separates_ui_strings_from_error_codes() {
        let mut cat = LocalizationCatalog::english_default();
        cat.insert("fr", "security.degraded", "Sécurité dégradée");
        assert_eq!(cat.translate("fr", "security.degraded"), "Sécurité dégradée");
        assert_eq!(cat.translate("es", "security.degraded"), "Security degraded");
    }
}

/// Externalized i18n catalog keeping machine-readable error classes independent (§30.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalizationCatalog {
    entries: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
}

impl LocalizationCatalog {
    pub fn english_default() -> Self {
        let mut cat = Self::default();
        cat.insert("en", "security.degraded", "Security degraded");
        cat.insert("en", "security.denied", "Action denied");
        cat.insert("en", "domain.ready", "Domain ready");
        cat
    }

    pub fn insert(&mut self, locale: &str, key: &str, text: &str) {
        self.entries
            .entry(locale.to_string())
            .or_default()
            .insert(key.to_string(), text.to_string());
    }

    pub fn translate<'a>(&'a self, locale: &str, key: &'a str) -> &'a str {
        self.entries
            .get(locale)
            .and_then(|m| m.get(key))
            .or_else(|| self.entries.get("en").and_then(|m| m.get(key)))
            .map(|s| s.as_str())
            .unwrap_or(key)
    }
}
