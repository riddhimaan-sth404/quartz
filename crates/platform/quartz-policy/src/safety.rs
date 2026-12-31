//! Operational safety controls: digest-bound approvals (§28.2), global lockdown (§11), and break-glass (§11).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use quartz_types::{ErrorClass, PrincipalId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub nonce: String,
    pub action_type: String,
    pub target: String,
    pub canonical_params: String,
    pub sha256_digest: String,
    pub expires_at: DateTime<Utc>,
}

impl ApprovalChallenge {
    pub fn compute_digest(action_type: &str, target: &str, canonical_params: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(action_type.as_bytes());
        hasher.update(b"\0");
        hasher.update(target.as_bytes());
        hasher.update(b"\0");
        hasher.update(canonical_params.as_bytes());
        hex::encode(hasher.finalize())
    }
}

/// Single-use, 120-second digest-bound approval gate (§28.2).
#[derive(Default)]
pub struct ApprovalGate {
    pending: HashMap<String, ApprovalChallenge>,
    consumed: HashSet<String>,
}

impl ApprovalGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue_challenge(
        &mut self,
        action_type: impl Into<String>,
        target: impl Into<String>,
        canonical_params: impl Into<String>,
    ) -> ApprovalChallenge {
        let action_type = action_type.into();
        let target = target.into();
        let canonical_params = canonical_params.into();
        let nonce = quartz_types::GrantId::new().to_string();
        let sha256_digest =
            ApprovalChallenge::compute_digest(&action_type, &target, &canonical_params);
        let challenge = ApprovalChallenge {
            nonce: nonce.clone(),
            action_type,
            target,
            canonical_params,
            sha256_digest,
            expires_at: Utc::now() + Duration::seconds(120),
        };
        self.pending.insert(nonce, challenge.clone());
        challenge
    }

    pub fn verify_and_consume(
        &mut self,
        nonce: &str,
        action_type: &str,
        target: &str,
        canonical_params: &str,
        signed_digest: &str,
    ) -> QuartzResult<()> {
        if self.consumed.contains(nonce) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "approval nonce already consumed (replay rejected)",
            ));
        }
        let challenge = self
            .pending
            .remove(nonce)
            .ok_or_else(|| QuartzError::new(ErrorClass::Unauthorized, "unknown approval nonce"))?;
        if Utc::now() > challenge.expires_at {
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                "approval challenge expired",
            ));
        }
        let expected = ApprovalChallenge::compute_digest(action_type, target, canonical_params);
        if expected != challenge.sha256_digest || signed_digest != challenge.sha256_digest {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "approval digest mismatch; payload modified after approval",
            ));
        }
        self.consumed.insert(nonce.to_string());
        Ok(())
    }
}

/// Global lockdown and two-person break-glass controller (§11).
#[derive(Debug, Default)]
pub struct SafetyController {
    pub lockdown_active: bool,
    pub lockdown_reason: Option<String>,
    first_lift_approver: Option<PrincipalId>,
    pub break_glass_sessions: Vec<(PrincipalId, Option<PrincipalId>, DateTime<Utc>, String)>,
}

impl SafetyController {
    pub fn trigger_lockdown(&mut self, reason: impl Into<String>) {
        self.lockdown_active = true;
        self.lockdown_reason = Some(reason.into());
        self.first_lift_approver = None;
    }

    pub fn check_grant_allowed(&self) -> QuartzResult<()> {
        if self.lockdown_active {
            return Err(QuartzError::new(
                ErrorClass::SecurityDegraded,
                "global lockdown active: new grants rejected",
            ));
        }
        Ok(())
    }

    /// Lifting global lockdown requires a second approval factor from a distinct approver (§11).
    pub fn approve_lift_lockdown(&mut self, approver: PrincipalId) -> QuartzResult<bool> {
        if !self.lockdown_active {
            return Ok(true);
        }
        match self.first_lift_approver {
            None => {
                self.first_lift_approver = Some(approver);
                Ok(false)
            }
            Some(first) if first == approver => Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "second approval factor must come from a distinct approver",
            )),
            Some(_) => {
                self.lockdown_active = false;
                self.lockdown_reason = None;
                self.first_lift_approver = None;
                Ok(true)
            }
        }
    }

    pub fn request_break_glass(
        &mut self,
        requester: PrincipalId,
        second_approver: Option<PrincipalId>,
        multi_human_host: bool,
        ttl_seconds: i64,
        reason: impl Into<String>,
    ) -> QuartzResult<DateTime<Utc>> {
        if multi_human_host {
            let Some(second) = second_approver else {
                return Err(QuartzError::new(
                    ErrorClass::Unauthorized,
                    "break-glass requires two-person approval on multi-human hosts",
                ));
            };
            if second == requester {
                return Err(QuartzError::new(
                    ErrorClass::Unauthorized,
                    "two-person break-glass approver must be distinct from requester",
                ));
            }
        }
        let expires = Utc::now() + Duration::seconds(ttl_seconds.clamp(60, 3600));
        self.break_glass_sessions
            .push((requester, second_approver, expires, reason.into()));
        Ok(expires)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_gate_rejects_tamper_and_replay() {
        let mut gate = ApprovalGate::new();
        let ch = gate.issue_challenge("destroy_domain", "dom-1", r#"{"force":true}"#);
        assert!(
            gate.verify_and_consume(
                &ch.nonce,
                "destroy_domain",
                "dom-2",
                r#"{"force":true}"#,
                &ch.sha256_digest
            )
            .is_err()
        );

        let ch2 = gate.issue_challenge("destroy_domain", "dom-1", r#"{"force":true}"#);
        gate.verify_and_consume(
            &ch2.nonce,
            "destroy_domain",
            "dom-1",
            r#"{"force":true}"#,
            &ch2.sha256_digest,
        )
        .unwrap();
        assert!(
            gate.verify_and_consume(
                &ch2.nonce,
                "destroy_domain",
                "dom-1",
                r#"{"force":true}"#,
                &ch2.sha256_digest
            )
            .is_err()
        );
    }

    #[test]
    fn lockdown_and_break_glass_require_two_distinct_approvers() {
        let mut ctrl = SafetyController::default();
        let p1 = PrincipalId::new();
        let p2 = PrincipalId::new();
        ctrl.trigger_lockdown("anomaly");
        assert!(ctrl.check_grant_allowed().is_err());
        assert!(!ctrl.approve_lift_lockdown(p1).unwrap());
        assert!(ctrl.approve_lift_lockdown(p1).is_err());
        assert!(ctrl.approve_lift_lockdown(p2).unwrap());
        assert!(ctrl.check_grant_allowed().is_ok());

        assert!(
            ctrl.request_break_glass(p1, Some(p1), true, 300, "emergency")
                .is_err()
        );
        assert!(
            ctrl.request_break_glass(p1, Some(p2), true, 300, "emergency")
                .is_ok()
        );
    }
}
