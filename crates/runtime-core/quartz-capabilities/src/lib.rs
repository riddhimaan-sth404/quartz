//! Phase 6: Runtime capability leases and escalation requests (§17.8).
//! Runtime never mints capabilities; an EscalationRequest is a proposal, not a grant.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use quartz_policy::{CapabilityOp, CapabilityToken};
use quartz_types::{AgentId, DomainId, ExecutionId, ExternalEffectClass};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityLease {
    pub token: CapabilityToken,
    pub domain_id: Option<DomainId>,
    pub execution_id: ExecutionId,
}

impl CapabilityLease {
    pub fn is_valid_now(&self) -> bool {
        Utc::now() <= self.token.effective_expiry()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRequest {
    pub id: Uuid,
    pub agent_id: AgentId,
    pub execution_id: ExecutionId,
    pub requested_ops: BTreeSet<CapabilityOp>,
    pub purpose: String,
    pub expected_effects: ExternalEffectClass,
    pub duration_secs: u64,
    pub approved: bool,
    pub created_at: DateTime<Utc>,
}

impl EscalationRequest {
    pub fn new(
        agent_id: AgentId,
        execution_id: ExecutionId,
        requested_ops: BTreeSet<CapabilityOp>,
        purpose: impl Into<String>,
        expected_effects: ExternalEffectClass,
        duration_secs: u64,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            agent_id,
            execution_id,
            requested_ops,
            purpose: purpose.into(),
            expected_effects,
            duration_secs,
            approved: false, // Request != Grant (§1.2, §17.8)
            created_at: Utc::now(),
        }
    }
}

/// Runtime lease sync & escalation client (§17.8, §48).
#[derive(Default)]
pub struct LeaseSyncClient {
    pub active_leases: Vec<CapabilityLease>,
    pub pending_escalations: Vec<EscalationRequest>,
}

impl LeaseSyncClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn submit_escalation(&mut self, req: EscalationRequest) -> Uuid {
        let id = req.id;
        self.pending_escalations.push(req);
        id
    }

    pub fn approve_escalation(
        &mut self,
        escalation_id: Uuid,
        issued_token: CapabilityToken,
    ) -> Option<CapabilityLease> {
        let pos = self
            .pending_escalations
            .iter()
            .position(|e| e.id == escalation_id)?;
        let mut esc = self.pending_escalations.remove(pos);
        esc.approved = true;
        let lease = CapabilityLease {
            token: issued_token,
            domain_id: None,
            execution_id: esc.execution_id,
        };
        self.active_leases.push(lease.clone());
        Some(lease)
    }

    pub fn prune_revoked(&mut self, current_epoch: quartz_types::RevocationEpoch) {
        self.active_leases
            .retain(|l| l.is_valid_now() && l.token.global_epoch == current_epoch);
    }
}
