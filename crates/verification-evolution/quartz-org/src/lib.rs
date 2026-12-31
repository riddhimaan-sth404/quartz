//! Phase 8: Organizations, typed roles, and bounded delegation Contracts (§17.13, §17.14, §26, §50, INV-06).

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use quartz_policy::CapabilityOp;
use quartz_resource::ResourceBudget;
use quartz_types::{AgentId, ContractId, ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Typed role labels (§26). Role names are policy labels, not authority by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OrgRole {
    Planner,
    Implementer,
    Tester,
    Reviewer,
    BugHunter,
    RedTeamer,
    Verifier,
    Curator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContractStatus {
    Proposed,
    Active,
    Completed,
    Failed,
    Cancelled,
    Revoked,
}

/// Bounded delegation Contract (§17.13, INV-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    pub id: ContractId,
    pub issuer: AgentId,
    pub recipient: AgentId,
    pub task_summary: String,
    pub capability_ceiling: BTreeSet<CapabilityOp>,
    pub budget: ResourceBudget,
    pub status: ContractStatus,
    pub deadline: DateTime<Utc>,
}

impl Contract {
    /// Issue a delegated contract; recipient ceiling cannot exceed issuer's effective ops or budget (INV-06, INV-09).
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        issuer: AgentId,
        recipient: AgentId,
        task_summary: impl Into<String>,
        issuer_effective_ops: &BTreeSet<CapabilityOp>,
        requested_ops: BTreeSet<CapabilityOp>,
        issuer_budget: &ResourceBudget,
        requested_budget: ResourceBudget,
        deadline: DateTime<Utc>,
    ) -> QuartzResult<Self> {
        if !requested_ops.is_subset(issuer_effective_ops) {
            return Err(QuartzError::new(
                ErrorClass::DelegationInvalid,
                "delegated contract capabilities exceed issuer authority",
            ));
        }
        issuer_budget.validate_child_request(&requested_budget)?;

        Ok(Self {
            id: ContractId::new(),
            issuer,
            recipient,
            task_summary: task_summary.into(),
            capability_ceiling: requested_ops,
            budget: requested_budget,
            status: ContractStatus::Active,
            deadline,
        })
    }
}

/// Persistent coordination structure (§17.14). Membership never grants automatic access to others' memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
    pub members: HashMap<AgentId, OrgRole>,
    pub contracts: HashMap<ContractId, Contract>,
}

impl Organization {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            members: HashMap::new(),
            contracts: HashMap::new(),
        }
    }

    pub fn add_member(&mut self, agent_id: AgentId, role: OrgRole) {
        self.members.insert(agent_id, role);
    }

    /// Propagate termination/revocation of an issuer to all active child contracts (§50).
    pub fn revoke_issuer_contracts(&mut self, issuer: AgentId) {
        for c in self.contracts.values_mut() {
            if c.issuer == issuer && c.status == ContractStatus::Active {
                c.status = ContractStatus::Revoked;
            }
        }
    }

    pub fn transition_contract(
        &mut self,
        contract_id: ContractId,
        next: ContractStatus,
    ) -> QuartzResult<&Contract> {
        let c = self
            .contracts
            .get_mut(&contract_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "contract not found"))?;
        let allowed = matches!(
            (c.status, next),
            (
                ContractStatus::Proposed,
                ContractStatus::Active | ContractStatus::Cancelled
            ) | (
                ContractStatus::Active,
                ContractStatus::Completed
                    | ContractStatus::Failed
                    | ContractStatus::Cancelled
                    | ContractStatus::Revoked
            )
        );
        if !allowed {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!("invalid contract transition {:?} -> {:?}", c.status, next),
            ));
        }
        c.status = next;
        Ok(c)
    }

    pub fn expire_overdue_contracts(&mut self, now: DateTime<Utc>) -> usize {
        let mut count = 0;
        for c in self.contracts.values_mut() {
            if c.status == ContractStatus::Active && now > c.deadline {
                c.status = ContractStatus::Failed;
                count += 1;
            }
        }
        count
    }
}
