//! Authoritative Domain lifecycle state machine, generation fencing,
//! and desired-vs-actual state reconciliation (§5.2, §9.4, INV-01, INV-10, INV-21).

pub mod uid_pool;

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use quartz_backend::{CanaryReport, DomainBackend, DomainSpec, ExecutionSpec};
use quartz_core::verify_generation;
use quartz_types::{DomainId, ErrorClass, ObjectGeneration, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

/// Canonical Domain lifecycle states (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DomainState {
    Defined,
    Provisioning,
    Ready,
    Active,
    Suspended,
    Degraded,
    Quarantined,
    Terminating,
    Archived,
    Destroyed,
}

impl DomainState {
    /// Validate lifecycle transition according to §5.2.
    pub fn can_transition_to(self, next: Self) -> bool {
        use DomainState::*;
        match (self, next) {
            (Defined, Provisioning) => true,
            (Provisioning, Ready) | (Provisioning, Degraded) => true,
            (Ready, Active) | (Ready, Suspended) | (Ready, Degraded) | (Ready, Quarantined) => true,
            (Active, Suspended) | (Active, Degraded) | (Active, Quarantined) => true,
            (Suspended, Active) | (Suspended, Degraded) | (Suspended, Quarantined) => true,
            (Degraded, Ready) | (Degraded, Active) | (Degraded, Quarantined) => true,
            (Quarantined, Ready) | (Quarantined, Degraded) => true,
            // Any live state -> Terminating -> Archived | Destroyed
            (
                Defined | Provisioning | Ready | Active | Suspended | Degraded | Quarantined,
                Terminating,
            ) => true,
            (Terminating, Archived) | (Terminating, Destroyed) => true,
            // Idempotent self-transition for Destroyed
            (Destroyed, Destroyed) => true,
            _ => false,
        }
    }
}

/// Authoritative Domain record (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRecord {
    pub id: DomainId,
    pub generation: ObjectGeneration,
    pub spec: DomainSpec,
    pub desired_state: DomainState,
    pub actual_state: DomainState,
    pub residuals: Vec<String>,
    pub last_canary: Option<CanaryReport>,
    /// Dedicated host UID/GID assigned from `uid_pool` (`200_000..=265_535`).
    #[serde(default)]
    pub host_uid: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Reconciliation outcome (§9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconciliationOutcome {
    InSync,
    DomainLostRecorded,
    DegradedMarked(String),
    ResidualsReported(Vec<String>),
}

/// Single authoritative Domain lifecycle controller (INV-01).
pub struct DomainManager {
    domains: HashMap<DomainId, DomainRecord>,
}

impl DomainManager {
    pub fn new() -> Self {
        Self {
            domains: HashMap::new(),
        }
    }

    pub fn from_records(records: Vec<DomainRecord>) -> Self {
        let domains = records.into_iter().map(|r| (r.id, r)).collect();
        Self { domains }
    }

    pub fn get(&self, id: DomainId) -> QuartzResult<&DomainRecord> {
        self.domains.get(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(id.to_string())
        })
    }

    pub fn list(&self) -> Vec<&DomainRecord> {
        self.domains.values().collect()
    }

    /// Create and provision a Domain, running the in-Domain canary (§9.2, INV-11).
    pub fn create_and_prepare(
        &mut self,
        backend: &dyn DomainBackend,
        spec: DomainSpec,
    ) -> QuartzResult<DomainRecord> {
        let id = DomainId::new();
        let generation = ObjectGeneration::INITIAL;
        let now = Utc::now();
        let active_uids: std::collections::BTreeSet<u32> = self
            .domains
            .values()
            .filter(|d| {
                !matches!(
                    d.actual_state,
                    DomainState::Destroyed | DomainState::Archived
                )
            })
            .filter_map(|d| d.host_uid)
            .collect();
        let host_uid = Some(uid_pool::allocate_domain_uid(id, &active_uids)?);

        let mut record = DomainRecord {
            id,
            generation,
            spec: spec.clone(),
            desired_state: DomainState::Ready,
            actual_state: DomainState::Provisioning,
            residuals: Vec::new(),
            last_canary: None,
            host_uid,
            created_at: now,
            updated_at: now,
        };

        let observed = backend.create_domain(id, &spec, generation)?;
        let canary = backend.prepare_domain(id)?;
        record.last_canary = Some(canary.clone());

        if !canary.passed {
            if !spec.allow_degraded {
                return Err(QuartzError::new(
                    ErrorClass::SecurityDegraded,
                    format!("in-Domain canary failed: {}", canary.details),
                )
                .with_object(id.to_string()));
            }
            record.actual_state = DomainState::Degraded;
            record.desired_state = DomainState::Degraded;
            record.generation = record.generation.next();
            record.updated_at = Utc::now();
            self.domains.insert(id, record.clone());
            return Ok(record);
        }

        // Verify capability honesty (INV-22) after canary attestation
        observed
            .effective_controls
            .satisfies_tier(spec.requested_tier, spec.allow_degraded)?;

        record.actual_state = DomainState::Ready;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        self.domains.insert(id, record.clone());
        Ok(record)
    }

    /// Start an execution in a Ready or Active Domain with generation fencing (INV-10).
    pub fn start_execution(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
        expected_generation: ObjectGeneration,
        exec_spec: &ExecutionSpec,
    ) -> QuartzResult<DomainRecord> {
        let record = self.domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(domain_id.to_string())
        })?;
        verify_generation(
            &domain_id.to_string(),
            expected_generation,
            record.generation,
        )?;

        if record.actual_state == DomainState::Degraded {
            return Err(QuartzError::new(
                ErrorClass::SecurityDegraded,
                "cannot start execution in a Degraded domain",
            )
            .with_object(domain_id.to_string()));
        }
        if !matches!(
            record.actual_state,
            DomainState::Ready | DomainState::Active
        ) {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!(
                    "cannot start execution from state {:?}",
                    record.actual_state
                ),
            )
            .with_object(domain_id.to_string()));
        }

        backend.start_execution(domain_id, exec_spec)?;
        record.desired_state = DomainState::Active;
        record.actual_state = DomainState::Active;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        Ok(record.clone())
    }

    /// Suspend (freeze) an Active Domain.
    pub fn suspend_domain(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
        expected_generation: ObjectGeneration,
    ) -> QuartzResult<DomainRecord> {
        let record = self.domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(domain_id.to_string())
        })?;
        verify_generation(
            &domain_id.to_string(),
            expected_generation,
            record.generation,
        )?;
        if !record
            .actual_state
            .can_transition_to(DomainState::Suspended)
        {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!("cannot suspend from {:?}", record.actual_state),
            ));
        }
        backend.freeze_domain(domain_id)?;
        record.desired_state = DomainState::Suspended;
        record.actual_state = DomainState::Suspended;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        Ok(record.clone())
    }

    /// Resume a Suspended Domain.
    pub fn resume_domain(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
        expected_generation: ObjectGeneration,
    ) -> QuartzResult<DomainRecord> {
        let record = self.domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(domain_id.to_string())
        })?;
        verify_generation(
            &domain_id.to_string(),
            expected_generation,
            record.generation,
        )?;
        if record.actual_state != DomainState::Suspended {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!("cannot resume from {:?}", record.actual_state),
            ));
        }
        backend.resume_domain(domain_id)?;
        record.desired_state = DomainState::Active;
        record.actual_state = DomainState::Active;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        Ok(record.clone())
    }

    /// Immediately isolate and freeze a compromised or policy-violating Domain (§5.2, §14.5).
    pub fn quarantine_domain(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
    ) -> QuartzResult<DomainRecord> {
        let record = self.domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(domain_id.to_string())
        })?;
        if !record
            .actual_state
            .can_transition_to(DomainState::Quarantined)
        {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!("cannot quarantine from {:?}", record.actual_state),
            ));
        }
        let _ = backend.freeze_domain(domain_id);
        record.desired_state = DomainState::Quarantined;
        record.actual_state = DomainState::Quarantined;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        Ok(record.clone())
    }

    /// Complete snapshot restoration for a Quarantined/Suspended Domain without rolling back host.
    pub fn complete_restore(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
    ) -> QuartzResult<DomainRecord> {
        let record = self.domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(domain_id.to_string())
        })?;
        let canary = backend.prepare_domain(domain_id)?;
        record.last_canary = Some(canary.clone());
        let next_state = if canary.passed {
            DomainState::Ready
        } else {
            DomainState::Degraded
        };
        record.desired_state = next_state;
        record.actual_state = next_state;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        Ok(record.clone())
    }

    /// Idempotent Domain destruction (§5.2, §9.4, INV-10, INV-21).
    /// Reports any residual resources instead of hiding cleanup failures.
    pub fn destroy_domain(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
        expected_generation: Option<ObjectGeneration>,
    ) -> QuartzResult<DomainRecord> {
        let record = self.domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
                .with_object(domain_id.to_string())
        })?;

        if record.actual_state == DomainState::Destroyed {
            // Idempotent teardown (INV-10)
            return Ok(record.clone());
        }

        if let Some(exp) = expected_generation {
            verify_generation(&domain_id.to_string(), exp, record.generation)?;
        }

        record.desired_state = DomainState::Destroyed;
        record.actual_state = DomainState::Terminating;
        let residuals = backend.destroy_domain(domain_id)?;
        record.residuals = residuals;
        record.actual_state = DomainState::Destroyed;
        record.generation = record.generation.next();
        record.updated_at = Utc::now();
        Ok(record.clone())
    }

    /// Reconcile desired state against observed backend state (§9.4, INV-21).
    pub fn reconcile(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
    ) -> QuartzResult<(DomainRecord, ReconciliationOutcome)> {
        self.reconcile_and_commit(backend, domain_id, |_, _| Ok(()))
    }

    /// Publish observed changes only after durable state and audit commit.
    pub fn reconcile_and_commit(
        &mut self,
        backend: &dyn DomainBackend,
        domain_id: DomainId,
        commit: impl FnOnce(&DomainRecord, &ReconciliationOutcome) -> QuartzResult<()>,
    ) -> QuartzResult<(DomainRecord, ReconciliationOutcome)> {
        let mut record = self.get(domain_id)?.clone();
        let observed = match backend.inspect_domain(domain_id) {
            Ok(observed) => Some(observed),
            Err(err) if err.class == ErrorClass::ObjectNotFound => None,
            Err(err) => return Err(err),
        };
        let exists = observed.as_ref().is_some_and(|state| state.exists);

        let outcome = if matches!(
            record.desired_state,
            DomainState::Provisioning
                | DomainState::Ready
                | DomainState::Active
                | DomainState::Suspended
        ) && !exists
        {
            if record.actual_state == DomainState::Degraded && record.last_canary.is_none() {
                return Ok((record.clone(), ReconciliationOutcome::InSync));
            }
            record.actual_state = DomainState::Degraded;
            record.last_canary = None;
            record.generation = record.generation.next();
            record.updated_at = Utc::now();
            ReconciliationOutcome::DomainLostRecorded
        } else if let Some(ref observed) = observed
            && exists
            && matches!(
                record.actual_state,
                DomainState::Ready | DomainState::Active | DomainState::Suspended
            )
            && (observed
                .effective_controls
                .satisfies_tier(record.spec.requested_tier, record.spec.allow_degraded)
                .is_err()
                || (record.actual_state == DomainState::Active && !observed.running)
                || (record.actual_state == DomainState::Suspended && !observed.frozen))
        {
            record.actual_state = DomainState::Degraded;
            record.last_canary = None;
            record.generation = record.generation.next();
            record.updated_at = Utc::now();
            ReconciliationOutcome::DegradedMarked(
                "observed workload or controls differ from recorded state".into(),
            )
        } else if record.desired_state == DomainState::Destroyed
            && let Some(ref observed) = observed
            && !observed.residuals.is_empty()
            && record.residuals != observed.residuals
        {
            record.residuals.clone_from(&observed.residuals);
            record.updated_at = Utc::now();
            ReconciliationOutcome::ResidualsReported(record.residuals.clone())
        } else {
            ReconciliationOutcome::InSync
        };

        if outcome != ReconciliationOutcome::InSync {
            commit(&record, &outcome)?;
            self.domains.insert(domain_id, record.clone());
        }
        Ok((record, outcome))
    }
}

impl Default for DomainManager {
    fn default() -> Self {
        Self::new()
    }
}
