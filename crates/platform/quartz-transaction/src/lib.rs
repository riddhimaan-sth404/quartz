//! Phase 5: Multi-step transaction orchestration, prepare/commit,
//! saga compensation, and partial-completion recording (§5.9, §14.3, INV-21).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use quartz_types::{ErrorClass, QuartzError, QuartzResult, TransactionId};
use serde::{Deserialize, Serialize};

/// Canonical transaction lifecycle (§14.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionState {
    Requested,
    Validating,
    Prepared,
    Applying,
    Verifying,
    Committed,
    Failed,
    Compensating,
    RecoveryRequired,
    Aborted,
    Recovered,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compensation_requires_confirmed_inverse_operations() {
        let mut manager = TransactionManager::new();
        let tx = manager.begin(
            "example",
            vec![
                ("allocate", OperationGuarantee::Compensatable),
                ("configure", OperationGuarantee::Compensatable),
            ],
        );
        manager.mark_step_completed(tx.id, 0).unwrap();
        manager.mark_step_completed(tx.id, 1).unwrap();
        let pending = manager.fail_and_compensate(tx.id, "failed").unwrap();
        assert_eq!(pending.state, TransactionState::RecoveryRequired);
        assert!(pending.steps.iter().all(|step| !step.compensated));
        assert!(manager.commit(tx.id).is_err());
        let mut order = Vec::new();
        let recovered = manager
            .compensate(tx.id, "retry", |index, _| {
                order.push(index);
                Ok(())
            })
            .unwrap();
        assert_eq!(order, vec![1, 0]);
        assert_eq!(recovered.state, TransactionState::Aborted);
        assert!(manager.mark_step_completed(tx.id, 0).is_err());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OperationGuarantee {
    Atomic,
    Idempotent,
    Compensatable,
    BestEffort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionStep {
    pub name: String,
    pub guarantee: OperationGuarantee,
    pub completed: bool,
    pub compensated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub id: TransactionId,
    pub scope: String,
    pub state: TransactionState,
    pub steps: Vec<TransactionStep>,
    pub failure_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Transaction coordinator (§14.3, INV-21).
#[derive(Default)]
pub struct TransactionManager {
    txs: HashMap<TransactionId, TransactionRecord>,
}

impl TransactionManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn begin(
        &mut self,
        scope: impl Into<String>,
        step_specs: Vec<(&str, OperationGuarantee)>,
    ) -> TransactionRecord {
        let now = Utc::now();
        let steps = step_specs
            .into_iter()
            .map(|(name, guarantee)| TransactionStep {
                name: name.to_string(),
                guarantee,
                completed: false,
                compensated: false,
            })
            .collect();

        let rec = TransactionRecord {
            id: TransactionId::new(),
            scope: scope.into(),
            state: TransactionState::Prepared,
            steps,
            failure_reason: None,
            created_at: now,
            updated_at: now,
        };
        self.txs.insert(rec.id, rec.clone());
        rec
    }

    pub fn mark_step_completed(&mut self, id: TransactionId, idx: usize) -> QuartzResult<()> {
        let tx = self
            .txs
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "transaction not found"))?;
        if !matches!(
            tx.state,
            TransactionState::Prepared | TransactionState::Applying
        ) {
            return Err(QuartzError::new(
                ErrorClass::ObjectConflict,
                "transaction is not applying",
            ));
        }
        let step = tx.steps.get_mut(idx).ok_or_else(|| {
            QuartzError::new(ErrorClass::InvalidInput, "step index out of bounds")
        })?;
        tx.state = TransactionState::Applying;
        step.completed = true;
        tx.updated_at = Utc::now();
        Ok(())
    }

    pub fn commit(&mut self, id: TransactionId) -> QuartzResult<&TransactionRecord> {
        let tx = self
            .txs
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "transaction not found"))?;
        if tx.state == TransactionState::Committed {
            return Ok(tx);
        }
        if !matches!(
            tx.state,
            TransactionState::Prepared | TransactionState::Applying
        ) {
            return Err(QuartzError::new(
                ErrorClass::ObjectConflict,
                "transaction cannot commit",
            ));
        }
        if tx.steps.iter().any(|s| !s.completed) {
            return Err(QuartzError::new(
                ErrorClass::OperationPartiallyCompleted,
                "cannot commit transaction with incomplete steps",
            ));
        }
        tx.state = TransactionState::Committed;
        tx.updated_at = Utc::now();
        Ok(tx)
    }

    /// Record failure when the participating services have supplied no compensation handler.
    pub fn fail_and_compensate(
        &mut self,
        id: TransactionId,
        reason: impl Into<String>,
    ) -> QuartzResult<&TransactionRecord> {
        self.compensate(id, reason, |_, _| {
            Err(QuartzError::new(
                ErrorClass::RecoveryRequired,
                "no compensation handler",
            ))
        })
    }

    /// Run compensation in reverse order and record only confirmed results.
    pub fn compensate(
        &mut self,
        id: TransactionId,
        reason: impl Into<String>,
        mut undo: impl FnMut(usize, &TransactionStep) -> QuartzResult<()>,
    ) -> QuartzResult<&TransactionRecord> {
        let tx = self
            .txs
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "transaction not found"))?;
        if tx.state == TransactionState::Aborted {
            return Ok(tx);
        }
        if !matches!(
            tx.state,
            TransactionState::Prepared
                | TransactionState::Applying
                | TransactionState::RecoveryRequired
        ) {
            return Err(QuartzError::new(
                ErrorClass::ObjectConflict,
                "transaction cannot compensate",
            ));
        }
        tx.state = TransactionState::Compensating;
        tx.failure_reason = Some(reason.into());

        for (index, step) in tx.steps.iter_mut().enumerate().rev() {
            if !step.completed || step.compensated {
                continue;
            }
            if step.guarantee != OperationGuarantee::Compensatable || undo(index, step).is_err() {
                // Preserve dependency order. A later recovery can retry this step.
                break;
            }
            step.compensated = true;
        }

        tx.state = if tx
            .steps
            .iter()
            .all(|step| !step.completed || step.compensated)
        {
            TransactionState::Aborted
        } else {
            TransactionState::RecoveryRequired
        };
        tx.updated_at = Utc::now();
        Ok(tx)
    }

    pub fn get(&self, id: TransactionId) -> QuartzResult<&TransactionRecord> {
        self.txs
            .get(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "transaction not found"))
    }

    pub fn save_to_file(&self, path: &std::path::Path) -> QuartzResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        }
        let data = serde_json::to_vec_pretty(&self.txs)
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
        let txs = serde_json::from_slice(&data)
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        Ok(Self { txs })
    }
}
