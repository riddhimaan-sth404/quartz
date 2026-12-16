//! Phase 5: Snapshots, selective restore, external-effect reporting,
//! and advisory persistence classification (§5.10, §14.4–§14.7, INV-16, INV-17).

pub mod classifier;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use chrono::{DateTime, Utc};
use quartz_types::{
    DomainId, ErrorClass, ExecutionId, ExternalEffectClass, QuartzError, QuartzResult,
    ObjectGeneration, PrincipalId, RevocationEpoch, SnapshotId, WorkspaceId,
};
use quartz_workspace::{MergePolicy, Workspace};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SnapshotConsistency {
    CrashConsistent,
    Quiesced,
    ApplicationConsistent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalEffectRecord {
    pub description: String,
    pub effect_class: ExternalEffectClass,
}

/// Point-in-time workspace/Domain snapshot (§5.10, §14.4).
/// Does NOT carry reusable capability tokens (§8.3, INV-17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub workspace_id: WorkspaceId,
    pub domain_id: DomainId,
    pub domain_generation: ObjectGeneration,
    pub consistency: SnapshotConsistency,
    pub event_cursor: u64,
    pub captured_files: BTreeMap<String, Vec<u8>>,
    pub external_effects: Vec<ExternalEffectRecord>,
    pub created_at: DateTime<Utc>,
}

/// Selective restore outcome (§14.5, §14.6, INV-16, INV-17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub snapshot_id: SnapshotId,
    pub restored_paths: Vec<String>,
    pub preserved_unrelated_paths: Vec<String>,
    pub irreversible_external_effects: Vec<String>,
    pub active_revocation_epoch: RevocationEpoch,
    pub grants_reissued: bool,
}

/// Advisory retention tier proposed by the intelligent persistence classifier (§14.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RetentionTier {
    FrequentSnapshot,
    ArchivalSnapshot,
    EphemeralNoRetention,
}

/// Advisory metadata-only persistence classifier (§14.7).
/// Never reads file content and degrades gracefully to deterministic default retention on drift.
pub struct PersistenceClassifier {
    pub model_version: String,
    pub holdout_accuracy: f64,
    pub min_accuracy_threshold: f64,
}

impl PersistenceClassifier {
    pub fn classify_metadata(&self, size_bytes: u64, is_build_cache: bool) -> RetentionTier {
        if self.holdout_accuracy < self.min_accuracy_threshold {
            // Below-threshold drift disables classifier and restores deterministic default (§14.7).
            return RetentionTier::FrequentSnapshot;
        }
        if is_build_cache && size_bytes > 10 * 1024 * 1024 {
            RetentionTier::EphemeralNoRetention
        } else if size_bytes > 100 * 1024 * 1024 {
            RetentionTier::ArchivalSnapshot
        } else {
            RetentionTier::FrequentSnapshot
        }
    }
}

/// Snapshot and selective recovery manager (§14.5).
#[derive(Default)]
pub struct RecoveryManager {
    snapshots: HashMap<SnapshotId, Snapshot>,
    database: Option<Connection>,
}

impl RecoveryManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open the durable snapshot index in a service-owned state directory.
    pub fn open(path: impl AsRef<Path>) -> QuartzResult<Self> {
        let database = Connection::open(path).map_err(snapshot_storage_error)?;
        database
            .execute_batch(
                "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS workspace_snapshots (
                 snapshot_id TEXT PRIMARY KEY,
                 record_json TEXT NOT NULL
             );",
            )
            .map_err(snapshot_storage_error)?;
        Ok(Self {
            snapshots: HashMap::new(),
            database: Some(database),
        })
    }

    /// Capture a snapshot of specific workspace-relative paths.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_snapshot(
        &mut self,
        workspace: &Workspace,
        caller: PrincipalId,
        domain_id: DomainId,
        domain_generation: ObjectGeneration,
        consistency: SnapshotConsistency,
        event_cursor: u64,
        paths: &[&str],
        external_effects: Vec<ExternalEffectRecord>,
    ) -> QuartzResult<Snapshot> {
        if !workspace.can_read(caller) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "caller lacks workspace read access",
            ));
        }
        if workspace
            .domain_id
            .is_some_and(|current| current != domain_id)
        {
            return Err(QuartzError::new(
                ErrorClass::RestoreConflict,
                "workspace belongs to another Domain",
            ));
        }
        let mut captured_files = BTreeMap::new();
        for &rel in paths {
            let bytes = workspace.read_file(caller, rel)?;
            captured_files.insert(rel.to_string(), bytes);
        }

        let snap = Snapshot {
            id: SnapshotId::new(),
            workspace_id: workspace.id,
            domain_id,
            domain_generation,
            consistency,
            event_cursor,
            captured_files,
            external_effects,
            created_at: Utc::now(),
        };
        if let Some(database) = &self.database {
            let json = serde_json::to_string(&snap).map_err(snapshot_storage_error)?;
            database
                .execute(
                    "INSERT INTO workspace_snapshots VALUES (?1, ?2)",
                    params![snap.id.to_string(), json],
                )
                .map_err(snapshot_storage_error)?;
        } else {
            self.snapshots.insert(snap.id, snap.clone());
        }
        Ok(snap)
    }

    /// Selectively restore paths from a snapshot without overwriting unrelated files,
    /// without restoring obsolete grants (INV-17), and explicitly reporting irreversible
    /// external effects (INV-16).
    pub fn selective_restore(
        &self,
        snapshot_id: SnapshotId,
        workspace: &Workspace,
        caller: PrincipalId,
        execution_id: ExecutionId,
        selected_paths: &[&str],
        current_revocation_epoch: RevocationEpoch,
    ) -> QuartzResult<RestoreOutcome> {
        if !workspace.can_write(caller) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "caller lacks workspace write access",
            ));
        }
        let snap = self
            .load_snapshot(snapshot_id)?
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "snapshot not found"))?;
        if snap.workspace_id != workspace.id
            || workspace
                .domain_id
                .is_some_and(|current| current != snap.domain_id)
        {
            return Err(QuartzError::new(
                ErrorClass::RestoreConflict,
                "snapshot belongs to a different workspace",
            ));
        }

        // Validate the entire selection before making the first change.
        let mut selected = Vec::new();
        for &rel in selected_paths {
            let bytes = snap.captured_files.get(rel).ok_or_else(|| {
                QuartzError::new(
                    ErrorClass::ObjectNotFound,
                    format!("path {rel} not present in snapshot"),
                )
            })?;
            workspace.resolve_safe_path(rel)?;
            selected.push((rel, bytes));
        }
        let mut restored_paths = Vec::new();
        for (rel, bytes) in selected {
            if let Err(err) =
                workspace.write_file(caller, execution_id, rel, bytes, MergePolicy::AutoScratch)
            {
                if restored_paths.is_empty() {
                    return Err(err);
                }
                return Err(QuartzError::new(
                    ErrorClass::OperationPartiallyCompleted,
                    format!(
                        "restore applied {restored_paths:?} before writing {rel} failed: {err}"
                    ),
                ));
            }
            restored_paths.push(rel.to_string());
        }

        let irreversible_external_effects = snap
            .external_effects
            .iter()
            .filter(|e| {
                matches!(
                    e.effect_class,
                    ExternalEffectClass::ExternalIrreversible
                        | ExternalEffectClass::ExternalIdempotent
                )
            })
            .map(|e| format!("{:?}: {}", e.effect_class, e.description))
            .collect();

        Ok(RestoreOutcome {
            snapshot_id,
            restored_paths,
            preserved_unrelated_paths: Vec::new(),
            irreversible_external_effects,
            active_revocation_epoch: current_revocation_epoch,
            grants_reissued: false, // INV-17: restore never resurrects old grants
        })
    }

    fn load_snapshot(&self, id: SnapshotId) -> QuartzResult<Option<Snapshot>> {
        let Some(database) = &self.database else {
            return Ok(self.snapshots.get(&id).cloned());
        };
        let raw: Option<String> = database
            .query_row(
                "SELECT record_json FROM workspace_snapshots WHERE snapshot_id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(snapshot_storage_error)?;
        raw.map(|raw| {
            let snapshot: Snapshot = serde_json::from_str(&raw).map_err(snapshot_storage_error)?;
            if snapshot.id != id {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    "snapshot ID mismatch",
                ));
            }
            Ok(snapshot)
        })
        .transpose()
    }
}

fn snapshot_storage_error(error: impl std::fmt::Display) -> QuartzError {
    QuartzError::new(
        ErrorClass::BackendUnavailable,
        format!("snapshot store: {error}"),
    )
}
