//! Phase 3: Workspaces, path/symlink boundary enforcement, quotas, typed operations,
//! and reviewable ChangeSets (§12, §45).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use quartz_core::ContentDigest;
use quartz_types::{
    DomainId, ErrorClass, ExecutionId, QuartzError, QuartzResult, PrincipalId, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(target_os = "linux")]
mod linux;

/// Merge policy for a ChangeSet (§12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MergePolicy {
    AutoScratch,
    TestGated,
    HumanApproval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChangeSetStatus {
    Proposed,
    Approved,
    Rejected,
    Merged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub relative_path: String,
    pub before_digest: Option<ContentDigest>,
    pub after_digest: Option<ContentDigest>,
}

/// Reviewable, provenance-linked workspace modification (§12.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSet {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub origin_execution: ExecutionId,
    pub changes: Vec<FileChange>,
    pub merge_policy: MergePolicy,
    pub status: ChangeSetStatus,
    pub tests_passed: bool,
    pub human_approved: bool,
    pub created_at: DateTime<Utc>,
}

/// Managed workspace boundary (§5.5, §12.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub owner: PrincipalId,
    pub domain_id: Option<DomainId>,
    pub root_path: PathBuf,
    pub quota_bytes: u64,
    pub allow_symlinks: bool,
    pub shared_readers: BTreeSet<PrincipalId>,
    pub shared_writers: BTreeSet<PrincipalId>,
}

impl Workspace {
    pub fn new(
        owner: PrincipalId,
        root_path: impl AsRef<Path>,
        quota_bytes: u64,
    ) -> QuartzResult<Self> {
        let root = root_path.as_ref();
        fs::create_dir_all(root).map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("failed to create workspace root: {e}"),
            )
        })?;
        let canonical_root = fs::canonicalize(root).map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("failed to canonicalize workspace root: {e}"),
            )
        })?;

        Ok(Self {
            id: WorkspaceId::new(),
            owner,
            domain_id: None,
            root_path: canonical_root,
            quota_bytes,
            allow_symlinks: false,
            shared_readers: BTreeSet::new(),
            shared_writers: BTreeSet::new(),
        })
    }

    pub fn can_read(&self, principal: PrincipalId) -> bool {
        principal == self.owner
            || self.shared_readers.contains(&principal)
            || self.shared_writers.contains(&principal)
    }

    pub fn can_write(&self, principal: PrincipalId) -> bool {
        principal == self.owner || self.shared_writers.contains(&principal)
    }

    /// Resolve a relative path strictly inside `self.root_path`, blocking `..` escapes,
    /// absolute paths, and symlink escapes (§12.6, §45).
    pub fn resolve_safe_path(&self, rel: &str) -> QuartzResult<PathBuf> {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "absolute paths are forbidden in workspace operations",
            ));
        }

        let mut cur = self.root_path.clone();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(part) => {
                    cur.push(part);
                    if !self.allow_symlinks
                        && let Ok(meta) = fs::symlink_metadata(&cur)
                        && meta.file_type().is_symlink()
                    {
                        return Err(QuartzError::new(
                            ErrorClass::Unauthorized,
                            format!("symlink traversal denied at {}", cur.display()),
                        ));
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(QuartzError::new(
                        ErrorClass::Unauthorized,
                        "path traversal outside workspace boundary is forbidden",
                    ));
                }
            }
        }

        // If target or its parent exists on disk, verify canonical path stays under root_path.
        if cur.exists() {
            let canon = fs::canonicalize(&cur).map_err(|e| {
                QuartzError::new(ErrorClass::InvalidInput, format!("path resolve error: {e}"))
            })?;
            if !canon.starts_with(&self.root_path) {
                return Err(QuartzError::new(
                    ErrorClass::Unauthorized,
                    "resolved path escapes workspace root",
                ));
            }
        } else if let Some(parent) = cur.parent()
            && parent.exists()
        {
            let canon_parent = fs::canonicalize(parent).map_err(|e| {
                QuartzError::new(
                    ErrorClass::InvalidInput,
                    format!("parent resolve error: {e}"),
                )
            })?;
            if !canon_parent.starts_with(&self.root_path) {
                return Err(QuartzError::new(
                    ErrorClass::Unauthorized,
                    "resolved parent escapes workspace root",
                ));
            }
        }

        Ok(cur)
    }

    /// Compute current disk usage in bytes under the workspace root.
    pub fn used_bytes(&self) -> QuartzResult<u64> {
        dir_size(&self.root_path)
    }

    /// Typed read operation (§12.2).
    pub fn read_file(&self, caller: PrincipalId, rel: &str) -> QuartzResult<Vec<u8>> {
        if !self.can_read(caller) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "caller lacks workspace read access",
            ));
        }
        #[cfg(target_os = "linux")]
        let result = linux::read(self, rel);
        #[cfg(not(target_os = "linux"))]
        let result = fs::read(self.resolve_safe_path(rel)?);
        result.map_err(|e| {
            let class = match e.kind() {
                std::io::ErrorKind::PermissionDenied => ErrorClass::Unauthorized,
                std::io::ErrorKind::NotFound => ErrorClass::ObjectNotFound,
                std::io::ErrorKind::InvalidInput => ErrorClass::InvalidInput,
                std::io::ErrorKind::InvalidData => ErrorClass::QuotaExceeded,
                _ => ErrorClass::BackendUnavailable,
            };
            QuartzError::new(class, format!("failed to read {rel}: {e}"))
        })
    }

    /// Typed write operation with quota and ChangeSet capture (§12.2, §12.3, §12.6).
    pub fn write_file(
        &self,
        caller: PrincipalId,
        execution_id: ExecutionId,
        rel: &str,
        contents: &[u8],
        merge_policy: MergePolicy,
    ) -> QuartzResult<ChangeSet> {
        if !self.can_write(caller) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "caller lacks workspace write access",
            ));
        }
        #[cfg(target_os = "linux")]
        let before_digest = linux::write(self, rel, contents)?;
        #[cfg(not(target_os = "linux"))]
        let before_digest = {
            let target = self.resolve_safe_path(rel)?;
            let existing_len = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
            let used = self.used_bytes()?;
            let projected = used
                .saturating_sub(existing_len)
                .saturating_add(contents.len() as u64);
            if projected > self.quota_bytes {
                return Err(QuartzError::new(
                    ErrorClass::QuotaExceeded,
                    format!(
                        "workspace quota exceeded: projected {projected} bytes > limit {} bytes",
                        self.quota_bytes
                    ),
                ));
            }

            let before_digest = fs::read(&target)
                .ok()
                .map(|b| ContentDigest::from_bytes(&b));
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    QuartzError::new(ErrorClass::BackendUnavailable, format!("mkdir failed: {e}"))
                })?;
            }
            fs::write(&target, contents).map_err(|e| {
                QuartzError::new(ErrorClass::BackendUnavailable, format!("write failed: {e}"))
            })?;
            before_digest
        };
        let after_digest = Some(ContentDigest::from_bytes(contents));

        Ok(ChangeSet {
            id: Uuid::now_v7(),
            workspace_id: self.id,
            origin_execution: execution_id,
            changes: vec![FileChange {
                relative_path: rel.to_string(),
                before_digest,
                after_digest,
            }],
            merge_policy,
            status: ChangeSetStatus::Proposed,
            tests_passed: false,
            human_approved: false,
            created_at: Utc::now(),
        })
    }
}

/// Deterministic ChangeSet review and merge controller (§12.4).
#[derive(Default)]
pub struct ChangeSetRegistry {
    sets: HashMap<Uuid, ChangeSet>,
}

impl ChangeSetRegistry {
    pub fn register(&mut self, cs: ChangeSet) {
        self.sets.insert(cs.id, cs);
    }

    pub fn try_merge(&mut self, id: Uuid) -> QuartzResult<&ChangeSet> {
        let cs = self
            .sets
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "changeset not found"))?;

        match cs.merge_policy {
            MergePolicy::AutoScratch => {}
            MergePolicy::TestGated if !cs.tests_passed => {
                return Err(QuartzError::new(
                    ErrorClass::VerificationFailed,
                    "TestGated changeset cannot merge before tests pass",
                ));
            }
            MergePolicy::HumanApproval if !cs.human_approved => {
                return Err(QuartzError::new(
                    ErrorClass::Unauthorized,
                    "HumanApproval changeset requires explicit human approval",
                ));
            }
            _ => {}
        }

        cs.status = ChangeSetStatus::Merged;
        Ok(cs)
    }

    pub fn mark_tests_passed(&mut self, id: Uuid) -> QuartzResult<()> {
        let cs = self
            .sets
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "changeset not found"))?;
        cs.tests_passed = true;
        Ok(())
    }

    pub fn approve(&mut self, id: Uuid) -> QuartzResult<()> {
        let cs = self
            .sets
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "changeset not found"))?;
        cs.human_approved = true;
        cs.status = ChangeSetStatus::Approved;
        Ok(())
    }
}

fn dir_size(path: &Path) -> QuartzResult<u64> {
    let mut total = 0u64;
    let entries = fs::read_dir(path).map_err(|e| {
        QuartzError::new(
            ErrorClass::BackendUnavailable,
            format!("read_dir failed: {e}"),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("dir entry error: {e}"),
            )
        })?;
        let meta = fs::symlink_metadata(entry.path()).map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("metadata error: {e}"),
            )
        })?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size(&entry.path())?);
        }
    }
    Ok(total)
}
