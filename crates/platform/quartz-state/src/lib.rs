//! Phase 5: Persistent state classification and ownership references (§6, §14.1).

use quartz_core::ContentDigest;
use quartz_types::{PrincipalId, StateClass};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Classified state reference (§6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateRef {
    pub id: Uuid,
    pub state_class: StateClass,
    pub owner: PrincipalId,
    pub rebuildable: bool,
    pub digest: ContentDigest,
    pub location_ref: String,
}

impl StateRef {
    pub fn new(
        state_class: StateClass,
        owner: PrincipalId,
        rebuildable: bool,
        digest: ContentDigest,
        location_ref: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            state_class,
            owner,
            // Derived state is rebuildable by default (§6, INV-15).
            rebuildable: if state_class == StateClass::Derived {
                true
            } else {
                rebuildable
            },
            digest,
            location_ref: location_ref.into(),
        }
    }
}
