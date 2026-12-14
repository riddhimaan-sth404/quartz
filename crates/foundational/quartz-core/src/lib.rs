//! Core deterministic primitives: canonical SHA-256 content digests,
//! generation fencing, and single-authority markers (§1.5, §1.6, §15.2).

use std::fmt;
use quartz_types::{ErrorClass, QuartzError, QuartzResult, ObjectGeneration};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Content-addressed SHA-256 digest (§5.7, §13.1, §15.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ContentDigest(String);

impl ContentDigest {
    /// Compute SHA-256 over raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Self(hex::encode(hasher.finalize()))
    }

    /// Compute SHA-256 over a serializable value using deterministic JSON encoding.
    pub fn of_canonical<T: Serialize>(value: &T) -> QuartzResult<Self> {
        let bytes = serde_json::to_vec(value).map_err(|e| {
            QuartzError::new(
                ErrorClass::InvalidInput,
                format!("canonical serialization failed: {e}"),
            )
        })?;
        Ok(Self::from_bytes(&bytes))
    }

    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// Verify optimistic generation fencing token; stale commands are rejected (§1.6, §5.2, INV-10).
pub fn verify_generation(
    object_id: &str,
    expected: ObjectGeneration,
    actual: ObjectGeneration,
) -> QuartzResult<()> {
    if expected != actual {
        return Err(QuartzError::new(
            ErrorClass::CommandStale,
            format!(
                "stale generation for {object_id}: expected {}, actual {}",
                expected.0, actual.0
            ),
        )
        .with_object(object_id));
    }
    Ok(())
}
