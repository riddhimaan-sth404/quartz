//! Phase 4: Content-addressed immutable artifact store, provenance,
//! and verification status (§5.7, §13.1, §46, INV-18).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use quartz_core::ContentDigest;
use quartz_types::{ArtifactId, ErrorClass, PrincipalId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

/// Trust status is explicitly distinct from content digest (§13.1, §46).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustStatus {
    Untrusted,
    Verified,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactKind {
    Package,
    BuildOutput,
    EnvironmentManifest,
    SourceArchive,
    ModelConfig,
    Report,
    EvidenceBundle,
    ReleaseImage,
}

/// Immutable published artifact metadata (§5.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub id: ArtifactId,
    pub digest: ContentDigest,
    pub kind: ArtifactKind,
    pub version: String,
    pub producer: PrincipalId,
    pub source_inputs: Vec<ArtifactId>,
    pub dependencies: Vec<ArtifactId>,
    pub trust_status: TrustStatus,
    pub signature_hex: Option<String>,
    pub published_at: DateTime<Utc>,
}

/// Content-addressed immutable artifact store (§13.1, INV-18).
#[derive(Default, Serialize, Deserialize)]
pub struct ArtifactStore {
    artifacts: HashMap<ArtifactId, Artifact>,
    blobs: HashMap<ContentDigest, Vec<u8>>,
}

impl ArtifactStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish immutable content. Mutating bytes always yields a new digest and ArtifactId (INV-18).
    /// Newly published artifacts start `Untrusted` until explicitly verified (§13.1).
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &mut self,
        kind: ArtifactKind,
        version: impl Into<String>,
        producer: PrincipalId,
        bytes: &[u8],
        source_inputs: Vec<ArtifactId>,
        dependencies: Vec<ArtifactId>,
        signing_key: Option<&SigningKey>,
    ) -> Artifact {
        let digest = ContentDigest::from_bytes(bytes);
        self.blobs
            .entry(digest.clone())
            .or_insert_with(|| bytes.to_vec());

        let signature_hex = signing_key.map(|k| {
            let sig = k.sign(digest.as_hex().as_bytes());
            hex::encode(sig.to_bytes())
        });

        let artifact = Artifact {
            id: ArtifactId::new(),
            digest,
            kind,
            version: version.into(),
            producer,
            source_inputs,
            dependencies,
            trust_status: TrustStatus::Untrusted,
            signature_hex,
            published_at: Utc::now(),
        };
        self.artifacts.insert(artifact.id, artifact.clone());
        artifact
    }

    /// Verify artifact integrity and signature against a trusted VerifyingKey (§13.1).
    pub fn verify(
        &mut self,
        id: ArtifactId,
        verifying_key: &VerifyingKey,
    ) -> QuartzResult<&Artifact> {
        let art = self
            .artifacts
            .get_mut(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "artifact not found"))?;

        let blob = self.blobs.get(&art.digest).ok_or_else(|| {
            QuartzError::new(ErrorClass::ArtifactIntegrityFailed, "artifact blob missing")
        })?;
        if ContentDigest::from_bytes(blob) != art.digest {
            art.trust_status = TrustStatus::Rejected;
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "artifact blob digest mismatch",
            ));
        }

        let sig_hex = art.signature_hex.as_deref().ok_or_else(|| {
            art.trust_status = TrustStatus::Rejected;
            QuartzError::new(ErrorClass::ProvenanceInsufficient, "artifact is unsigned")
        })?;
        let sig_bytes = hex::decode(sig_hex).map_err(|_| {
            QuartzError::new(ErrorClass::ArtifactIntegrityFailed, "bad signature hex")
        })?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| {
            QuartzError::new(ErrorClass::ArtifactIntegrityFailed, "malformed signature")
        })?;

        verifying_key
            .verify(art.digest.as_hex().as_bytes(), &sig)
            .map_err(|_| {
                art.trust_status = TrustStatus::Rejected;
                QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    "artifact signature verification failed",
                )
            })?;

        art.trust_status = TrustStatus::Verified;
        Ok(art)
    }

    pub fn get(&self, id: ArtifactId) -> QuartzResult<&Artifact> {
        self.artifacts
            .get(&id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "artifact not found"))
    }

    pub fn read_bytes(&self, digest: &ContentDigest) -> QuartzResult<&[u8]> {
        self.blobs.get(digest).map(Vec::as_slice).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "artifact content not found")
        })
    }

    pub fn save_to_file(&self, path: &std::path::Path) -> QuartzResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        }
        let data = serde_json::to_vec(self)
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
        serde_json::from_slice(&data)
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))
    }
}
