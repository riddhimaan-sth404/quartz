//! Phases 11–12: TUF update metadata (2-of-3 Root, Targets, Snapshot, Timestamp),
//! boot integrity probing (§36.5), and reproducible release evidence (§40, §53–§54).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use quartz_core::ContentDigest;
use quartz_types::{ErrorClass, GenerationId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReleaseChannel {
    Development,
    Preview,
    Stable,
}

/// TUF Root metadata with threshold policy (target 2-of-3 key holders, §40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufRoot {
    pub version: u64,
    pub threshold: usize,
    pub key_holders: Vec<String>,
    pub signatures_present: usize,
    pub expires_at: DateTime<Utc>,
}

/// TUF Targets metadata binding artifact digests to release channels (§40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufTargets {
    pub version: u64,
    pub channel: ReleaseChannel,
    pub artifacts: BTreeMap<String, ContentDigest>,
    pub expires_at: DateTime<Utc>,
}

/// TUF Snapshot pinning Targets version (§40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufSnapshot {
    pub version: u64,
    pub targets_version: u64,
    pub expires_at: DateTime<Utc>,
}

/// Short-lived TUF Timestamp preventing freeze attacks (§40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufTimestamp {
    pub version: u64,
    pub snapshot_version: u64,
    pub expires_at: DateTime<Utc>,
}

/// Key protection level reported for signing keys and UI status (§7.2, §40).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyProtection {
    Software,
    HardwareBacked,
}

impl KeyProtection {
    /// Returns true when the key protection is degraded relative to hardware backing.
    pub fn is_degraded(self) -> bool {
        matches!(self, Self::Software)
    }
}

/// TUF verification state tracking monotonic versions to block rollback & freeze attacks (§40, Appendix D).
#[derive(Default)]
pub struct TufClientState {
    pub last_root_version: u64,
    pub last_targets_version: u64,
    pub last_snapshot_version: u64,
    pub last_timestamp_version: u64,
    pub pinned_root_keys: Vec<String>,
    pub require_hardware_keys: bool,
}

impl TufClientState {
    /// Construct a verifier pinned to an explicit set of hex-encoded Ed25519 root keys.
    pub fn with_pinned_root(pinned_root_keys: Vec<String>, require_hardware_keys: bool) -> Self {
        Self {
            pinned_root_keys: pinned_root_keys
                .into_iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .collect(),
            require_hardware_keys,
            ..Self::default()
        }
    }
    pub fn verify_update(
        &mut self,
        root: &TufRoot,
        timestamp: &TufTimestamp,
        snapshot: &TufSnapshot,
        targets: &TufTargets,
        now: DateTime<Utc>,
    ) -> QuartzResult<()> {
        // 1. Root threshold & expiry
        if root.signatures_present < root.threshold {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "TUF root threshold signatures not met",
            ));
        }
        if now > root.expires_at
            || now > timestamp.expires_at
            || now > snapshot.expires_at
            || now > targets.expires_at
        {
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                "TUF metadata expired (freeze/expiry check failed)",
            ));
        }

        // 2. Monotonic version rollback protection (§40)
        if root.version < self.last_root_version
            || timestamp.version < self.last_timestamp_version
            || snapshot.version < self.last_snapshot_version
            || targets.version < self.last_targets_version
        {
            return Err(QuartzError::new(
                ErrorClass::CommandStale,
                "TUF rollback attack detected: metadata version regressed",
            ));
        }

        // 3. Cross-role consistency
        if timestamp.snapshot_version != snapshot.version
            || snapshot.targets_version != targets.version
        {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "TUF snapshot/targets version mismatch",
            ));
        }

        self.last_root_version = root.version;
        self.last_timestamp_version = timestamp.version;
        self.last_snapshot_version = snapshot.version;
        self.last_targets_version = targets.version;
        Ok(())
    }

    /// Cryptographically verify Ed25519 threshold signatures over canonical TUF metadata (§40).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_signed_metadata(
        &mut self,
        root: &TufRoot,
        timestamp: &TufTimestamp,
        snapshot: &TufSnapshot,
        targets: &TufTargets,
        verifying_keys: &[VerifyingKey],
        signatures_hex: &[String],
        now: DateTime<Utc>,
    ) -> QuartzResult<()> {
        let payload = serde_json::to_vec(&(root, timestamp, snapshot, targets))
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        let mut valid_sigs = 0usize;
        for (key, sig_hex) in verifying_keys.iter().zip(signatures_hex.iter()) {
            if let Ok(raw) = hex::decode(sig_hex.trim())
                && let Ok(sig) = Signature::from_slice(&raw)
                && key.verify(&payload, &sig).is_ok()
            {
                valid_sigs += 1;
            }
        }
        if valid_sigs < root.threshold {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "TUF Ed25519 threshold not met: {valid_sigs}/{}",
                    root.threshold
                ),
            ));
        }
        self.verify_update(root, timestamp, snapshot, targets, now)
    }

    /// Verify Ed25519 threshold signatures against pinned root keys and enforce key protection (§7.2, §40).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_signed_metadata_pinned(
        &mut self,
        root: &TufRoot,
        timestamp: &TufTimestamp,
        snapshot: &TufSnapshot,
        targets: &TufTargets,
        verifying_keys: &[VerifyingKey],
        signatures_hex: &[String],
        key_protection: KeyProtection,
        now: DateTime<Utc>,
    ) -> QuartzResult<()> {
        if self.pinned_root_keys.is_empty() {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "no pinned TUF root keys configured",
            ));
        }
        if self.require_hardware_keys && key_protection.is_degraded() {
            return Err(QuartzError::new(
                ErrorClass::SecurityDegraded,
                "software-held signing keys rejected when hardware backing is required",
            ));
        }
        let payload = serde_json::to_vec(&(root, timestamp, snapshot, targets))
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?;
        let mut seen_keys = std::collections::BTreeSet::new();
        let mut valid_sigs = 0usize;
        for (key, sig_hex) in verifying_keys.iter().zip(signatures_hex.iter()) {
            let key_hex = hex::encode(key.to_bytes());
            if !self.pinned_root_keys.contains(&key_hex) || !seen_keys.insert(key_hex) {
                continue;
            }
            if let Ok(raw) = hex::decode(sig_hex.trim())
                && let Ok(sig) = Signature::from_slice(&raw)
                && key.verify(&payload, &sig).is_ok()
            {
                valid_sigs += 1;
            }
        }
        if valid_sigs < root.threshold {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "pinned TUF Ed25519 threshold not met: {valid_sigs}/{}",
                    root.threshold
                ),
            ));
        }
        self.verify_update(root, timestamp, snapshot, targets, now)
    }

    /// Verify a bundle whose metadata keys and signatures arrive as hex strings
    /// (the update-JSON form). Only keys already pinned in this state count, and
    /// each key is counted at most once.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_bundle_with_pinned_hex(
        &mut self,
        root: &TufRoot,
        timestamp: &TufTimestamp,
        snapshot: &TufSnapshot,
        targets: &TufTargets,
        verifying_keys_hex: &[String],
        signatures_hex: &[String],
        now: DateTime<Utc>,
    ) -> QuartzResult<()> {
        let mut keys = Vec::with_capacity(verifying_keys_hex.len());
        for key_hex in verifying_keys_hex {
            let raw = hex::decode(key_hex.trim()).map_err(|_| {
                QuartzError::new(ErrorClass::InvalidInput, "invalid TUF verifying key hex")
            })?;
            let arr: [u8; 32] = raw.try_into().map_err(|_| {
                QuartzError::new(
                    ErrorClass::InvalidInput,
                    "TUF verifying key must be 32 bytes",
                )
            })?;
            keys.push(VerifyingKey::from_bytes(&arr).map_err(|_| {
                QuartzError::new(
                    ErrorClass::InvalidInput,
                    "invalid TUF Ed25519 verifying key",
                )
            })?);
        }
        self.verify_signed_metadata_pinned(
            root,
            timestamp,
            snapshot,
            targets,
            &keys,
            signatures_hex,
            KeyProtection::Software,
            now,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn pinned_tuf_root_and_key_protection_enforced() {
        let now = Utc::now();
        let k1 = SigningKey::from_bytes(&[1u8; 32]);
        let k2 = SigningKey::from_bytes(&[2u8; 32]);
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        let pinned = vec![
            hex::encode(k1.verifying_key().to_bytes()),
            hex::encode(k2.verifying_key().to_bytes()),
        ];

        let root = TufRoot {
            version: 1,
            threshold: 2,
            key_holders: vec!["k1".into(), "k2".into()],
            signatures_present: 2,
            expires_at: now + Duration::hours(1),
        };
        let ts = TufTimestamp {
            version: 1,
            snapshot_version: 1,
            expires_at: now + Duration::hours(1),
        };
        let snap = TufSnapshot {
            version: 1,
            targets_version: 1,
            expires_at: now + Duration::hours(1),
        };
        let targets = TufTargets {
            version: 1,
            channel: ReleaseChannel::Stable,
            artifacts: BTreeMap::new(),
            expires_at: now + Duration::hours(1),
        };
        let payload = serde_json::to_vec(&(&root, &ts, &snap, &targets)).unwrap();
        let s1 = hex::encode(k1.sign(&payload).to_bytes());
        let s2 = hex::encode(k2.sign(&payload).to_bytes());
        let sa = hex::encode(attacker.sign(&payload).to_bytes());

        // Unpinned attacker key cannot satisfy threshold.
        let mut state = TufClientState::with_pinned_root(pinned.clone(), false);
        assert!(
            state
                .verify_signed_metadata_pinned(
                    &root,
                    &ts,
                    &snap,
                    &targets,
                    &[k1.verifying_key(), attacker.verifying_key()],
                    &[s1.clone(), sa],
                    KeyProtection::HardwareBacked,
                    now,
                )
                .is_err()
        );

        // Software keys rejected when hardware backing is required.
        let mut hw_state = TufClientState::with_pinned_root(pinned.clone(), true);
        assert!(
            hw_state
                .verify_signed_metadata_pinned(
                    &root,
                    &ts,
                    &snap,
                    &targets,
                    &[k1.verifying_key(), k2.verifying_key()],
                    &[s1.clone(), s2.clone()],
                    KeyProtection::Software,
                    now,
                )
                .is_err()
        );

        // Valid pinned 2-of-2 hardware-backed signatures succeed.
        assert!(
            hw_state
                .verify_signed_metadata_pinned(
                    &root,
                    &ts,
                    &snap,
                    &targets,
                    &[k1.verifying_key(), k2.verifying_key()],
                    &[s1, s2],
                    KeyProtection::HardwareBacked,
                    now,
                )
                .is_ok()
        );
    }
}

/// First-boot platform integrity report (§36.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootIntegrityReport {
    pub secure_boot_enabled: bool,
    pub tpm_available: bool,
    pub disk_encrypted_luks: bool,
    pub degraded_integrity_mode: bool,
}

impl BootIntegrityReport {
    pub fn evaluate(secure_boot: bool, tpm: bool, luks: bool) -> Self {
        let degraded = !(secure_boot && tpm && luks);
        Self {
            secure_boot_enabled: secure_boot,
            tpm_available: tpm,
            disk_encrypted_luks: luks,
            degraded_integrity_mode: degraded,
        }
    }

    /// Probe live Linux sysfs/dev nodes for Secure Boot, TPM 2.0, and LUKS/dm-crypt (§36.5).
    pub fn probe_host() -> Self {
        let secure_boot = std::fs::read_dir("/sys/firmware/efi/efivars")
            .ok()
            .and_then(|entries| {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("SecureBoot-")
                        && let Ok(bytes) = std::fs::read(entry.path())
                    {
                        return Some(bytes.last().copied() == Some(1));
                    }
                }
                None
            })
            .unwrap_or(false);
        let tpm = std::path::Path::new("/dev/tpmrm0").exists()
            || std::path::Path::new("/dev/tpm0").exists();
        let luks = std::fs::read_to_string("/proc/mounts")
            .map(|m| m.contains("/dev/mapper/") || m.contains("dm-"))
            .unwrap_or(false);
        Self::evaluate(secure_boot, tpm, luks)
    }
}

/// Reproducible release evidence bundle (§40, §54).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseEvidenceBundle {
    pub channel: ReleaseChannel,
    pub generation_id: GenerationId,
    pub source_revision: String,
    pub rust_toolchain: String,
    pub sbom_digest: ContentDigest,
    pub rollback_generation: Option<GenerationId>,
}

/// SBOM component entry (§36.2, §41.2, §54).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub license: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomManifest {
    pub format: String,
    pub generated_at: DateTime<Utc>,
    pub components: Vec<SbomComponent>,
}

impl SbomManifest {
    pub fn from_cargo_lock(lock_text: &str) -> Self {
        let mut components = Vec::new();
        let mut cur_name: Option<String> = None;
        let mut cur_ver: Option<String> = None;
        let mut cur_sum: Option<String> = None;
        for line in lock_text.lines() {
            let t = line.trim();
            if t == "[[package]]" {
                if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                    components.push(SbomComponent {
                        name: n,
                        version: v,
                        license: "declared-in-crate".into(),
                        sha256: cur_sum.take().unwrap_or_else(|| "workspace-local".into()),
                    });
                }
                cur_sum = None;
            } else if let Some(val) = t.strip_prefix("name = ") {
                cur_name = Some(val.trim_matches('"').to_string());
            } else if let Some(val) = t.strip_prefix("version = ") {
                cur_ver = Some(val.trim_matches('"').to_string());
            } else if let Some(val) = t.strip_prefix("checksum = ") {
                cur_sum = Some(val.trim_matches('"').to_string());
            }
        }
        if let (Some(n), Some(v)) = (cur_name, cur_ver) {
            components.push(SbomComponent {
                name: n,
                version: v,
                license: "declared-in-crate".into(),
                sha256: cur_sum.unwrap_or_else(|| "workspace-local".into()),
            });
        }
        Self {
            format: "quartz-sbom-spdx-lite-v1".into(),
            generated_at: Utc::now(),
            components,
        }
    }

    pub fn digest(&self) -> QuartzResult<ContentDigest> {
        ContentDigest::of_canonical(&self.components)
    }
}

/// Cryptographic 2-of-3 (or N-of-M) TUF Root threshold verifier (§40).
pub fn verify_threshold_tuf_root(
    root: &TufRoot,
    verifying_keys: &[VerifyingKey],
    signatures: &[(usize, Signature)],
) -> QuartzResult<()> {
    if Utc::now() >= root.expires_at {
        return Err(QuartzError::new(
            ErrorClass::CapabilityExpired,
            "TUF root metadata expired",
        ));
    }
    let payload = serde_json::to_vec(root).map_err(|e| {
        QuartzError::new(
            ErrorClass::InvalidInput,
            format!("TUF root encode failed: {e}"),
        )
    })?;
    let mut valid_signers = std::collections::BTreeSet::new();
    for (idx, sig) in signatures {
        if let Some(vk) = verifying_keys.get(*idx)
            && vk.verify(&payload, sig).is_ok()
        {
            valid_signers.insert(*idx);
        }
    }
    if valid_signers.len() < root.threshold {
        return Err(QuartzError::new(
            ErrorClass::ArtifactIntegrityFailed,
            format!(
                "TUF threshold not met: {} valid signatures < required {}",
                valid_signers.len(),
                root.threshold
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod release_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn sbom_and_tuf_threshold_work_end_to_end() {
        let lock =
            "[[package]]\nname = \"quartz-types\"\nversion = \"0.1.0\"\nchecksum = \"deadbeef\"\n";
        let sbom = SbomManifest::from_cargo_lock(lock);
        assert_eq!(sbom.components.len(), 1);
        assert!(sbom.digest().is_ok());

        let k1 = SigningKey::from_bytes(&[1u8; 32]);
        let k2 = SigningKey::from_bytes(&[2u8; 32]);
        let k3 = SigningKey::from_bytes(&[3u8; 32]);
        let vks = vec![k1.verifying_key(), k2.verifying_key(), k3.verifying_key()];
        let root = TufRoot {
            version: 1,
            threshold: 2,
            key_holders: vec!["h1".into(), "h2".into(), "h3".into()],
            signatures_present: 2,
            expires_at: Utc::now() + chrono::Duration::days(30),
        };
        let payload = serde_json::to_vec(&root).unwrap();
        let sigs = vec![(0, k1.sign(&payload)), (2, k3.sign(&payload))];
        assert!(verify_threshold_tuf_root(&root, &vks, &sigs).is_ok());
        assert!(verify_threshold_tuf_root(&root, &vks, &sigs[..1]).is_err());
    }
}
