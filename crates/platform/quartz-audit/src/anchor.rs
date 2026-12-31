//! Off-host audit chain head signing and tamper-evident anchor sink (§15.2, INV-12).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use quartz_types::{ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAuditAnchor {
    pub sequence: u64,
    pub head_hash: String,
    pub anchored_at: DateTime<Utc>,
    pub signature_hex: String,
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_bytes(hex_str: &str) -> Option<Vec<u8>> {
    if !hex_str.len().is_multiple_of(2) {
        return None;
    }
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).ok())
        .collect()
}

impl SignedAuditAnchor {
    pub fn sign(sequence: u64, head_hash: &str, key: &SigningKey) -> Self {
        let anchored_at = Utc::now();
        let payload = format!("{sequence}:{head_hash}:{}", anchored_at.to_rfc3339());
        let sig = key.sign(payload.as_bytes());
        Self {
            sequence,
            head_hash: head_hash.to_string(),
            anchored_at,
            signature_hex: bytes_to_hex(&sig.to_bytes()),
        }
    }

    pub fn verify(&self, vk: &VerifyingKey) -> QuartzResult<()> {
        let sig_bytes = hex_to_bytes(&self.signature_hex).ok_or_else(|| {
            QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "invalid anchor signature hex",
            )
        })?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| {
            QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "invalid anchor signature length",
            )
        })?;
        let payload = format!(
            "{}:{}:{}",
            self.sequence,
            self.head_hash,
            self.anchored_at.to_rfc3339()
        );
        vk.verify(payload.as_bytes(), &sig).map_err(|_| {
            QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "audit anchor signature invalid",
            )
        })
    }
}

pub trait AuditAnchorSink {
    fn append_anchor(&self, anchor: &SignedAuditAnchor) -> QuartzResult<()>;
    fn read_anchors(&self) -> QuartzResult<Vec<SignedAuditAnchor>>;
}

pub struct FileAnchorSink {
    path: PathBuf,
}

impl FileAnchorSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditAnchorSink for FileAnchorSink {
    fn append_anchor(&self, anchor: &SignedAuditAnchor) -> QuartzResult<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                QuartzError::new(
                    ErrorClass::BackendUnavailable,
                    format!("anchor mkdir failed: {e}"),
                )
            })?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                QuartzError::new(
                    ErrorClass::BackendUnavailable,
                    format!("anchor open failed: {e}"),
                )
            })?;
        let line = serde_json::to_string(anchor).map_err(|e| {
            QuartzError::new(
                ErrorClass::InvalidInput,
                format!("anchor serialize failed: {e}"),
            )
        })?;
        writeln!(file, "{line}").map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("anchor write failed: {e}"),
            )
        })
    }

    fn read_anchors(&self) -> QuartzResult<Vec<SignedAuditAnchor>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path).map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("anchor read failed: {e}"),
            )
        })?;
        let mut out = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| {
                QuartzError::new(
                    ErrorClass::BackendUnavailable,
                    format!("anchor line failed: {e}"),
                )
            })?;
            if !line.trim().is_empty() {
                let anchor: SignedAuditAnchor = serde_json::from_str(&line).map_err(|e| {
                    QuartzError::new(
                        ErrorClass::ArtifactIntegrityFailed,
                        format!("corrupt anchor: {e}"),
                    )
                })?;
                out.push(anchor);
            }
        }
        Ok(out)
    }
}

/// Verify that local chain head matches the latest signed external anchor (detecting tail truncation).
pub fn verify_against_anchors(
    local_seq: u64,
    local_head_hash: &str,
    anchors: &[SignedAuditAnchor],
    vk: &VerifyingKey,
) -> QuartzResult<()> {
    for a in anchors {
        a.verify(vk)?;
    }
    if let Some(latest) = anchors.last() {
        if local_seq < latest.sequence {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                format!(
                    "audit chain truncation detected: local seq {local_seq} < anchored seq {}",
                    latest.sequence
                ),
            ));
        }
        if local_seq == latest.sequence && local_head_hash != latest.head_hash {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "audit chain head hash mismatch against external anchor",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_detects_truncation_and_hash_rewrite() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let vk = key.verifying_key();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!("quartz-anchor-{}", std::process::id()));
        let sink = FileAnchorSink::new(dir.join("anchors.jsonl"));
        let anchor = SignedAuditAnchor::sign(10, "hash-10", &key);
        sink.append_anchor(&anchor).unwrap();
        let loaded = sink.read_anchors().unwrap();

        assert!(verify_against_anchors(8, "hash-8", &loaded, &vk).is_err());
        assert!(verify_against_anchors(10, "tampered", &loaded, &vk).is_err());
        assert!(verify_against_anchors(10, "hash-10", &loaded, &vk).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
