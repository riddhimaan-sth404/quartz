//! Tamper-evident platform event envelope and SHA-256 hash chain (§15, Appendix B, INV-12).

pub mod anchor;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use quartz_core::ContentDigest;
use quartz_types::{
    ApiVersion, CorrelationId, ErrorClass, EventId, QuartzError, QuartzResult, StateClass,
};
use serde::{Deserialize, Serialize};

/// Separate event authorities (§15.1): platform audit and runtime events never share a writer or chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventAuthority {
    PlatformAudit,
    RuntimeEvents,
}

/// Canonical initial platform event families (Appendix B).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlatformEventKind {
    PrincipalAuthenticated,
    AuthorizationGranted,
    AuthorizationDenied,
    CapabilityGranted,
    CapabilityRevoked,
    DelegationCreated,
    DelegationRevoked,
    DomainProvisioningStarted,
    DomainReady,
    DomainActivated,
    DomainSuspended,
    DomainDegraded,
    DomainLost,
    DomainTerminating,
    DomainDestroyed,
    ExecutionStarted,
    ExecutionStopped,
    ProcessSpawned,
    ProcessExited,
    ResourceLimitReached,
    BackendCapabilityChanged,
    CanaryExecuted,
    AuditIntegrityCheckFailed,
    PersistenceClassified,
    CorrectionRecorded { corrects_event: EventId },
}

/// Durable, tamper-evident event envelope (§15.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventEnvelope {
    pub event_id: EventId,
    pub authority: EventAuthority,
    pub sequence: u64,
    pub prev_hash: ContentDigest,
    pub schema_version: ApiVersion,
    pub event_type: PlatformEventKind,
    pub timestamp: DateTime<Utc>,
    pub correlation_id: CorrelationId,
    pub state_class: StateClass,
    pub payload_hash: ContentDigest,
    pub payload: serde_json::Value,
    pub record_hash: ContentDigest,
}

#[derive(Serialize)]
struct CanonicalEnvelopePreimage<'a> {
    event_id: EventId,
    authority: EventAuthority,
    sequence: u64,
    prev_hash: &'a ContentDigest,
    schema_version: ApiVersion,
    event_type: &'a PlatformEventKind,
    timestamp: DateTime<Utc>,
    correlation_id: CorrelationId,
    state_class: StateClass,
    payload_hash: &'a ContentDigest,
}

/// Signed external anchor checkpoint for detecting tail truncation (§15.2, INV-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditAnchor {
    pub authority: EventAuthority,
    pub sequence: u64,
    pub head_hash: ContentDigest,
    pub anchored_at: DateTime<Utc>,
    pub signature_hex: String,
}

/// In-memory verifier & builder for a single authority's hash chain (§15.1, §15.2).
#[derive(Debug, Clone)]
pub struct AuditChain {
    authority: EventAuthority,
    records: Vec<AuditEventEnvelope>,
}

impl AuditChain {
    pub fn new(authority: EventAuthority) -> Self {
        Self {
            authority,
            records: Vec::new(),
        }
    }

    pub fn from_records(
        authority: EventAuthority,
        records: Vec<AuditEventEnvelope>,
    ) -> QuartzResult<Self> {
        let chain = Self { authority, records };
        chain.verify_chain()?;
        Ok(chain)
    }

    pub fn genesis_hash() -> ContentDigest {
        ContentDigest::from_bytes(b"quartz-audit-genesis-v0.1")
    }

    pub fn head_hash(&self) -> ContentDigest {
        self.records
            .last()
            .map(|r| r.record_hash.clone())
            .unwrap_or_else(Self::genesis_hash)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[AuditEventEnvelope] {
        &self.records
    }

    /// Append a new durable event to this authority's chain.
    pub fn append(
        &mut self,
        event_type: PlatformEventKind,
        correlation_id: CorrelationId,
        state_class: StateClass,
        payload: serde_json::Value,
    ) -> QuartzResult<AuditEventEnvelope> {
        let sequence = (self.records.len() as u64) + 1;
        let prev_hash = self.head_hash();
        let event_id = EventId::new();
        let timestamp = Utc::now();
        let payload_hash = ContentDigest::of_canonical(&payload)?;

        let preimage = CanonicalEnvelopePreimage {
            event_id,
            authority: self.authority,
            sequence,
            prev_hash: &prev_hash,
            schema_version: ApiVersion::CURRENT,
            event_type: &event_type,
            timestamp,
            correlation_id,
            state_class,
            payload_hash: &payload_hash,
        };
        let record_hash = ContentDigest::of_canonical(&preimage)?;

        let envelope = AuditEventEnvelope {
            event_id,
            authority: self.authority,
            sequence,
            prev_hash,
            schema_version: ApiVersion::CURRENT,
            event_type,
            timestamp,
            correlation_id,
            state_class,
            payload_hash,
            payload,
            record_hash,
        };

        self.records.push(envelope.clone());
        Ok(envelope)
    }

    /// Verify every sequence number, payload hash, and SHA-256 link in the chain (INV-12).
    pub fn verify_chain(&self) -> QuartzResult<()> {
        let mut expected_prev = Self::genesis_hash();
        for (idx, rec) in self.records.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if rec.authority != self.authority {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    format!("authority mismatch at sequence {}", rec.sequence),
                ));
            }
            if rec.sequence != expected_seq {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    format!(
                        "audit sequence gap/tamper: expected {expected_seq}, got {}",
                        rec.sequence
                    ),
                ));
            }
            if rec.prev_hash != expected_prev {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    format!("audit prev_hash mismatch at sequence {expected_seq}"),
                ));
            }
            let recomputed_payload_hash = ContentDigest::of_canonical(&rec.payload)?;
            if rec.payload_hash != recomputed_payload_hash {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    format!("audit payload tampered at sequence {expected_seq}"),
                ));
            }
            let preimage = CanonicalEnvelopePreimage {
                event_id: rec.event_id,
                authority: rec.authority,
                sequence: rec.sequence,
                prev_hash: &rec.prev_hash,
                schema_version: rec.schema_version,
                event_type: &rec.event_type,
                timestamp: rec.timestamp,
                correlation_id: rec.correlation_id,
                state_class: rec.state_class,
                payload_hash: &rec.payload_hash,
            };
            let recomputed_record_hash = ContentDigest::of_canonical(&preimage)?;
            if rec.record_hash != recomputed_record_hash {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    format!("audit record_hash tampered at sequence {expected_seq}"),
                ));
            }
            expected_prev = rec.record_hash.clone();
        }
        Ok(())
    }

    /// Sign an external anchor checkpoint for the current chain head (§15.2).
    pub fn sign_anchor(&self, signing_key: &SigningKey) -> SignedAuditAnchor {
        let sequence = self.records.len() as u64;
        let head_hash = self.head_hash();
        let msg = format!("{:?}:{}:{}", self.authority, sequence, head_hash.as_hex());
        let sig = signing_key.sign(msg.as_bytes());
        SignedAuditAnchor {
            authority: self.authority,
            sequence,
            head_hash,
            anchored_at: Utc::now(),
            signature_hex: hex_encode(&sig.to_bytes()),
        }
    }

    /// Verify this chain against a previously signed external anchor (detects truncation/rewrite).
    pub fn verify_against_anchor(
        &self,
        anchor: &SignedAuditAnchor,
        verifying_key: &VerifyingKey,
    ) -> QuartzResult<()> {
        if anchor.authority != self.authority {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "audit anchor belongs to a different event authority",
            ));
        }
        let sig_bytes = hex_decode(&anchor.signature_hex)?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|e| {
            QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                format!("invalid anchor signature: {e}"),
            )
        })?;
        let msg = format!(
            "{:?}:{}:{}",
            anchor.authority,
            anchor.sequence,
            anchor.head_hash.as_hex()
        );
        verifying_key.verify(msg.as_bytes(), &sig).map_err(|e| {
            QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                format!("anchor signature verification failed: {e}"),
            )
        })?;

        self.verify_chain()?;

        if (self.records.len() as u64) < anchor.sequence {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                format!(
                    "audit log truncated below anchored sequence {}",
                    anchor.sequence
                ),
            ));
        }

        if anchor.sequence > 0 {
            let anchored_rec = &self.records[(anchor.sequence - 1) as usize];
            if anchored_rec.record_hash != anchor.head_hash {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    "audit log diverged from signed external anchor",
                ));
            }
        } else if anchor.head_hash != Self::genesis_hash() {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "empty audit anchor does not match the genesis hash",
            ));
        }
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> QuartzResult<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(QuartzError::new(
            ErrorClass::InvalidInput,
            "odd hex string length",
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| {
                QuartzError::new(
                    ErrorClass::InvalidInput,
                    "invalid hex character in signature",
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn anchor_from_another_authority_is_rejected() {
        let signing = SigningKey::from_bytes(&[3u8; 32]);
        let mut platform = AuditChain::new(EventAuthority::PlatformAudit);
        platform
            .append(
                PlatformEventKind::ExecutionStarted,
                CorrelationId::new(),
                StateClass::System,
                serde_json::json!({}),
            )
            .unwrap();
        let anchor = platform.sign_anchor(&signing);
        assert!(
            platform
                .verify_against_anchor(&anchor, &signing.verifying_key())
                .is_ok()
        );

        let mut runtime = AuditChain::new(EventAuthority::RuntimeEvents);
        runtime
            .append(
                PlatformEventKind::ExecutionStarted,
                CorrelationId::new(),
                StateClass::System,
                serde_json::json!({}),
            )
            .unwrap();
        assert_eq!(
            runtime
                .verify_against_anchor(&anchor, &signing.verifying_key())
                .unwrap_err()
                .class,
            ErrorClass::ArtifactIntegrityFailed
        );
    }
}
