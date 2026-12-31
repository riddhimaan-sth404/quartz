//! Mediated secret service, model-gateway key isolation, key protection, and measured boot (§6, §10.2, §36.5).

use chrono::{DateTime, Duration, Utc};
use quartz_types::{DomainId, ErrorClass, ExecutionId, PrincipalId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretClassification {
    ApiCredential,
    SigningMaterial,
    UserPrivate,
    ExternalToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyProtection {
    Software,
    HardwareTpm2,
}

/// Redacted secret value wrapper: never prints raw secret material in Debug/Display (§6).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretMaterial(Vec<u8>);

impl SecretMaterial {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.0))
    }
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretMaterial([REDACTED {} bytes])", self.0.len())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretPolicy {
    pub name: String,
    pub classification: SecretClassification,
    pub owner: PrincipalId,
    pub allowed_callers: Vec<PrincipalId>,
    pub allowed_purposes: Vec<String>,
    pub allowed_destinations: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAccessRequest {
    pub caller: PrincipalId,
    pub execution_id: Option<ExecutionId>,
    pub secret_name: String,
    pub purpose: String,
    pub destination: String,
    pub uncertain_outbound_payload: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAuditEntry {
    pub timestamp: DateTime<Utc>,
    pub caller: PrincipalId,
    pub execution_id: Option<ExecutionId>,
    pub secret_name: String,
    pub purpose: String,
    pub destination: String,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Default)]
pub struct SecretService {
    policies: HashMap<String, SecretPolicy>,
    values: HashMap<String, SecretMaterial>,
    audit: Vec<SecretAuditEntry>,
}

impl SecretService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn store_secret(
        &mut self,
        policy: SecretPolicy,
        material: SecretMaterial,
    ) -> QuartzResult<()> {
        if policy.name.trim().is_empty() {
            return Err(QuartzError::new(
                ErrorClass::InvalidInput,
                "secret name cannot be empty",
            ));
        }
        let name = policy.name.clone();
        self.policies.insert(name.clone(), policy);
        self.values.insert(name, material);
        Ok(())
    }

    pub fn revoke_secret(&mut self, name: &str) -> QuartzResult<()> {
        let policy = self.policies.get_mut(name).ok_or_else(|| {
            QuartzError::new(
                ErrorClass::ObjectNotFound,
                format!("secret {name} not found"),
            )
        })?;
        policy.revoked = true;
        Ok(())
    }

    pub fn audit_log(&self) -> &[SecretAuditEntry] {
        &self.audit
    }

    /// Mediated secret read: checks caller, purpose, destination, expiry, revocation, and outbound certainty (§6).
    pub fn authorize_and_use(&mut self, req: &SecretAccessRequest) -> QuartzResult<SecretMaterial> {
        let Some(policy) = self.policies.get(&req.secret_name) else {
            self.record_audit(req, false, "secret_not_found");
            return Err(QuartzError::new(
                ErrorClass::ObjectNotFound,
                format!("secret '{}' not found", req.secret_name),
            ));
        };

        if policy.revoked {
            self.record_audit(req, false, "secret_revoked");
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "secret has been revoked",
            ));
        }

        if let Some(exp) = policy.expires_at
            && Utc::now() >= exp
        {
            self.record_audit(req, false, "secret_expired");
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                "secret has expired",
            ));
        }

        if req.caller != policy.owner && !policy.allowed_callers.contains(&req.caller) {
            self.record_audit(req, false, "caller_not_authorized");
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "caller not authorized for secret",
            ));
        }

        if !policy.allowed_purposes.iter().any(|p| p == &req.purpose) {
            self.record_audit(req, false, "purpose_denied");
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "purpose '{}' denied for secret '{}'",
                    req.purpose, req.secret_name
                ),
            ));
        }

        if !policy
            .allowed_destinations
            .iter()
            .any(|d| d == &req.destination)
        {
            self.record_audit(req, false, "destination_denied");
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "destination '{}' denied for secret '{}'",
                    req.destination, req.secret_name
                ),
            ));
        }

        if req.uncertain_outbound_payload {
            self.record_audit(req, false, "uncertain_outbound_payload_denied");
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "uncertain outbound payload classification denied by provider disclosure policy",
            ));
        }

        let val = self.values.get(&req.secret_name).cloned().ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "secret material missing")
        })?;
        self.record_audit(req, true, "authorized");
        Ok(val)
    }

    fn record_audit(&mut self, req: &SecretAccessRequest, allowed: bool, reason: &str) {
        self.audit.push(SecretAuditEntry {
            timestamp: Utc::now(),
            caller: req.caller,
            execution_id: req.execution_id,
            secret_name: req.secret_name.clone(),
            purpose: req.purpose.clone(),
            destination: req.destination.clone(),
            allowed,
            reason: reason.to_string(),
        });
    }
}

/// Model-gateway Domain: holds provider API keys behind leased tokens and per-principal budgets (§10.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayLease {
    pub lease_id: String,
    pub caller: PrincipalId,
    pub domain_id: DomainId,
    pub provider: String,
    pub max_cost_millicents: u64,
    pub spent_millicents: u64,
    pub expires_at: DateTime<Utc>,
}

pub struct ModelGatewayDomain {
    pub gateway_domain_id: DomainId,
    pub gateway_principal: PrincipalId,
    secrets: SecretService,
    leases: HashMap<String, GatewayLease>,
}

impl ModelGatewayDomain {
    pub fn new(gateway_domain_id: DomainId, gateway_principal: PrincipalId) -> Self {
        Self {
            gateway_domain_id,
            gateway_principal,
            secrets: SecretService::new(),
            leases: HashMap::new(),
        }
    }

    pub fn register_provider_key(
        &mut self,
        provider: &str,
        api_key: SecretMaterial,
    ) -> QuartzResult<()> {
        let policy = SecretPolicy {
            name: format!("provider:{provider}"),
            classification: SecretClassification::ApiCredential,
            owner: self.gateway_principal,
            allowed_callers: vec![self.gateway_principal],
            allowed_purposes: vec!["model_inference".to_string()],
            allowed_destinations: vec![provider.to_string()],
            expires_at: None,
            revoked: false,
        };
        self.secrets.store_secret(policy, api_key)
    }

    pub fn issue_lease(
        &mut self,
        caller: PrincipalId,
        domain_id: DomainId,
        provider: &str,
        max_cost_millicents: u64,
        ttl_seconds: i64,
    ) -> GatewayLease {
        let lease = GatewayLease {
            lease_id: uuid::Uuid::new_v4().to_string(),
            caller,
            domain_id,
            provider: provider.to_string(),
            max_cost_millicents,
            spent_millicents: 0,
            expires_at: Utc::now() + Duration::seconds(ttl_seconds.max(1)),
        };
        self.leases.insert(lease.lease_id.clone(), lease.clone());
        lease
    }

    /// Execute a proxied model request using the gateway-held key without ever exposing raw keys to the Domain.
    pub fn authorize_gateway_call(
        &mut self,
        lease_id: &str,
        estimated_cost_millicents: u64,
        uncertain_payload: bool,
    ) -> QuartzResult<String> {
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::Unauthorized, "unknown gateway lease"))?;
        if Utc::now() >= lease.expires_at {
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                "gateway lease expired",
            ));
        }
        if lease
            .spent_millicents
            .saturating_add(estimated_cost_millicents)
            > lease.max_cost_millicents
        {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                "gateway spend budget exceeded",
            ));
        }
        let provider = lease.provider.clone();
        let req = SecretAccessRequest {
            caller: self.gateway_principal,
            execution_id: None,
            secret_name: format!("provider:{provider}"),
            purpose: "model_inference".to_string(),
            destination: provider.clone(),
            uncertain_outbound_payload: uncertain_payload,
        };
        let key = self.secrets.authorize_and_use(&req)?;
        if let Some(l) = self.leases.get_mut(lease_id) {
            l.spent_millicents = l.spent_millicents.saturating_add(estimated_cost_millicents);
        }
        Ok(format!(
            "gateway_authorized provider={provider} key_digest={}",
            key.sha256_hex()
        ))
    }
}

/// Measured-boot / TPM2 integrity probe (§36.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootIntegrityStatus {
    Verified,
    DegradedIntegrity(String),
    Unavailable(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootIntegrityReport {
    pub tpm_present: bool,
    pub secure_boot_enabled: bool,
    pub key_protection: KeyProtection,
    pub status: BootIntegrityStatus,
    pub measured_digests: HashMap<String, String>,
}

pub fn probe_boot_integrity(
    expected_digests: &HashMap<String, String>,
    observed_digests: &HashMap<String, String>,
) -> BootIntegrityReport {
    let tpm_present = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let secure_boot_enabled =
        std::fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            .map(|b| b.last().copied() == Some(1))
            .unwrap_or(false);

    // Without an expected measurement set there is nothing to verify against:
    // never report a boot chain as Verified just because a TPM exists.
    if expected_digests.is_empty() {
        return BootIntegrityReport {
            tpm_present,
            secure_boot_enabled,
            key_protection: if tpm_present {
                KeyProtection::HardwareTpm2
            } else {
                KeyProtection::Software
            },
            status: BootIntegrityStatus::Unavailable(
                "no expected measured-boot digests configured; boot integrity cannot be verified"
                    .into(),
            ),
            measured_digests: observed_digests.clone(),
        };
    }

    for (component, expected) in expected_digests {
        match observed_digests.get(component) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                return BootIntegrityReport {
                    tpm_present,
                    secure_boot_enabled,
                    key_protection: if tpm_present {
                        KeyProtection::HardwareTpm2
                    } else {
                        KeyProtection::Software
                    },
                    status: BootIntegrityStatus::DegradedIntegrity(format!(
                        "measured-boot mismatch for {component}: expected {expected}, got {actual}"
                    )),
                    measured_digests: observed_digests.clone(),
                };
            }
            None => {
                return BootIntegrityReport {
                    tpm_present,
                    secure_boot_enabled,
                    key_protection: if tpm_present {
                        KeyProtection::HardwareTpm2
                    } else {
                        KeyProtection::Software
                    },
                    status: BootIntegrityStatus::DegradedIntegrity(format!(
                        "missing measured-boot digest for {component}"
                    )),
                    measured_digests: observed_digests.clone(),
                };
            }
        }
    }

    BootIntegrityReport {
        tpm_present,
        secure_boot_enabled,
        key_protection: if tpm_present {
            KeyProtection::HardwareTpm2
        } else {
            KeyProtection::Software
        },
        status: if tpm_present {
            BootIntegrityStatus::Verified
        } else {
            BootIntegrityStatus::Unavailable(
                "no TPM device; verified against software manifest only".into(),
            )
        },
        measured_digests: observed_digests.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_service_enforces_purpose_destination_and_uncertainty() {
        let owner = PrincipalId::new();
        let mut svc = SecretService::new();
        svc.store_secret(
            SecretPolicy {
                name: "openai_key".into(),
                classification: SecretClassification::ApiCredential,
                owner,
                allowed_callers: vec![owner],
                allowed_purposes: vec!["model_inference".into()],
                allowed_destinations: vec!["api.openai.com".into()],
                expires_at: None,
                revoked: false,
            },
            SecretMaterial::new(b"sk-secret-123".to_vec()),
        )
        .unwrap();

        let bad_dest = svc.authorize_and_use(&SecretAccessRequest {
            caller: owner,
            execution_id: None,
            secret_name: "openai_key".into(),
            purpose: "model_inference".into(),
            destination: "evil.example".into(),
            uncertain_outbound_payload: false,
        });
        assert!(bad_dest.is_err());

        let uncertain = svc.authorize_and_use(&SecretAccessRequest {
            caller: owner,
            execution_id: None,
            secret_name: "openai_key".into(),
            purpose: "model_inference".into(),
            destination: "api.openai.com".into(),
            uncertain_outbound_payload: true,
        });
        assert!(uncertain.is_err());

        let ok = svc.authorize_and_use(&SecretAccessRequest {
            caller: owner,
            execution_id: None,
            secret_name: "openai_key".into(),
            purpose: "model_inference".into(),
            destination: "api.openai.com".into(),
            uncertain_outbound_payload: false,
        });
        assert!(ok.is_ok());
        assert_eq!(svc.audit_log().len(), 3);
    }

    #[test]
    fn model_gateway_enforces_budget_without_exposing_key() {
        let gw_p = PrincipalId::new();
        let caller = PrincipalId::new();
        let mut gw = ModelGatewayDomain::new(DomainId::new(), gw_p);
        gw.register_provider_key("anthropic", SecretMaterial::new(b"sk-ant-raw".to_vec()))
            .unwrap();
        let lease = gw.issue_lease(caller, DomainId::new(), "anthropic", 100, 60);
        let res = gw
            .authorize_gateway_call(&lease.lease_id, 60, false)
            .unwrap();
        assert!(!res.contains("sk-ant-raw"));
        assert!(
            gw.authorize_gateway_call(&lease.lease_id, 50, false)
                .is_err()
        );
    }

    #[test]
    fn measured_boot_detects_digest_mismatch() {
        let mut expected = HashMap::new();
        expected.insert("kernel".into(), "abc123".into());
        let mut observed = HashMap::new();
        observed.insert("kernel".into(), "tampered".into());
        let report = probe_boot_integrity(&expected, &observed);
        assert!(matches!(
            report.status,
            BootIntegrityStatus::DegradedIntegrity(_)
        ));
    }
}
