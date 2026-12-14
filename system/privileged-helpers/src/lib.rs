//! T2 Privileged Helper: narrow typed Linux operations accepting signed
//! policy bundles from T1 only (§7.2, INV-02).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use quartz_core::ContentDigest;
use quartz_policy::SignedPolicyBundle;
use quartz_types::{ApiVersion, DomainId, ErrorClass, QuartzError, QuartzResult, ObjectGeneration, PrivilegeTier};
use serde::{Deserialize, Serialize};

/// Canonical wire operations for `quartz-t2-helper` over `/run/quartz-t2/t2-helper.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireT2Operation {
    SetupCgroup {
        cpu_quota_us: u64,
        memory_max_bytes: u64,
        pids_max: u32,
    },
    SetupNamespaces,
    ApplyNetworkPolicy {
        allow_egress: bool,
        allowed_hosts: Vec<String>,
    },
    FreezeDomain {
        freeze: bool,
    },
    SnapshotDomain {
        label: String,
    },
    RestoreDomain {
        label: String,
    },
    TeardownDomain,
    Probe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireT2PolicyBundle {
    pub api_version: ApiVersion,
    pub domain_id: DomainId,
    pub generation: ObjectGeneration,
    pub operation: WireT2Operation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireT1SignedBundleRequest {
    pub bundle: WireT2PolicyBundle,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireT2Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Fixed set of narrow typed operations exposed by T2 (§7.2).
/// Generic shell strings and arbitrary command execution are prohibited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum T2Operation {
    SetupNamespaces { domain_id: DomainId },
    ConfigureCgroup { domain_id: DomainId },
    ApplyNetworkPolicy { domain_id: DomainId },
    TeardownDomain { domain_id: DomainId },
}

/// T2 Privileged Helper boundary (§7.2, INV-02).
pub struct T2PrivilegedHelper {
    t1_verifying_key: VerifyingKey,
    runtime_root: std::path::PathBuf,
    cgroup_root: std::path::PathBuf,
}

impl T2PrivilegedHelper {
    pub fn new(t1_verifying_key: VerifyingKey) -> Self {
        Self {
            t1_verifying_key,
            runtime_root: std::path::PathBuf::from("/run/quartz"),
            cgroup_root: std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice"),
        }
    }

    pub fn with_runtime_root(
        t1_verifying_key: VerifyingKey,
        runtime_root: impl Into<std::path::PathBuf>,
    ) -> Self {
        let runtime_root = runtime_root.into();
        let cgroup_root = runtime_root.join("cgroup");
        Self {
            t1_verifying_key,
            runtime_root,
            cgroup_root,
        }
    }

    /// Execute a narrow typed operation.
    /// Rejects any caller outside T1 (e.g., T0 `quartzd`, a Domain, or an agent) and
    /// rejects unsigned or tampered policy bundles (INV-02).
    pub fn execute_typed_op(
        &self,
        caller_tier: PrivilegeTier,
        bundle: &SignedPolicyBundle,
        op: T2Operation,
    ) -> QuartzResult<()> {
        if caller_tier != PrivilegeTier::T1 {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "T2 privileged helper rejects direct caller from tier {caller_tier:?}; only T1 signed bundles are accepted"
                ),
            ));
        }

        // Verify signed policy bundle from T1
        let preimage = (
            bundle.domain_id,
            bundle.domain_generation,
            bundle.policy_generation,
            bundle.global_epoch,
            bundle.domain_epoch,
            bundle.requested_tier,
            &bundle.budget,
            bundle.allow_network_egress,
            bundle.key_protection,
            &bundle.control_expectations,
        );
        let recomputed_digest = ContentDigest::of_canonical(&preimage)?;
        if recomputed_digest != bundle.bundle_digest {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "T2 rejected policy bundle: digest mismatch",
            ));
        }

        let sig_bytes = hex::decode(&bundle.signature_hex).map_err(|_| {
            QuartzError::new(ErrorClass::Unauthorized, "invalid bundle signature hex")
        })?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| {
            QuartzError::new(ErrorClass::Unauthorized, "malformed bundle signature")
        })?;
        self.t1_verifying_key
            .verify(bundle.bundle_digest.as_hex().as_bytes(), &sig)
            .map_err(|_| {
                QuartzError::new(
                    ErrorClass::Unauthorized,
                    "T2 rejected policy bundle: invalid T1 signature",
                )
            })?;

        let op_domain = match op {
            T2Operation::SetupNamespaces { domain_id }
            | T2Operation::ConfigureCgroup { domain_id }
            | T2Operation::ApplyNetworkPolicy { domain_id }
            | T2Operation::TeardownDomain { domain_id } => domain_id,
        };
        if op_domain != bundle.domain_id {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "T2 operation domain does not match signed policy bundle",
            ));
        }

        #[cfg(target_os = "linux")]
        execute_linux_t2_op(&self.runtime_root, &self.cgroup_root, bundle, &op)?;

        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn execute_linux_t2_op(
    runtime_root: &std::path::Path,
    cgroup_root: &std::path::Path,
    bundle: &SignedPolicyBundle,
    op: &T2Operation,
) -> QuartzResult<()> {
    let cgroup_dir = cgroup_root.join(format!("domain-{}", bundle.domain_id));
    let net_dir = runtime_root.join(format!("netns/{}", bundle.domain_id));
    let runtime_dir = runtime_root.join(format!("domains/{}", bundle.domain_id));
    match op {
        T2Operation::ConfigureCgroup { .. } => {
            if std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
                std::fs::create_dir_all(&cgroup_dir).map_err(|e| {
                    QuartzError::new(ErrorClass::ResourceUnavailable, format!("cgroup mkdir: {e}"))
                })?;
                if bundle.budget.memory_bytes > 0 {
                    let _ = std::fs::write(cgroup_dir.join("memory.max"), bundle.budget.memory_bytes.to_string());
                }
                if bundle.budget.max_pids > 0 {
                    let _ = std::fs::write(cgroup_dir.join("pids.max"), bundle.budget.max_pids.to_string());
                }
                if bundle.budget.cpu_millicores > 0 {
                    let quota_us = u64::from(bundle.budget.cpu_millicores) * 100;
                    let _ = std::fs::write(cgroup_dir.join("cpu.max"), format!("{quota_us} 100000"));
                }
            }
        }
        T2Operation::SetupNamespaces { .. } => {
            std::fs::create_dir_all(&runtime_dir).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("runtime_dir mkdir: {e}"))
            })?;
        }
        T2Operation::ApplyNetworkPolicy { .. } => {
            std::fs::create_dir_all(&net_dir).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("netns dir mkdir: {e}"))
            })?;
            let policy = if bundle.allow_network_egress {
                "# egress allowed via proxy\n"
            } else {
                "table inet quartz_domain { chain output { type filter hook output priority 0; policy drop; } }\n"
            };
            let _ = std::fs::write(net_dir.join("policy.nft"), policy);
        }
        T2Operation::TeardownDomain { .. } => {
            if cgroup_dir.join("cgroup.freeze").exists() {
                let _ = std::fs::write(cgroup_dir.join("cgroup.freeze"), "1");
            }
            if cgroup_dir.exists() {
                let _ = std::fs::remove_dir(&cgroup_dir);
            }
            if net_dir.exists() {
                let _ = std::fs::remove_dir_all(&net_dir);
            }
            if runtime_dir.exists() {
                let _ = std::fs::remove_dir_all(&runtime_dir);
            }
        }
    }
    Ok(())
}
