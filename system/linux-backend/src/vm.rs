//! Alternative DomainBackend implementations: VM backend (§9.3) and systemd scope backend (§1.2).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use quartz_backend::{
    BackendCapabilities, CanaryReport, DomainBackend, DomainSpec, ExecutionSpec,
    ObservedDomainState,
};
use quartz_resource::ResourceMetrics;
use quartz_types::{
    ControlEnforcement, DomainId, ErrorClass, ExecutionId, ObjectGeneration, QuartzError,
    QuartzResult, SecurityTier,
};

#[derive(Debug, Clone)]
struct VmDomainRecord {
    spec: DomainSpec,
    generation: ObjectGeneration,
    active_executions: Vec<ExecutionId>,
    frozen: bool,
}

/// Hypervisor/KVM-backed DomainBackend (§9.3) with fail-closed capability probing.
#[derive(Debug, Default)]
pub struct VmDomainBackend {
    domains: Arc<Mutex<HashMap<DomainId, VmDomainRecord>>>,
}

impl VmDomainBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn kvm_available() -> bool {
        Path::new("/dev/kvm").exists()
    }

    pub fn qemu_available() -> bool {
        Path::new("/usr/bin/qemu-system-x86_64").exists()
            || Path::new("/usr/bin/cloud-hypervisor").exists()
    }
}

impl DomainBackend for VmDomainBackend {
    fn probe_capabilities(&self) -> QuartzResult<BackendCapabilities> {
        // No VM lifecycle or guest attestation is implemented yet. Report the
        // controls as unsupported rather than inferring enforcement from the
        // mere presence of /dev/kvm.
        Ok(BackendCapabilities {
            backend_name: "qemu-kvm-vm".into(),
            namespaces: ControlEnforcement::Unsupported,
            cgroups_v2: ControlEnforcement::Unsupported,
            seccomp: ControlEnforcement::Unsupported,
            landlock: ControlEnforcement::Unsupported,
            netns_egress_proxy: ControlEnforcement::Unsupported,
            rootless: ControlEnforcement::Unsupported,
            pidfd: ControlEnforcement::Unsupported,
            supports_freeze: false,
        })
    }

    fn create_domain(
        &self,
        domain_id: DomainId,
        spec: &DomainSpec,
        generation: ObjectGeneration,
    ) -> QuartzResult<ObservedDomainState> {
        let caps = self.probe_capabilities()?;
        if !spec.allow_degraded && caps.namespaces == ControlEnforcement::Unsupported {
            return Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                "VM backend requires /dev/kvm and qemu-system-x86_64 or cloud-hypervisor",
            ));
        }
        let mut map = self.domains.lock().unwrap();
        if map.contains_key(&domain_id) {
            return Err(QuartzError::new(
                ErrorClass::ObjectConflict,
                "domain already exists",
            ));
        }
        map.insert(
            domain_id,
            VmDomainRecord {
                spec: spec.clone(),
                generation,
                active_executions: Vec::new(),
                frozen: false,
            },
        );
        Ok(ObservedDomainState {
            domain_id,
            generation,
            exists: true,
            running: false,
            frozen: false,
            active_pids: 0,
            effective_controls: caps,
            residuals: Vec::new(),
        })
    }

    fn prepare_domain(&self, domain_id: DomainId) -> QuartzResult<CanaryReport> {
        // No guest is ever booted, so no control can be attested. Fail closed.
        Ok(CanaryReport {
            canary_version: "vm-v1".into(),
            domain_id,
            host_path_denied: false,
            network_loopback_denied: false,
            privilege_escalation_denied: false,
            readonly_mount_write_denied: false,
            passed: false,
            details:
                "VM backend has no guest attestation implementation; refusing to report isolation"
                    .into(),
        })
    }

    fn start_execution(&self, domain_id: DomainId, exec_spec: &ExecutionSpec) -> QuartzResult<()> {
        let mut map = self.domains.lock().unwrap();
        let rec = map
            .get_mut(&domain_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "VM domain not found"))?;
        if rec.frozen {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                "VM domain is frozen",
            ));
        }
        if !rec.spec.allow_degraded
            && rec.spec.requested_tier == SecurityTier::Strict
            && !Self::kvm_available()
        {
            return Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                "KVM unavailable",
            ));
        }
        rec.active_executions.push(exec_spec.execution_id);
        Ok(())
    }

    fn inspect_domain(&self, domain_id: DomainId) -> QuartzResult<ObservedDomainState> {
        let map = self.domains.lock().unwrap();
        let rec = map
            .get(&domain_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "VM domain not found"))?;
        Ok(ObservedDomainState {
            domain_id,
            generation: rec.generation,
            exists: true,
            running: !rec.active_executions.is_empty(),
            frozen: rec.frozen,
            active_pids: rec.active_executions.len() as u32,
            effective_controls: self.probe_capabilities()?,
            residuals: Vec::new(),
        })
    }

    fn freeze_domain(&self, domain_id: DomainId) -> QuartzResult<()> {
        let mut map = self.domains.lock().unwrap();
        let rec = map
            .get_mut(&domain_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "VM domain not found"))?;
        rec.frozen = true;
        Ok(())
    }

    fn resume_domain(&self, domain_id: DomainId) -> QuartzResult<()> {
        let mut map = self.domains.lock().unwrap();
        let rec = map
            .get_mut(&domain_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "VM domain not found"))?;
        rec.frozen = false;
        Ok(())
    }

    fn terminate_execution(
        &self,
        domain_id: DomainId,
        execution_id: ExecutionId,
    ) -> QuartzResult<()> {
        let mut map = self.domains.lock().unwrap();
        let rec = map
            .get_mut(&domain_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "VM domain not found"))?;
        rec.active_executions.retain(|e| *e != execution_id);
        Ok(())
    }

    fn destroy_domain(&self, domain_id: DomainId) -> QuartzResult<Vec<String>> {
        let mut map = self.domains.lock().unwrap();
        map.remove(&domain_id);
        Ok(Vec::new())
    }

    fn collect_metrics(&self, domain_id: DomainId) -> QuartzResult<ResourceMetrics> {
        let map = self.domains.lock().unwrap();
        let rec = map
            .get(&domain_id)
            .ok_or_else(|| QuartzError::new(ErrorClass::ObjectNotFound, "VM domain not found"))?;
        Ok(ResourceMetrics {
            domain_id,
            sampled_at: Utc::now(),
            cpu_usage_us: 0,
            memory_current_bytes: 0,
            pids_current: rec.active_executions.len() as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quartz_backend::NetworkMode;
    use quartz_resource::ResourceBudget;
    use quartz_types::PrincipalId;

    #[test]
    fn vm_backend_honestly_reports_capabilities_and_fails_closed_when_absent() {
        let backend = VmDomainBackend::new();
        let caps = backend.probe_capabilities().unwrap();
        assert_eq!(caps.backend_name, "qemu-kvm-vm");
        if !VmDomainBackend::kvm_available() || !VmDomainBackend::qemu_available() {
            assert_eq!(caps.namespaces, ControlEnforcement::Unsupported);
            let res = backend.create_domain(
                DomainId::new(),
                &DomainSpec {
                    owner: PrincipalId::new(),
                    label: "vm-test".into(),
                    requested_tier: SecurityTier::Strict,
                    allow_degraded: false,
                    budget: ResourceBudget::default(),
                    network_mode: NetworkMode::DefaultDeny,
                    writable_workspaces: Vec::new(),
                },
                ObjectGeneration::INITIAL,
            );
            assert!(res.is_err());
        }
    }
}
