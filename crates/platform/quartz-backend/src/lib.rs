//! DomainBackend contract, capability probing, in-Domain canary verification,
//! and FakeDomainBackend for contract and failure-injection tests (§9, §35.2, INV-11, INV-22).

pub mod egress;
pub mod egress_proxy;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use quartz_resource::{ResourceBudget, ResourceMetrics};
use quartz_types::{
    ControlEnforcement, DomainId, ErrorClass, ExecutionId, QuartzError, QuartzResult,
    ObjectGeneration, PrincipalId, SecurityTier, WorkspaceId,
};
use serde::{Deserialize, Serialize};

/// Probed OS/backend isolation capabilities (§9.1, §10.1, INV-11, INV-22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub backend_name: String,
    pub namespaces: ControlEnforcement,
    pub cgroups_v2: ControlEnforcement,
    pub seccomp: ControlEnforcement,
    pub landlock: ControlEnforcement,
    pub netns_egress_proxy: ControlEnforcement,
    pub rootless: ControlEnforcement,
    pub pidfd: ControlEnforcement,
    pub supports_freeze: bool,
}

impl BackendCapabilities {
    /// Evaluate whether the probed controls satisfy the requested security tier (§10.1).
    pub fn satisfies_tier(&self, tier: SecurityTier, allow_degraded: bool) -> QuartzResult<()> {
        let required_strict = [
            ("namespaces", self.namespaces),
            ("cgroups_v2", self.cgroups_v2),
            ("seccomp", self.seccomp),
            ("landlock", self.landlock),
            ("netns_egress_proxy", self.netns_egress_proxy),
        ];
        let required_standard = [
            ("namespaces", self.namespaces),
            ("cgroups_v2", self.cgroups_v2),
        ];

        let missing: Vec<&str> = match tier {
            SecurityTier::Strict => required_strict
                .iter()
                .filter(|(_, s)| *s != ControlEnforcement::Enforced)
                .map(|(n, _)| *n)
                .collect(),
            SecurityTier::Standard => required_standard
                .iter()
                .filter(|(_, s)| *s != ControlEnforcement::Enforced)
                .map(|(n, _)| *n)
                .collect(),
            SecurityTier::Degraded => Vec::new(),
        };

        if !missing.is_empty() && !allow_degraded {
            return Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                format!(
                    "requested tier {tier:?} unsatisfied; missing/un-enforced controls: {}",
                    missing.join(", ")
                ),
            ));
        }
        Ok(())
    }

    pub fn as_control_list(&self) -> Vec<(String, ControlEnforcement)> {
        vec![
            ("namespaces".into(), self.namespaces),
            ("cgroups_v2".into(), self.cgroups_v2),
            ("seccomp".into(), self.seccomp),
            ("landlock".into(), self.landlock),
            ("netns_egress_proxy".into(), self.netns_egress_proxy),
            ("rootless".into(), self.rootless),
            ("pidfd".into(), self.pidfd),
        ]
    }
}

/// Network policy for a Domain (§9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMode {
    DefaultDeny,
    EgressProxyAllowList(Vec<String>),
}

/// Desired Domain specification passed to `create_domain` (§9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSpec {
    pub owner: PrincipalId,
    pub label: String,
    pub requested_tier: SecurityTier,
    pub allow_degraded: bool,
    pub budget: ResourceBudget,
    pub network_mode: NetworkMode,
    pub writable_workspaces: Vec<WorkspaceId>,
}

/// Execution specification passed to `start_execution` (§9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSpec {
    pub execution_id: ExecutionId,
    pub command: String,
    pub args: Vec<String>,
}

/// Observed actual state of a Domain from the backend (§9.1, §9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedDomainState {
    pub domain_id: DomainId,
    pub generation: ObjectGeneration,
    pub exists: bool,
    pub running: bool,
    pub frozen: bool,
    pub active_pids: u32,
    pub effective_controls: BackendCapabilities,
    pub residuals: Vec<String>,
}

/// Result of running the versioned in-Domain canary (§9.2, INV-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryReport {
    pub canary_version: String,
    pub domain_id: DomainId,
    pub host_path_denied: bool,
    pub network_loopback_denied: bool,
    pub privilege_escalation_denied: bool,
    pub readonly_mount_write_denied: bool,
    pub passed: bool,
    pub details: String,
}

/// Authoritative backend trait implemented by Linux and fake backends (§9.1).
pub trait DomainBackend: Send + Sync {
    fn probe_capabilities(&self) -> QuartzResult<BackendCapabilities>;
    fn create_domain(
        &self,
        domain_id: DomainId,
        spec: &DomainSpec,
        generation: ObjectGeneration,
    ) -> QuartzResult<ObservedDomainState>;
    fn prepare_domain(&self, domain_id: DomainId) -> QuartzResult<CanaryReport>;
    fn start_execution(
        &self,
        domain_id: DomainId,
        exec_spec: &ExecutionSpec,
    ) -> QuartzResult<()>;
    fn inspect_domain(&self, domain_id: DomainId) -> QuartzResult<ObservedDomainState>;
    fn freeze_domain(&self, domain_id: DomainId) -> QuartzResult<()>;
    fn resume_domain(&self, domain_id: DomainId) -> QuartzResult<()>;
    fn terminate_execution(
        &self,
        domain_id: DomainId,
        execution_id: ExecutionId,
    ) -> QuartzResult<()>;
    fn destroy_domain(&self, domain_id: DomainId) -> QuartzResult<Vec<String>>;
    fn collect_metrics(&self, domain_id: DomainId) -> QuartzResult<ResourceMetrics>;
}

/// Configurable fake backend for contract, canary, and failure-injection tests (§35.2, §35.5).
#[derive(Debug, Clone)]
pub struct FakeDomainBackend {
    caps: Arc<Mutex<BackendCapabilities>>,
    domains: Arc<Mutex<HashMap<DomainId, FakeDomainEntry>>>,
    inject_canary_failure: Arc<Mutex<bool>>,
    inject_teardown_residuals: Arc<Mutex<Vec<String>>>,
}

#[derive(Debug, Clone)]
struct FakeDomainEntry {
    generation: ObjectGeneration,
    running: bool,
    frozen: bool,
    active_pids: u32,
}

impl FakeDomainBackend {
    pub fn new_full_enforced() -> Self {
        Self::with_capabilities(BackendCapabilities {
            backend_name: "fake-linux-backend".into(),
            namespaces: ControlEnforcement::Enforced,
            cgroups_v2: ControlEnforcement::Enforced,
            seccomp: ControlEnforcement::Enforced,
            landlock: ControlEnforcement::Enforced,
            netns_egress_proxy: ControlEnforcement::Enforced,
            rootless: ControlEnforcement::Enforced,
            pidfd: ControlEnforcement::Enforced,
            supports_freeze: true,
        })
    }

    pub fn with_capabilities(caps: BackendCapabilities) -> Self {
        Self {
            caps: Arc::new(Mutex::new(caps)),
            domains: Arc::new(Mutex::new(HashMap::new())),
            inject_canary_failure: Arc::new(Mutex::new(false)),
            inject_teardown_residuals: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn set_canary_failure(&self, fail: bool) {
        *self.inject_canary_failure.lock().unwrap() = fail;
    }

    pub fn set_teardown_residuals(&self, residuals: Vec<String>) {
        *self.inject_teardown_residuals.lock().unwrap() = residuals;
    }

    /// Simulate unexpected domain loss in the underlying OS (§9.4).
    pub fn simulate_domain_lost(&self, domain_id: DomainId) {
        self.domains.lock().unwrap().remove(&domain_id);
    }
}

impl DomainBackend for FakeDomainBackend {
    fn probe_capabilities(&self) -> QuartzResult<BackendCapabilities> {
        Ok(self.caps.lock().unwrap().clone())
    }

    fn create_domain(
        &self,
        domain_id: DomainId,
        spec: &DomainSpec,
        generation: ObjectGeneration,
    ) -> QuartzResult<ObservedDomainState> {
        let caps = self.probe_capabilities()?;
        caps.satisfies_tier(spec.requested_tier, spec.allow_degraded)?;

        let mut domains = self.domains.lock().unwrap();
        domains.insert(
            domain_id,
            FakeDomainEntry {
                generation,
                running: false,
                frozen: false,
                active_pids: 0,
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
        let domains = self.domains.lock().unwrap();
        if !domains.contains_key(&domain_id) {
            return Err(QuartzError::new(
                ErrorClass::ObjectNotFound,
                "domain does not exist in backend",
            )
            .with_object(domain_id.to_string()));
        }
        let fail = *self.inject_canary_failure.lock().unwrap();
        Ok(CanaryReport {
            canary_version: "canary-v0.1".into(),
            domain_id,
            host_path_denied: !fail,
            network_loopback_denied: true,
            privilege_escalation_denied: true,
            readonly_mount_write_denied: true,
            passed: !fail,
            details: if fail {
                "injected canary failure: disallowed host path access succeeded".into()
            } else {
                "all canary isolation checks denied as expected".into()
            },
        })
    }

    fn start_execution(
        &self,
        domain_id: DomainId,
        _exec_spec: &ExecutionSpec,
    ) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found in backend")
        })?;
        entry.running = true;
        entry.active_pids = 1;
        Ok(())
    }

    fn inspect_domain(&self, domain_id: DomainId) -> QuartzResult<ObservedDomainState> {
        let caps = self.probe_capabilities()?;
        let domains = self.domains.lock().unwrap();
        match domains.get(&domain_id) {
            Some(entry) => Ok(ObservedDomainState {
                domain_id,
                generation: entry.generation,
                exists: true,
                running: entry.running,
                frozen: entry.frozen,
                active_pids: entry.active_pids,
                effective_controls: caps,
                residuals: Vec::new(),
            }),
            None => Ok(ObservedDomainState {
                domain_id,
                generation: ObjectGeneration::INITIAL,
                exists: false,
                running: false,
                frozen: false,
                active_pids: 0,
                effective_controls: caps,
                residuals: Vec::new(),
            }),
        }
    }

    fn freeze_domain(&self, domain_id: DomainId) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
        })?;
        entry.frozen = true;
        Ok(())
    }

    fn resume_domain(&self, domain_id: DomainId) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
        })?;
        entry.frozen = false;
        Ok(())
    }

    fn terminate_execution(
        &self,
        domain_id: DomainId,
        _execution_id: ExecutionId,
    ) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        if let Some(entry) = domains.get_mut(&domain_id) {
            entry.running = false;
            entry.active_pids = 0;
        }
        Ok(())
    }

    fn destroy_domain(&self, domain_id: DomainId) -> QuartzResult<Vec<String>> {
        self.domains.lock().unwrap().remove(&domain_id);
        let residuals = self.inject_teardown_residuals.lock().unwrap().clone();
        Ok(residuals)
    }

    fn collect_metrics(&self, domain_id: DomainId) -> QuartzResult<ResourceMetrics> {
        let domains = self.domains.lock().unwrap();
        let entry = domains.get(&domain_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, "domain not found")
        })?;
        Ok(ResourceMetrics {
            domain_id,
            sampled_at: Utc::now(),
            cpu_usage_us: 12_500,
            memory_current_bytes: 16 * 1024 * 1024,
            pids_current: entry.active_pids,
        })
    }
}
