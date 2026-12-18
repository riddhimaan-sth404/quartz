//! `quartzd`: T0 unprivileged orchestrator (§7.3, §8.4, INV-02).
//!
//! Coordinates authenticated requests, T1 authorization, Domain lifecycle,
//! T2 signed-bundle execution, and durable SQLite WAL audit persistence.

use std::collections::HashMap;

pub mod monitor;

use quartz_api::{ApiRequest, ApiResponse, PlatformOperation};
use quartz_audit::{AuditChain, EventAuthority, PlatformEventKind};
use quartz_backend::DomainBackend;
use quartz_domain::{DomainManager, DomainRecord, ReconciliationOutcome};
use quartz_identity::{AuthenticationContext, Principal};
use quartz_policy::{CapabilityOp, PolicyService};
use quartz_privileged_helpers::{
    T2Operation, T2PrivilegedHelper, WireT1SignedBundleRequest, WireT2Operation, WireT2PolicyBundle,
    WireT2Response,
};
use quartz_store::PlatformStore;
use quartz_types::{
    CorrelationId, DomainId, ErrorClass, QuartzError, QuartzResult, PrincipalId, PrivilegeTier, StateClass,
};

/// Hard ceiling for client-supplied Domain budgets. Requesting zero must never
/// mean "no limit", and a local caller must not be able to exhaust the host.
const MAX_DOMAIN_MEMORY_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_DOMAIN_CPU_MILLICORES: u32 = 4_000;
const MAX_DOMAIN_PIDS: u32 = 1_024;
const MAX_DOMAIN_STORAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_DOMAIN_WALL_CLOCK_SECS: u64 = 86_400;

fn validate_domain_budget(budget: &quartz_resource::ResourceBudget) -> QuartzResult<()> {
    let check = |ok: bool, what: &str| -> QuartzResult<()> {
        if ok {
            Ok(())
        } else {
            Err(QuartzError::new(
                ErrorClass::InvalidInput,
                format!("invalid Domain budget: {what}"),
            ))
        }
    };
    check(
        budget.memory_bytes > 0 && budget.memory_bytes <= MAX_DOMAIN_MEMORY_BYTES,
        "memory_bytes must be between 1 byte and 8 GiB",
    )?;
    check(
        budget.cpu_millicores > 0 && budget.cpu_millicores <= MAX_DOMAIN_CPU_MILLICORES,
        "cpu_millicores must be between 1 and 4000",
    )?;
    check(
        budget.max_pids > 0 && budget.max_pids <= MAX_DOMAIN_PIDS,
        "max_pids must be between 1 and 1024",
    )?;
    check(
        budget.storage_bytes > 0 && budget.storage_bytes <= MAX_DOMAIN_STORAGE_BYTES,
        "storage_bytes is out of range",
    )?;
    check(
        budget.wall_clock_secs > 0 && budget.wall_clock_secs <= MAX_DOMAIN_WALL_CLOCK_SECS,
        "wall_clock_secs is out of range",
    )?;
    Ok(())
}

/// T0 Orchestrator facade (§7.3).
pub struct QuartzDaemon<B: DomainBackend> {
    backend: B,
    principals: HashMap<PrincipalId, Principal>,
    pub policy: PolicyService,
    t2_helper: T2PrivilegedHelper,
    t2_socket_path: std::path::PathBuf,
    /// Domains that need a bounded recovery pass (written by failed recovery
    /// paths here and by T2's dead-man switch / freeze-lease expiry).
    recovery_dir: std::path::PathBuf,
    pub domains: DomainManager,
    pub audit: AuditChain,
    pub store: PlatformStore,
}

impl<B: DomainBackend> QuartzDaemon<B> {
    pub fn new(backend: B, store: PlatformStore) -> QuartzResult<Self> {
        Self::with_t2_runtime_root(backend, store, "/run/quartz")
    }

    pub fn with_t2_runtime_root(
        backend: B,
        store: PlatformStore,
        runtime_root: impl Into<std::path::PathBuf>,
    ) -> QuartzResult<Self> {
        let policy = load_t1_policy_service();
        let runtime_root = runtime_root.into();
        let recovery_dir = runtime_root.join("recovery-required");
        let t2_helper = T2PrivilegedHelper::with_runtime_root(policy.verifying_key(), runtime_root);
        let loaded_domains = store.load_domains()?;
        let audit = store.load_audit_chain(EventAuthority::PlatformAudit)?;
        let t2_socket_path = std::env::var_os("QUARTZ_T2_SOCKET")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/run/quartz-t2/t2-helper.sock"));

        let mut daemon = Self {
            backend,
            principals: HashMap::new(),
            policy,
            t2_helper,
            t2_socket_path,
            recovery_dir,
            domains: DomainManager::from_records(loaded_domains),
            audit,
            store,
        };
        let mut ids: Vec<_> = daemon.domains.list().iter().map(|record| record.id).collect();
        ids.sort_unstable();
        for id in ids {
            daemon.reconcile_domain(id, CorrelationId::new())?;
        }
        Ok(daemon)
    }

    fn reconcile_domain(
        &mut self,
        id: DomainId,
        correlation: CorrelationId,
    ) -> QuartzResult<(DomainRecord, ReconciliationOutcome)> {
        let audit = &mut self.audit;
        let store = &mut self.store;
        self.domains.reconcile_and_commit(&self.backend, id, |record, outcome| {
            let kind = match outcome {
                ReconciliationOutcome::DomainLostRecorded => PlatformEventKind::DomainLost,
                ReconciliationOutcome::DegradedMarked(_) => PlatformEventKind::DomainDegraded,
                _ => PlatformEventKind::BackendCapabilityChanged,
            };
            let mut updated_audit = audit.clone();
            let event = updated_audit.append(
                kind,
                correlation,
                StateClass::Domain,
                serde_json::json!({
                    "domain_id": record.id,
                    "generation": record.generation.0,
                    "outcome": format!("{outcome:?}"),
                }),
            )?;
            store.commit_domain_and_event(record, &event)?;
            *audit = updated_audit;
            Ok(())
        })
    }

    pub fn register_principal(&mut self, principal: Principal) {
        self.principals.insert(principal.id, principal);
    }

    /// Resolve an existing active human principal bound to a local OS UID, so
    /// one account cannot accumulate multiple platform principals.
    pub fn human_principal_for_uid(&self, uid: u32) -> Option<PrincipalId> {
        self.principals
            .values()
            .find(|p| {
                matches!(p.class, quartz_identity::PrincipalClass::HumanUser)
                    && p.bound_uid == Some(uid)
                    && p.active
            })
            .map(|p| p.id)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Override the T2 helper socket path (used by isolated tests).
    pub fn set_t2_socket_path(&mut self, path: impl Into<std::path::PathBuf>) {
        self.t2_socket_path = path.into();
    }

    pub fn t2_socket_path(&self) -> &std::path::Path {
        &self.t2_socket_path
    }

    /// Execute a typed, authenticated platform API request (§8.4).
    pub fn handle_request(&mut self, req: ApiRequest) -> QuartzResult<ApiResponse> {
        // Validate envelope (schema version, deadline, OS-backed live peer identity).
        req.validate_envelope()?;

        // Authenticate principal against OS peer credentials (INV-03).
        let principal = self.principals.get(&req.principal_id).ok_or_else(|| {
            QuartzError::new(ErrorClass::Unauthenticated, "unknown principal")
                .with_correlation(req.correlation_id)
        })?;
        let auth = AuthenticationContext::authenticate(
            principal,
            req.peer.clone(),
            req.execution_id,
        )?;
        self.record_admission(
            PlatformEventKind::PrincipalAuthenticated,
            req.correlation_id,
            serde_json::json!({ "principal_id": auth.principal_id, "request_id": req.request_id }),
        )?;

        let is_agent_like = matches!(
            auth.principal_class,
            quartz_identity::PrincipalClass::Agent | quartz_identity::PrincipalClass::Execution
        );
        if is_agent_like && req.peer.uid == 0 {
            self.record_admission(
                PlatformEventKind::AuthorizationDenied,
                req.correlation_id,
                serde_json::json!({
                    "principal_id": req.principal_id,
                    "request_id": req.request_id,
                    "reason": "agent/execution peer is host root (uid=0)",
                }),
            )?;
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "agent/execution process running as host root (uid=0) is blocked",
            )
            .with_correlation(req.correlation_id));
        }
        if is_agent_like
            && matches!(
                req.operation,
                PlatformOperation::ListEvents { .. }
                    | PlatformOperation::VerifyAudit
                    | PlatformOperation::QueryCommand { .. }
                    | PlatformOperation::ProbeCapabilities
            )
        {
            self.record_admission(
                PlatformEventKind::AuthorizationDenied,
                req.correlation_id,
                serde_json::json!({
                    "principal_id": req.principal_id,
                    "request_id": req.request_id,
                    "reason": "agent/execution principal cannot access host-wide operations",
                }),
            )?;
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "agent/execution principals cannot access host-wide platform operations",
            )
            .with_correlation(req.correlation_id));
        }

        // Admission-time authorization (INV-04).
        if let Some(required_op) = req.operation.required_capability() {
            if let Err(err) = self.authorize_op(&auth, &req, required_op) {
                self.record_admission(
                    PlatformEventKind::AuthorizationDenied,
                    req.correlation_id,
                    serde_json::json!({
                        "principal_id": req.principal_id,
                        "request_id": req.request_id,
                        "op": format!("{required_op:?}"),
                        "reason": err.message,
                    }),
                )?;
                return Err(err);
            }
            self.record_admission(
                PlatformEventKind::AuthorizationGranted,
                req.correlation_id,
                serde_json::json!({
                    "principal_id": auth.principal_id,
                    "request_id": req.request_id,
                    "op": format!("{required_op:?}"),
                    "target_domain": req.operation.target_domain(),
                    "grant_id": req.token.as_ref().map(|token| token.grant_id),
                }),
            )?;
        }

        // A cached response discloses the result of an authorized operation. Check
        // the caller's current grant before reserving a key or returning a receipt.
        let Some(key) = &req.idempotency_key else {
            return self.authorize_and_dispatch(&auth, &req);
        };
        let digest = quartz_core::ContentDigest::of_canonical(&req.operation)?;
        if let Some(receipt) = self.store.reserve_command(
            req.request_id, auth.principal_id, auth.execution_id, key, digest.as_hex(),
        )? {
            if let Some(json) = receipt.response_json {
                return serde_json::from_str::<QuartzResult<ApiResponse>>(&json)
                    .map_err(|e| QuartzError::new(ErrorClass::RecoveryRequired, e.to_string()))?;
            }
            return Ok(ApiResponse::CommandStatus {
                command_id: receipt.command_id, status: receipt.status,
            });
        }
        let result = self.authorize_and_dispatch(&auth, &req);
        let json = serde_json::to_string(&result)
            .map_err(|e| QuartzError::new(ErrorClass::RecoveryRequired, e.to_string()))?;
        self.store.finish_command(req.request_id, result.is_ok(), &json)?;
        result
    }

    fn record_admission(
        &mut self,
        kind: PlatformEventKind,
        correlation: CorrelationId,
        payload: serde_json::Value,
    ) -> QuartzResult<()> {
        let mut next = self.audit.clone();
        let event = next.append(kind, correlation, StateClass::System, payload)?;
        self.store.append_event(&event)?;
        self.audit = next;
        Ok(())
    }

    fn append_event_best_effort(
        &mut self,
        kind: PlatformEventKind,
        correlation: CorrelationId,
        payload: serde_json::Value,
    ) -> Option<String> {
        let mut next = self.audit.clone();
        let event = match next.append(kind, correlation, StateClass::Domain, payload) {
            Ok(evt) => evt,
            Err(e) => return Some(format!("audit: {}", e.message)),
        };
        match self.store.append_event(&event) {
            Ok(()) => {
                self.audit = next;
                None
            }
            Err(e) => Some(format!("audit_store: {}", e.message)),
        }
    }

    fn commit_with_event_best_effort(
        &mut self,
        record: &DomainRecord,
        kind: PlatformEventKind,
        correlation: CorrelationId,
        payload: serde_json::Value,
    ) -> Option<String> {
        let mut next = self.audit.clone();
        let event = match next.append(kind, correlation, StateClass::Domain, payload) {
            Ok(evt) => evt,
            Err(e) => return Some(format!("audit: {}", e.message)),
        };
        match self.store.commit_domain_and_event(record, &event) {
            Ok(()) => {
                self.audit = next;
                None
            }
            Err(e) => Some(format!("commit: {}", e.message)),
        }
    }

    /// Freeze a Domain, ensure it is quarantined when possible, and durably record
    /// a degraded failure event. Used on every failed restore/rollback path so a
    /// compromised Domain can never be left runnable or falsely reported Ready.
    fn fail_frozen_domain(
        &mut self,
        mut record: DomainRecord,
        correlation_id: CorrelationId,
        action: &str,
        label: Option<&str>,
        error_detail: Option<&str>,
        extra: serde_json::Value,
    ) -> Option<String> {
        // Schedule a bounded recovery pass: the Domain must not stay frozen
        // forever, but it may only be thawed after a passing canary.
        let _ = std::fs::create_dir_all(&self.recovery_dir);
        let _ = std::fs::write(
            self.recovery_dir.join(record.id.to_string()),
            b"recovery-required\n",
        );
        let _ = self.call_t2_socket(
            record.id,
            record.generation,
            WireT2Operation::FreezeDomain { freeze: true },
        );
        let quarantined = if record.actual_state == quartz_domain::DomainState::Quarantined {
            Some(record.clone())
        } else if record
            .actual_state
            .can_transition_to(quartz_domain::DomainState::Quarantined)
        {
            match self.domains.quarantine_domain(&self.backend, record.id) {
                Ok(q) => {
                    record = q.clone();
                    Some(q)
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let mut payload = serde_json::json!({
            "domain_id": record.id,
            "action": action,
            "generation": record.generation.0,
        });
        if let Some(label) = label {
            payload["label"] = serde_json::json!(label);
        }
        if let Some(detail) = error_detail {
            payload["error"] = serde_json::json!(detail);
        }
        if let (Some(fields), Some(obj)) = (extra.as_object(), payload.as_object_mut()) {
            for (k, v) in fields {
                obj.insert(k.clone(), v.clone());
            }
        }
        if let Some(quarantined) = quarantined {
            self.commit_with_event_best_effort(
                &quarantined,
                PlatformEventKind::DomainDegraded,
                correlation_id,
                payload,
            )
        } else {
            self.append_event_best_effort(
                PlatformEventKind::DomainDegraded,
                correlation_id,
                payload,
            )
        }
    }

    fn authorize_and_dispatch(&mut self, auth: &AuthenticationContext, req: &ApiRequest) -> QuartzResult<ApiResponse> {
        // A database lock wait may have consumed the deadline or token lifetime.
        req.validate_envelope()?;
        if req.operation.is_mutating()
            && let Some(required_op) = req.operation.required_capability()
        {
            self.authorize_op(auth, req, required_op)?;
        }
        self.dispatch_operation(req)
    }

    fn authorize_op(
        &self,
        auth: &AuthenticationContext,
        req: &ApiRequest,
        required_op: CapabilityOp,
    ) -> QuartzResult<()> {
        if matches!(
            auth.principal_class,
            quartz_identity::PrincipalClass::Agent | quartz_identity::PrincipalClass::Execution
        ) && req.peer.uid == 0
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "agent/execution process running as host root (uid=0) is blocked",
            )
            .with_correlation(req.correlation_id));
        }
        if matches!(
            auth.principal_class,
            quartz_identity::PrincipalClass::Agent | quartz_identity::PrincipalClass::Execution
        )
            && matches!(
                req.operation,
                PlatformOperation::CreateDomain { .. }
                    | PlatformOperation::DestroyDomain { .. }
                    | PlatformOperation::QuarantineDomain { .. }
                    | PlatformOperation::SnapshotDomain { .. }
                    | PlatformOperation::RestoreDomain { .. }
                    | PlatformOperation::SuspendDomain { .. }
                    | PlatformOperation::ResumeDomain { .. }
                    | PlatformOperation::StartExecution { .. }
            )
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "agent/execution principals cannot perform host-level Domain lifecycle operations",
            )
            .with_correlation(req.correlation_id));
        }
        if let PlatformOperation::CreateDomain { spec } = &req.operation
            && spec.owner != auth.principal_id
            && !spec.owner.as_uuid().is_nil()
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "a Domain creation grant cannot assign ownership to another principal",
            ).with_correlation(req.correlation_id));
        }
        // Capability tokens are not domain-scoped by default, so ownership is
        // checked here as well: one local account must never drive another
        // account's domains.
        if let Some(target) = req.operation.target_domain()
            && let Ok(record) = self.domains.get(target)
            && record.spec.owner != auth.principal_id
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "this domain belongs to another principal",
            )
            .with_correlation(req.correlation_id));
        }
        let token = req.token.as_ref().ok_or_else(|| {
            QuartzError::new(
                ErrorClass::CapabilityMissing,
                format!("operation {required_op:?} requires a capability token"),
            )
            .with_correlation(req.correlation_id)
        })?;

        self.policy.authorize(
            auth,
            token,
            required_op,
            req.operation.target_domain(),
            req.operation.target_generation(),
            false, // A caller flag is not an independently verified approval receipt.
        )
    }

    fn dispatch_operation(&mut self, req: &ApiRequest) -> QuartzResult<ApiResponse> {
        match &req.operation {
            PlatformOperation::ProbeCapabilities => {
                let caps = self.backend.probe_capabilities()?;
                Ok(ApiResponse::Capabilities(caps))
            }
            PlatformOperation::CreateDomain { spec } => {
                validate_domain_budget(&spec.budget)?;
                let mut bound_spec = spec.clone();
                if bound_spec.owner.as_uuid().is_nil() {
                    bound_spec.owner = req.principal_id;
                }
                let record = self.domains.create_and_prepare(&self.backend, bound_spec.clone())?;
                // Compile T1 bundle and invoke T2 privileged helper (never direct T0->T2).
                let caps = self.backend.probe_capabilities()?;
                let bundle = self.policy.compile_policy_bundle(
                    record.id,
                    record.generation,
                    bound_spec.requested_tier,
                    bound_spec.budget.clone(),
                    !matches!(bound_spec.network_mode, quartz_backend::NetworkMode::DefaultDeny),
                    caps.as_control_list(),
                )?;
                if !self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::SetupNamespaces,
                )? {
                    if require_t2_socket() {
                        return Err(QuartzError::new(
                            ErrorClass::ResourceUnavailable,
                            "T2 helper socket unavailable and in-process fallback is disabled",
                        ));
                    }
                    self.t2_helper.execute_typed_op(
                        PrivilegeTier::T1,
                        &bundle,
                        T2Operation::SetupNamespaces {
                            domain_id: record.id,
                        },
                    )?;
                }
                if !self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::SetupCgroup {
                        cpu_quota_us: (bound_spec.budget.cpu_millicores as u64).saturating_mul(100),
                        memory_max_bytes: bound_spec.budget.memory_bytes,
                        pids_max: bound_spec.budget.max_pids,
                    },
                )? {
                    if require_t2_socket() {
                        return Err(QuartzError::new(
                            ErrorClass::ResourceUnavailable,
                            "T2 helper socket unavailable and in-process fallback is disabled",
                        ));
                    }
                    self.t2_helper.execute_typed_op(
                        PrivilegeTier::T1,
                        &bundle,
                        T2Operation::ConfigureCgroup {
                            domain_id: record.id,
                        },
                    )?;
                }
                if !self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::ApplyNetworkPolicy {
                        allow_egress: !matches!(bound_spec.network_mode, quartz_backend::NetworkMode::DefaultDeny),
                        allowed_hosts: Vec::new(),
                    },
                )? {
                    if require_t2_socket() {
                        return Err(QuartzError::new(
                            ErrorClass::ResourceUnavailable,
                            "T2 helper socket unavailable and in-process fallback is disabled",
                        ));
                    }
                    self.t2_helper.execute_typed_op(
                        PrivilegeTier::T1,
                        &bundle,
                        T2Operation::ApplyNetworkPolicy {
                            domain_id: record.id,
                        },
                    )?;
                }

                let evt = self.audit.append(
                    PlatformEventKind::DomainReady,
                    req.correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "generation": record.generation.0,
                        "tier": format!("{:?}", bound_spec.requested_tier),
                    }),
                )?;
                self.store.commit_domain_and_event(&record, &evt)?;
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::StartExecution {
                domain_id,
                expected_generation,
                exec_spec,
            } => {
                let record = self.domains.start_execution(
                    &self.backend,
                    *domain_id,
                    *expected_generation,
                    exec_spec,
                )?;
                let evt = self.audit.append(
                    PlatformEventKind::DomainActivated,
                    req.correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "execution_id": exec_spec.execution_id,
                        "generation": record.generation.0,
                    }),
                )?;
                self.store.commit_domain_and_event(&record, &evt)?;
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::InspectDomain { domain_id } => {
                let observed = self.backend.inspect_domain(*domain_id)?;
                Ok(ApiResponse::DomainObserved(observed))
            }
            PlatformOperation::SuspendDomain {
                domain_id,
                expected_generation,
            } => {
                let record = self.domains.suspend_domain(
                    &self.backend,
                    *domain_id,
                    *expected_generation,
                )?;
                let evt = self.audit.append(
                    PlatformEventKind::DomainSuspended,
                    req.correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "generation": record.generation.0,
                    }),
                )?;
                self.store.commit_domain_and_event(&record, &evt)?;
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::ResumeDomain {
                domain_id,
                expected_generation,
            } => {
                let record = self.domains.resume_domain(
                    &self.backend,
                    *domain_id,
                    *expected_generation,
                )?;
                let evt = self.audit.append(
                    PlatformEventKind::DomainActivated,
                    req.correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "generation": record.generation.0,
                    }),
                )?;
                self.store.commit_domain_and_event(&record, &evt)?;
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::DestroyDomain {
                domain_id,
                expected_generation,
            } => {
                let record = self.domains.destroy_domain(
                    &self.backend,
                    *domain_id,
                    *expected_generation,
                )?;
                let t2_ok = self
                    .call_t2_socket(
                        record.id,
                        record.generation,
                        WireT2Operation::TeardownDomain,
                    )
                    .unwrap_or(false);
                if !t2_ok {
                    if require_t2_socket() {
                        return Err(QuartzError::new(
                            ErrorClass::ResourceUnavailable,
                            "T2 helper socket unavailable; Domain teardown cannot be confirmed",
                        )
                        .with_object(record.id.to_string()));
                    }
                    if let Ok(caps) = self.backend.probe_capabilities()
                        && let Ok(bundle) = self.policy.compile_policy_bundle(
                            record.id,
                            record.generation,
                            record.spec.requested_tier,
                            record.spec.budget.clone(),
                            false,
                            caps.as_control_list(),
                        )
                    {
                        self.t2_helper.execute_typed_op(
                            PrivilegeTier::T1,
                            &bundle,
                            T2Operation::TeardownDomain {
                                domain_id: record.id,
                            },
                        )?;
                    }
                }
                let evt = self.audit.append(
                    PlatformEventKind::DomainDestroyed,
                    req.correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "residuals": record.residuals,
                    }),
                )?;
                self.store.commit_domain_and_event(&record, &evt)?;
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::ReconcileDomain { domain_id } => {
                let (record, outcome) = self.reconcile_domain(*domain_id, req.correlation_id)?;
                Ok(ApiResponse::Reconciled {
                    domain: record,
                    outcome,
                })
            }
            PlatformOperation::CollectMetrics { domain_id } => {
                let metrics = self.backend.collect_metrics(*domain_id)?;
                Ok(ApiResponse::Metrics(metrics))
            }
            PlatformOperation::QuarantineDomain { domain_id } => {
                let record = self.domains.quarantine_domain(&self.backend, *domain_id)?;
                // Persist quarantine before issuing root-backed containment so a
                // failed T2 call can never leave the Domain looking runnable.
                if let Some(audit_err) = self.commit_with_event_best_effort(
                    &record,
                    PlatformEventKind::DomainSuspended,
                    req.correlation_id,
                    serde_json::json!({
                        "domain_id": record.id,
                        "action": "quarantine",
                        "generation": record.generation.0,
                    }),
                ) {
                    let degraded = self.fail_frozen_domain(
                        record,
                        req.correlation_id,
                        "quarantine_commit_failed",
                        None,
                        Some(&audit_err),
                        serde_json::json!({}),
                    );
                    let suffix = degraded
                        .map(|a| format!("; {a}"))
                        .unwrap_or_default();
                    return Err(QuartzError::new(
                        ErrorClass::RecoveryRequired,
                        format!("failed to persist quarantine state{suffix}"),
                    ));
                }
                match self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::FreezeDomain { freeze: true },
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "quarantine_t2_unavailable",
                            None,
                            Some("T2 privileged helper socket unavailable"),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::BackendUnavailable,
                            format!(
                                "T2 privileged helper socket unavailable; cannot freeze quarantined Domain{suffix}"
                            ),
                        ));
                    }
                    Err(e) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "quarantine_freeze_failed",
                            None,
                            Some(&e.message),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::RecoveryRequired,
                            format!(
                                "failed to freeze quarantined Domain via T2: {}{suffix}",
                                e.message
                            ),
                        ));
                    }
                }
                match self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::ApplyNetworkPolicy {
                        allow_egress: false,
                        allowed_hosts: Vec::new(),
                    },
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "quarantine_network_policy_unavailable",
                            None,
                            Some("T2 privileged helper socket unavailable"),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::BackendUnavailable,
                            format!(
                                "T2 privileged helper socket unavailable; cannot deny egress for quarantined Domain{suffix}"
                            ),
                        ));
                    }
                    Err(e) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "quarantine_network_policy_failed",
                            None,
                            Some(&e.message),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::RecoveryRequired,
                            format!(
                                "failed to deny egress for quarantined Domain via T2: {}{suffix}",
                                e.message
                            ),
                        ));
                    }
                }
                let _ = self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::SnapshotDomain {
                        label: "quarantine-pre".into(),
                    },
                );
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::SnapshotDomain { domain_id, label } => {
                let record = self.domains.get(*domain_id)?.clone();
                let executed = self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::SnapshotDomain {
                        label: label.clone(),
                    },
                )?;
                if !executed {
                    return Err(QuartzError::new(
                        ErrorClass::BackendUnavailable,
                        "T2 privileged helper socket unavailable; snapshot not persisted on disk",
                    ));
                }
                let evt = self.audit.append(
                    PlatformEventKind::DomainReady,
                    req.correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "action": "snapshot",
                        "label": label,
                        "generation": record.generation.0,
                    }),
                )?;
                self.store.commit_domain_and_event(&record, &evt)?;
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::RestoreDomain { domain_id, label } => {
                let mut record = self.domains.get(*domain_id)?.clone();
                // Freeze/quarantine and durably record the isolation state before asking
                // T2 to replace Domain state. T2 keeps the cgroup frozen after a
                // verified restore; thawing is gated on a passing canary below.
                if record.actual_state != quartz_domain::DomainState::Quarantined {
                    record = match self.domains.quarantine_domain(&self.backend, *domain_id) {
                        Ok(quarantined) => quarantined,
                        Err(e) => {
                            let _ = self.append_event_best_effort(
                                PlatformEventKind::DomainDegraded,
                                req.correlation_id,
                                serde_json::json!({
                                    "domain_id": record.id,
                                    "action": "restore_quarantine_failed",
                                    "error": e.message,
                                    "generation": record.generation.0,
                                }),
                            );
                            return Err(e);
                        }
                    };
                    if let Some(audit_err) = self.commit_with_event_best_effort(
                        &record,
                        PlatformEventKind::DomainSuspended,
                        req.correlation_id,
                        serde_json::json!({
                            "domain_id": record.id,
                            "action": "restore_quarantine",
                            "label": label,
                            "generation": record.generation.0,
                        }),
                    ) {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "restore_quarantine_commit_failed",
                            Some(label),
                            Some(&audit_err),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::RecoveryRequired,
                            format!(
                                "failed to persist quarantine before restore{suffix}"
                            ),
                        ));
                    }
                }
                // Explicitly freeze via T2 before snapshot validation so an invalid
                // label or failed restore can never leave the Domain runnable.
                match self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::FreezeDomain { freeze: true },
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "restore_t2_unavailable",
                            Some(label),
                            Some("T2 privileged helper socket unavailable"),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::BackendUnavailable,
                            format!(
                                "T2 privileged helper socket unavailable; cannot freeze Domain before restore{suffix}"
                            ),
                        ));
                    }
                    Err(e) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "restore_freeze_failed",
                            Some(label),
                            Some(&e.message),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::RecoveryRequired,
                            format!(
                                "failed to freeze Domain via T2 before restore: {}{suffix}",
                                e.message
                            ),
                        ));
                    }
                }
                let executed = match self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::RestoreDomain {
                        label: label.clone(),
                    },
                ) {
                    Ok(executed) => executed,
                    Err(e) => {
                        let _ = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "restore_failed",
                            Some(label),
                            Some(&e.message),
                            serde_json::json!({}),
                        );
                        return Err(e);
                    }
                };
                if !executed {
                    let degraded = self.fail_frozen_domain(
                        record,
                        req.correlation_id,
                        "restore_t2_unavailable",
                        Some(label),
                        Some("T2 privileged helper socket unavailable"),
                        serde_json::json!({}),
                    );
                    let suffix = degraded
                        .map(|a| format!("; {a}"))
                        .unwrap_or_default();
                    return Err(QuartzError::new(
                        ErrorClass::BackendUnavailable,
                        format!(
                            "T2 privileged helper socket unavailable; cannot verify on-disk restore{suffix}"
                        ),
                    ));
                }
                record = match self.domains.complete_restore(&self.backend, *domain_id) {
                    Ok(restored) => restored,
                    Err(err) => {
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "restore_canary_failed",
                            Some(label),
                            Some(&err.message),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::RecoveryRequired,
                            format!(
                                "restored domain failed re-attestation; domain remains quarantined and frozen: {}{suffix}",
                                err.message
                            ),
                        ));
                    }
                };
                if record.actual_state != quartz_domain::DomainState::Ready {
                    let degraded = self.fail_frozen_domain(
                        record,
                        req.correlation_id,
                        "restore_canary_failed",
                        Some(label),
                        Some("restored domain re-attestation failed"),
                        serde_json::json!({ "healthy": false }),
                    );
                    let suffix = degraded
                        .map(|a| format!("; {a}"))
                        .unwrap_or_default();
                    return Err(QuartzError::new(
                        ErrorClass::RecoveryRequired,
                        format!(
                            "restored domain failed re-attestation; domain remains quarantined and frozen{suffix}"
                        ),
                    ));
                }
                let allow_egress = !matches!(
                    record.spec.network_mode,
                    quartz_backend::NetworkMode::DefaultDeny
                );
                match self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::ApplyNetworkPolicy {
                        allow_egress,
                        allowed_hosts: Vec::new(),
                    },
                ) {
                    Ok(true) => {}
                    other => {
                        let detail = match other {
                            Ok(false) => "T2 privileged helper socket unavailable".to_string(),
                            Err(e) => e.message,
                            Ok(true) => unreachable!(),
                        };
                        let degraded = self.fail_frozen_domain(
                            record,
                            req.correlation_id,
                            "restore_network_policy_failed",
                            Some(label),
                            Some(&detail),
                            serde_json::json!({}),
                        );
                        let suffix = degraded
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        return Err(QuartzError::new(
                            ErrorClass::RecoveryRequired,
                            format!(
                                "failed to reapply network policy after restore; domain remains quarantined and frozen{suffix}: {detail}"
                            ),
                        ));
                    }
                }
                let unfrozen = matches!(
                    self.call_t2_socket(
                        record.id,
                        record.generation,
                        WireT2Operation::FreezeDomain { freeze: false },
                    ),
                    Ok(true)
                );
                if !unfrozen {
                    let degraded = self.fail_frozen_domain(
                        record,
                        req.correlation_id,
                        "restore_unfreeze_failed",
                        Some(label),
                        Some("T2 thaw failed or socket unavailable"),
                        serde_json::json!({}),
                    );
                    let suffix = degraded
                        .map(|a| format!("; {a}"))
                        .unwrap_or_default();
                    return Err(QuartzError::new(
                        ErrorClass::RecoveryRequired,
                        format!(
                            "restored domain could not be thawed safely; domain remains quarantined and frozen{suffix}"
                        ),
                    ));
                }
                if let Err(e) = self.backend.resume_domain(*domain_id) {
                    let degraded = self.fail_frozen_domain(
                        record,
                        req.correlation_id,
                        "restore_resume_failed",
                        Some(label),
                        Some(&e.message),
                        serde_json::json!({}),
                    );
                    let suffix = degraded
                        .map(|a| format!("; {a}"))
                        .unwrap_or_default();
                    return Err(QuartzError::new(
                        ErrorClass::RecoveryRequired,
                        format!(
                            "restored domain failed to resume safely; domain remains quarantined and frozen: {}{suffix}",
                            e.message
                        ),
                    ));
                }
                if let Some(audit_err) = self.commit_with_event_best_effort(
                    &record,
                    PlatformEventKind::DomainReady,
                    req.correlation_id,
                    serde_json::json!({
                        "domain_id": record.id,
                        "action": "restore",
                        "label": label,
                        "generation": record.generation.0,
                    }),
                ) {
                    let degraded = self.fail_frozen_domain(
                        record,
                        req.correlation_id,
                        "restore_commit_failed",
                        Some(label),
                        Some(&audit_err),
                        serde_json::json!({}),
                    );
                    let suffix = degraded
                        .map(|a| format!("; {a}"))
                        .unwrap_or_default();
                    return Err(QuartzError::new(
                        ErrorClass::RecoveryRequired,
                        format!(
                            "restored domain state could not be durably committed; domain remains quarantined and frozen{suffix}"
                        ),
                    ));
                }
                Ok(ApiResponse::Domain(record))
            }
            PlatformOperation::ListDomains => {
                // Baseline Domains are provisioned for the platform's own principal at
                // startup. A list request from an arbitrary local account must not be
                // able to trigger root-backed provisioning as a side effect.
                let list = self.domains.list().into_iter().filter(|d| d.spec.owner == req.principal_id).cloned().collect();
                Ok(ApiResponse::Domains(list))
            }
            PlatformOperation::ListEvents { limit } => {
                let records = self.audit.records();
                let start = records.len().saturating_sub(*limit);
                Ok(ApiResponse::Events(records[start..].to_vec()))
            }
            PlatformOperation::VerifyAudit => {
                self.audit.verify_chain()?;
                Ok(ApiResponse::AuditStatus {
                    events: self.audit.len(),
                    head_hash: self.audit.head_hash().to_string(),
                    verified: true,
                })
            }
            PlatformOperation::QueryCommand { idempotency_key } => {
                let rec = self
                    .store
                    .find_command_by_idempotency(req.principal_id, req.execution_id, idempotency_key)?
                    .ok_or_else(|| {
                        QuartzError::new(ErrorClass::ObjectNotFound, "command not found")
                    })?;
                Ok(ApiResponse::CommandStatus {
                    command_id: rec.command_id,
                    status: rec.status,
                })
            }
        }
    }

    /// Dynamically auto-provision baseline isolated domains for a principal
    /// if none exist yet, so users and sessions never have to create them manually.
    pub fn ensure_default_domains_for(&mut self, owner: PrincipalId, correlation_id: CorrelationId) {
        if self.domains.list().iter().any(|d| d.spec.owner == owner) {
            return;
        }
        let defaults = [
            ("workspace-dev", quartz_backend::NetworkMode::EgressProxyAllowList(Vec::new())),
            ("browser-isolated", quartz_backend::NetworkMode::DefaultDeny),
            ("agent-sandbox", quartz_backend::NetworkMode::DefaultDeny),
        ];
        for (label, network_mode) in defaults {
            let spec = quartz_backend::DomainSpec {
                owner,
                label: label.into(),
                requested_tier: quartz_types::SecurityTier::Standard,
                allow_degraded: true,
                budget: quartz_resource::ResourceBudget::default(),
                network_mode: network_mode.clone(),
                writable_workspaces: Vec::new(),
            };
            if let Ok(record) = self.domains.create_and_prepare(&self.backend, spec) {
                let _ = self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::SetupNamespaces,
                );
                let _ = self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::SetupCgroup {
                        cpu_quota_us: (record.spec.budget.cpu_millicores as u64).saturating_mul(100),
                        memory_max_bytes: record.spec.budget.memory_bytes,
                        pids_max: record.spec.budget.max_pids,
                    },
                );
                let _ = self.call_t2_socket(
                    record.id,
                    record.generation,
                    WireT2Operation::ApplyNetworkPolicy {
                        allow_egress: !matches!(network_mode, quartz_backend::NetworkMode::DefaultDeny),
                        allowed_hosts: Vec::new(),
                    },
                );
                if let Ok(evt) = self.audit.append(
                    PlatformEventKind::DomainReady,
                    correlation_id,
                    StateClass::Domain,
                    serde_json::json!({
                        "domain_id": record.id,
                        "action": "auto_provision",
                        "label": label,
                        "generation": record.generation.0,
                    }),
                ) {
                    let _ = self.store.commit_domain_and_event(&record, &evt);
                }
            }
        }
    }

    /// Background watchdog: verifies active/ready domains and auto-quarantines + restores
    /// any domain that fails its runtime canary check without disturbing other domains.
    /// Containment and snapshot rollback are root-backed via T2, and a Domain is only
    /// thawed/resumed/committed Ready after a verified restore and passing canary.
    pub fn watchdog_sweep(&mut self, correlation_id: CorrelationId) -> usize {
        use quartz_domain::DomainState;
        let targets: Vec<DomainId> = self
            .domains
            .list()
            .into_iter()
            .filter(|d| matches!(d.actual_state, DomainState::Active | DomainState::Ready))
            .map(|d| d.id)
            .collect();
        let mut recovered = 0usize;
        for id in targets {
            let failed_canary = self
                .backend
                .prepare_domain(id)
                .map(|canary| !canary.passed)
                .unwrap_or(true);
            if !failed_canary {
                continue;
            }
            let Ok(initial) = self.domains.get(id).cloned() else {
                continue;
            };
            match self.call_t2_socket(
                id,
                initial.generation,
                WireT2Operation::FreezeDomain { freeze: true },
            ) {
                Ok(true) => {}
                other => {
                    let detail = match other {
                        Ok(false) => "T2 privileged helper socket unavailable".to_string(),
                        Err(e) => e.message,
                        Ok(true) => unreachable!(),
                    };
                    let _ = self.fail_frozen_domain(
                        initial,
                        correlation_id,
                        "watchdog_freeze_failed",
                        None,
                        Some(&detail),
                        serde_json::json!({}),
                    );
                    continue;
                }
            }
            let quarantined = match self.domains.quarantine_domain(&self.backend, id) {
                Ok(q) => q,
                Err(e) => {
                    let _ = self.fail_frozen_domain(
                        initial,
                        correlation_id,
                        "watchdog_quarantine_failed",
                        None,
                        Some(&e.message),
                        serde_json::json!({}),
                    );
                    continue;
                }
            };
            if let Some(audit_err) = self.commit_with_event_best_effort(
                &quarantined,
                PlatformEventKind::DomainSuspended,
                correlation_id,
                serde_json::json!({
                    "domain_id": quarantined.id,
                    "action": "watchdog_quarantine",
                    "generation": quarantined.generation.0,
                }),
            ) {
                let _ = self.fail_frozen_domain(
                    quarantined,
                    correlation_id,
                    "watchdog_quarantine_commit_failed",
                    None,
                    Some(&audit_err),
                    serde_json::json!({}),
                );
                continue;
            }
            match self.call_t2_socket(
                id,
                quarantined.generation,
                WireT2Operation::RollbackDomain {
                    label: "clean".into(),
                },
            ) {
                Ok(true) => {}
                other => {
                    let detail = match other {
                        Ok(false) => "T2 privileged helper socket unavailable".to_string(),
                        Err(e) => e.message,
                        Ok(true) => unreachable!(),
                    };
                    let _ = self.fail_frozen_domain(
                        quarantined,
                        correlation_id,
                        "watchdog_rollback_failed",
                        Some("clean"),
                        Some(&detail),
                        serde_json::json!({}),
                    );
                    continue;
                }
            }
            let restored = match self.domains.complete_restore(&self.backend, id) {
                Ok(restored) if restored.actual_state == DomainState::Ready => restored,
                Ok(restored) => {
                    let _ = self.fail_frozen_domain(
                        restored,
                        correlation_id,
                        "watchdog_canary_failed",
                        Some("clean"),
                        Some("restored domain re-attestation failed"),
                        serde_json::json!({ "healthy": false }),
                    );
                    continue;
                }
                Err(e) => {
                    let _ = self.fail_frozen_domain(
                        quarantined,
                        correlation_id,
                        "watchdog_canary_failed",
                        Some("clean"),
                        Some(&e.message),
                        serde_json::json!({}),
                    );
                    continue;
                }
            };
            let allow_egress = !matches!(
                restored.spec.network_mode,
                quartz_backend::NetworkMode::DefaultDeny
            );
            match self.call_t2_socket(
                restored.id,
                restored.generation,
                WireT2Operation::ApplyNetworkPolicy {
                    allow_egress,
                    allowed_hosts: Vec::new(),
                },
            ) {
                Ok(true) => {}
                other => {
                    let detail = match other {
                        Ok(false) => "T2 privileged helper socket unavailable".to_string(),
                        Err(e) => e.message,
                        Ok(true) => unreachable!(),
                    };
                    let _ = self.fail_frozen_domain(
                        restored,
                        correlation_id,
                        "watchdog_network_policy_failed",
                        Some("clean"),
                        Some(&detail),
                        serde_json::json!({}),
                    );
                    continue;
                }
            }
            match self.call_t2_socket(
                restored.id,
                restored.generation,
                WireT2Operation::FreezeDomain { freeze: false },
            ) {
                Ok(true) => {}
                other => {
                    let detail = match other {
                        Ok(false) => "T2 privileged helper socket unavailable".to_string(),
                        Err(e) => e.message,
                        Ok(true) => unreachable!(),
                    };
                    let _ = self.fail_frozen_domain(
                        restored,
                        correlation_id,
                        "watchdog_unfreeze_failed",
                        Some("clean"),
                        Some(&detail),
                        serde_json::json!({}),
                    );
                    continue;
                }
            }
            if let Err(e) = self.backend.resume_domain(id) {
                let _ = self.fail_frozen_domain(
                    restored,
                    correlation_id,
                    "watchdog_resume_failed",
                    Some("clean"),
                    Some(&e.message),
                    serde_json::json!({}),
                );
                continue;
            }
            if let Some(audit_err) = self.commit_with_event_best_effort(
                &restored,
                PlatformEventKind::DomainReady,
                correlation_id,
                serde_json::json!({
                    "domain_id": restored.id,
                    "action": "auto_quarantine_restore",
                    "generation": restored.generation.0,
                }),
            ) {
                let _ = self.fail_frozen_domain(
                    restored,
                    correlation_id,
                    "watchdog_commit_failed",
                    Some("clean"),
                    Some(&audit_err),
                    serde_json::json!({}),
                );
                continue;
            }
            recovered += 1;
        }
        recovered
    }

    /// Fail-safe recovery for Domains left frozen by T2's dead-man switch, an
    /// expired freeze lease, or a failed restore. A Domain is thawed and
    /// resumed only when its (still frozen) cgroup passes the canary; otherwise
    /// it stays quarantined instead of being silently resumed.
    pub fn recovery_sweep(&mut self, correlation_id: CorrelationId) -> usize {
        use quartz_domain::DomainState;
        let mut candidates: std::collections::BTreeSet<DomainId> = std::collections::BTreeSet::new();
        for dir in [
            self.recovery_dir.clone(),
            std::path::PathBuf::from("/run/quartz-t2/recovery-required"),
        ] {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if let Some(id) = entry
                        .file_name()
                        .to_str()
                        .and_then(|name| DomainId::parse(name).ok())
                    {
                        candidates.insert(id);
                    }
                }
            }
        }
        let mut recovered = 0usize;
        for id in candidates {
            let Ok(existing) = self.domains.get(id).cloned() else {
                let _ = std::fs::remove_file(self.recovery_dir.join(id.to_string()));
                continue;
            };
            if matches!(
                existing.actual_state,
                DomainState::Suspended | DomainState::Destroyed | DomainState::Terminating
            ) {
                continue;
            }
            let frozen = domain_cgroup_frozen(id);
            if !frozen
                && !matches!(
                    existing.actual_state,
                    DomainState::Quarantined | DomainState::Degraded
                )
            {
                // Nothing to recover: the marker is stale.
                let _ = std::fs::remove_file(self.recovery_dir.join(id.to_string()));
                continue;
            }
            // Re-attest while frozen. A populated cgroup fails the canary, so a
            // compromised task is never resumed by this path.
            let restored = match self.domains.complete_restore(&self.backend, id) {
                Ok(record) if record.actual_state == DomainState::Ready => record,
                _ => continue,
            };
            let allow_egress = !matches!(
                restored.spec.network_mode,
                quartz_backend::NetworkMode::DefaultDeny
            );
            if !matches!(
                self.call_t2_socket(
                    id,
                    restored.generation,
                    WireT2Operation::ApplyNetworkPolicy {
                        allow_egress,
                        allowed_hosts: Vec::new(),
                    },
                ),
                Ok(true)
            ) {
                continue;
            }
            if !matches!(
                self.call_t2_socket(
                    id,
                    restored.generation,
                    WireT2Operation::FreezeDomain { freeze: false },
                ),
                Ok(true)
            ) {
                let _ = self.fail_frozen_domain(
                    restored,
                    correlation_id,
                    "recovery_thaw_failed",
                    None,
                    None,
                    serde_json::json!({}),
                );
                continue;
            }
            if let Err(e) = self.backend.resume_domain(id) {
                let _ = self.call_t2_socket(
                    id,
                    restored.generation,
                    WireT2Operation::FreezeDomain { freeze: true },
                );
                let _ = self.fail_frozen_domain(
                    restored,
                    correlation_id,
                    "recovery_resume_failed",
                    None,
                    Some(&e.message),
                    serde_json::json!({}),
                );
                continue;
            }
            if let Some(err) = self.commit_with_event_best_effort(
                &restored,
                PlatformEventKind::DomainReady,
                correlation_id,
                serde_json::json!({
                    "domain_id": restored.id,
                    "action": "recovery_sweep",
                    "generation": restored.generation.0,
                }),
            ) {
                let _ = self.call_t2_socket(
                    id,
                    restored.generation,
                    WireT2Operation::FreezeDomain { freeze: true },
                );
                let _ = self.fail_frozen_domain(
                    restored,
                    correlation_id,
                    "recovery_commit_failed",
                    None,
                    Some(&err),
                    serde_json::json!({}),
                );
                continue;
            }
            let _ = std::fs::remove_file(self.recovery_dir.join(id.to_string()));
            recovered += 1;
        }
        recovered
    }

    /// Handle an active-monitor agent violation (root escalation, cgroup escape, or
    /// unreadable tracked process) with root-backed T2 containment, quarantine, and
    /// fail-closed clean-snapshot rollback.
    ///
    /// Ordering: freeze + exact process kills + cgroup kill happen first via T2; the
    /// Domain is then quarantined and restored from the `clean` snapshot with T2 tree
    /// verification. Any T2 containment or rollback failure leaves the Domain
    /// `Quarantined` and frozen; the Domain returns to `Ready` only after verified
    /// restore and a passing canary.
    pub fn handle_agent_violation(
        &mut self,
        violation: &monitor::AgentViolation,
        correlation_id: CorrelationId,
    ) -> QuartzResult<DomainRecord> {
        self.handle_agent_violations(std::slice::from_ref(violation), correlation_id)
    }

    /// Handle all monitor violations for one compromised Domain as a single atomic
    /// containment + rollback transaction. Every flagged process identity is killed
    /// via T2 before the Domain cgroup is drained and restored, so one rogue process
    /// can never remain runnable while an earlier violation triggers rollback.
    pub fn handle_agent_violations(
        &mut self,
        violations: &[monitor::AgentViolation],
        correlation_id: CorrelationId,
    ) -> QuartzResult<DomainRecord> {
        let Some(primary) = violations.first() else {
            return Err(QuartzError::new(
                ErrorClass::InvalidInput,
                "no agent violation supplied",
            ));
        };
        let domain_id = primary.domain_id();
        if violations.iter().any(|v| v.domain_id() != domain_id) {
            return Err(QuartzError::new(
                ErrorClass::InvalidInput,
                "a violation batch must target exactly one Domain",
            ));
        }
        let generation = self
            .domains
            .get(domain_id)
            .map(|r| r.generation)
            .unwrap_or(quartz_types::ObjectGeneration::INITIAL);

        let mut containment_failures: Vec<String> = Vec::new();
        let violation_summary: Vec<serde_json::Value> = violations
            .iter()
            .map(|v| {
                serde_json::json!({
                    "kind": v.kind_str(),
                    "pid": v.pid(),
                    "starttime_ticks": v.starttime_ticks(),
                })
            })
            .collect();

        // 1. Root-backed immediate containment via T2 happens before any audit or
        // state-store operation, so a failing database cannot delay containment.
        match self.call_t2_socket(
            domain_id,
            generation,
            WireT2Operation::FreezeDomain { freeze: true },
        ) {
            Ok(true) => {}
            Ok(false) => containment_failures.push("t2_socket_unavailable_freeze".to_string()),
            Err(e) => containment_failures.push(format!("freeze: {}", e.message)),
        }
        for v in violations {
            match self.call_t2_socket(
                domain_id,
                generation,
                WireT2Operation::KillProcess {
                    pid: v.pid(),
                    starttime_ticks: v.starttime_ticks(),
                },
            ) {
                Ok(true) => {}
                Ok(false) => {
                    containment_failures.push("t2_socket_unavailable_kill_pid".to_string())
                }
                Err(e) => containment_failures.push(format!("kill_pid: {}", e.message)),
            }
        }
        match self.call_t2_socket(domain_id, generation, WireT2Operation::KillDomain) {
            Ok(true) => {}
            Ok(false) => containment_failures.push("t2_socket_unavailable_kill_domain".to_string()),
            Err(e) => containment_failures.push(format!("kill_domain: {}", e.message)),
        }
        // Best-effort unprivileged verified kills; never the sole containment mechanism.
        #[cfg(target_os = "linux")]
        for v in violations {
            let _ = monitor::kill_rogue_agent_verified(v.pid(), v.starttime_ticks());
        }

        // 2. Audit detection. A failure here is recorded but must not rescue the
        // compromised processes.
        if let Err(e) = self.record_admission(
            PlatformEventKind::AuthorizationDenied,
            correlation_id,
            serde_json::json!({
                "violation": primary.kind_str(),
                "pid": primary.pid(),
                "starttime_ticks": primary.starttime_ticks(),
                "domain_id": domain_id,
                "violations": violation_summary,
            }),
        ) {
            containment_failures.push(format!("audit_detection: {}", e.message));
        }

        // 3. Quarantine the Domain state and persist it durably.
        let existing = match self.domains.get(domain_id) {
            Ok(record) => record.clone(),
            Err(e) => {
                let audit_err = self.append_event_best_effort(
                    PlatformEventKind::DomainDegraded,
                    correlation_id,
                    serde_json::json!({
                        "domain_id": domain_id,
                        "action": "agent_violation_unknown_domain",
                        "violation": primary.kind_str(),
                        "pid": primary.pid(),
                        "failures": containment_failures,
                    }),
                );
                let suffix = audit_err
                    .map(|a| format!(" (and {a})"))
                    .unwrap_or_default();
                return Err(QuartzError::new(
                    ErrorClass::RecoveryRequired,
                    format!(
                        "agent violation targeted an unknown Domain: {}{}",
                        e.message, suffix
                    ),
                )
                .with_object(domain_id.to_string())
                .with_correlation(correlation_id));
            }
        };
        let mut record = if existing.actual_state != quartz_domain::DomainState::Quarantined {
            if existing
                .actual_state
                .can_transition_to(quartz_domain::DomainState::Quarantined)
            {
                match self.domains.quarantine_domain(&self.backend, domain_id) {
                    Ok(quarantined) => {
                        if let Some(audit_err) = self.commit_with_event_best_effort(
                            &quarantined,
                            PlatformEventKind::DomainSuspended,
                            correlation_id,
                            serde_json::json!({
                                "domain_id": quarantined.id,
                                "action": "agent_violation_quarantine",
                                "violation": primary.kind_str(),
                                "pid": primary.pid(),
                                "pids": violations.iter().map(|v| v.pid()).collect::<Vec<_>>(),
                                "generation": quarantined.generation.0,
                            }),
                        ) {
                            containment_failures
                                .push(format!("quarantine_commit: {audit_err}"));
                        }
                        quarantined
                    }
                    Err(e) => {
                        containment_failures.push(format!("quarantine_state: {}", e.message));
                        existing
                    }
                }
            } else {
                containment_failures.push(format!(
                    "cannot quarantine from {:?}",
                    existing.actual_state
                ));
                existing
            }
        } else {
            existing
        };

        // Ensure the cgroup stays frozen while state is being restored.
        match self.call_t2_socket(
            domain_id,
            record.generation,
            WireT2Operation::FreezeDomain { freeze: true },
        ) {
            Ok(true) => {}
            Ok(false) => containment_failures.push("t2_socket_unavailable_refreeze".to_string()),
            Err(e) => containment_failures.push(format!("refreeze: {}", e.message)),
        }

        // Fail closed if any containment step failed: never roll forward into a
        // resumed Domain while a compromised process may still be alive.
        if !containment_failures.is_empty() {
            let audit_err = self.fail_frozen_domain(
                record,
                correlation_id,
                "agent_violation_containment_failed",
                None,
                None,
                serde_json::json!({
                    "violation": primary.kind_str(),
                    "pid": primary.pid(),
                    "pids": violations.iter().map(|v| v.pid()).collect::<Vec<_>>(),
                    "failures": containment_failures,
                }),
            );
            let suffix = audit_err
                .map(|a| format!("; {a}"))
                .unwrap_or_default();
            return Err(QuartzError::new(
                ErrorClass::RecoveryRequired,
                format!("T2 containment failed; domain remains quarantined and frozen{suffix}"),
            )
            .with_object(domain_id.to_string())
            .with_correlation(correlation_id));
        }

        // 4. Restore and verify the clean snapshot atomically via T2. Rollback keeps
        // the cgroup frozen until the daemon re-attests the restored Domain.
        let rollback_result = self.call_t2_socket(
            domain_id,
            record.generation,
            WireT2Operation::RollbackDomain {
                label: "clean".into(),
            },
        );
        let rollback_ok = match rollback_result {
            Ok(true) => true,
            Ok(false) => {
                containment_failures.push("t2_socket_unavailable_rollback".to_string());
                false
            }
            Err(e) => {
                containment_failures.push(format!("rollback: {}", e.message));
                false
            }
        };
        if !rollback_ok {
            // Fail closed: leave quarantined and frozen; never resume the compromised Domain.
            let audit_err = self.fail_frozen_domain(
                record,
                correlation_id,
                "agent_violation_rollback_failed",
                None,
                None,
                serde_json::json!({
                    "violation": primary.kind_str(),
                    "pid": primary.pid(),
                    "pids": violations.iter().map(|v| v.pid()).collect::<Vec<_>>(),
                    "failures": containment_failures,
                }),
            );
            let suffix = audit_err
                .map(|a| format!("; {a}"))
                .unwrap_or_default();
            return Err(QuartzError::new(
                ErrorClass::RecoveryRequired,
                format!(
                    "T2 clean snapshot rollback failed; domain remains quarantined and frozen{suffix}"
                ),
            )
            .with_object(domain_id.to_string())
            .with_correlation(correlation_id));
        }

        // 5. Re-attest the restored Domain (canary) while still frozen, then thaw
        // only if healthy. The canary refuses to pass if any task remains in the
        // frozen Domain cgroup.
        record = match self.domains.complete_restore(&self.backend, domain_id) {
            Ok(restored) => restored,
            Err(err) => {
                let audit_err = self.fail_frozen_domain(
                    record,
                    correlation_id,
                    "agent_violation_rollback",
                    Some("clean"),
                    Some(&err.message),
                    serde_json::json!({
                        "violation": primary.kind_str(),
                        "pid": primary.pid(),
                        "pids": violations.iter().map(|v| v.pid()).collect::<Vec<_>>(),
                        "healthy": false,
                    }),
                );
                let suffix = audit_err
                    .map(|a| format!("; {a}"))
                    .unwrap_or_default();
                return Err(QuartzError::new(
                    ErrorClass::RecoveryRequired,
                    format!(
                        "restored domain failed re-attestation; domain remains quarantined and frozen: {}{}",
                        err.message, suffix
                    ),
                )
                .with_object(domain_id.to_string())
                .with_correlation(correlation_id));
            }
        };
        let allow_egress = !matches!(
            record.spec.network_mode,
            quartz_backend::NetworkMode::DefaultDeny
        );
        match self.call_t2_socket(
            record.id,
            record.generation,
            WireT2Operation::ApplyNetworkPolicy {
                allow_egress,
                allowed_hosts: Vec::new(),
            },
        ) {
            Ok(true) => {}
            Ok(false) => containment_failures
                .push("network_policy: t2_socket_unavailable".to_string()),
            Err(e) => containment_failures.push(format!("network_policy: {}", e.message)),
        }
        let mut healthy = record.actual_state == quartz_domain::DomainState::Ready
            && containment_failures.is_empty();
        if healthy {
            // Only a passing canary allows the Domain cgroup to be thawed. The T2
            // helper owns the cgroup, so the daemon cannot bypass this decision.
            match self.call_t2_socket(
                record.id,
                record.generation,
                WireT2Operation::FreezeDomain { freeze: false },
            ) {
                Ok(true) => {
                    if let Err(e) = self.backend.resume_domain(domain_id) {
                        containment_failures.push(format!("resume: {}", e.message));
                        healthy = false;
                    }
                }
                Ok(false) => {
                    containment_failures.push("t2_socket_unavailable_unfreeze".to_string());
                    healthy = false;
                }
                Err(e) => {
                    containment_failures.push(format!("unfreeze: {}", e.message));
                    healthy = false;
                }
            }
        }
        if healthy {
            match self.commit_with_event_best_effort(
                &record,
                PlatformEventKind::DomainReady,
                correlation_id,
                serde_json::json!({
                    "domain_id": record.id,
                    "action": "agent_violation_rollback",
                    "violation": primary.kind_str(),
                    "pid": primary.pid(),
                    "pids": violations.iter().map(|v| v.pid()).collect::<Vec<_>>(),
                    "label": "clean",
                    "healthy": true,
                    "failures": containment_failures,
                    "generation": record.generation.0,
                }),
            ) {
                None => return Ok(record),
                Some(err) => {
                    containment_failures.push(format!("commit_ready: {err}"));
                }
            }
        }

        // Failed re-attestation, policy reapply, unfreeze, resume, or durable commit:
        // stay quarantined and frozen.
        let audit_err = self.fail_frozen_domain(
            record,
            correlation_id,
            "agent_violation_rollback",
            Some("clean"),
            None,
            serde_json::json!({
                "violation": primary.kind_str(),
                "pid": primary.pid(),
                "pids": violations.iter().map(|v| v.pid()).collect::<Vec<_>>(),
                "healthy": false,
                "failures": containment_failures,
            }),
        );
        let suffix = audit_err
            .map(|a| format!("; {a}"))
            .unwrap_or_default();
        Err(QuartzError::new(
            ErrorClass::RecoveryRequired,
            format!("restored domain failed re-attestation; domain remains quarantined and frozen{suffix}"),
        )
        .with_object(domain_id.to_string())
        .with_correlation(correlation_id))
    }

    /// Backwards-compatible wrapper used by callers that do not inspect the result.
    pub fn record_agent_violation(
        &mut self,
        violation: &monitor::AgentViolation,
        correlation_id: CorrelationId,
    ) {
        let _ = self.handle_agent_violation(violation, correlation_id);
    }

    fn call_t2_socket(
        &self,
        domain_id: DomainId,
        generation: quartz_types::ObjectGeneration,
        operation: WireT2Operation,
    ) -> QuartzResult<bool> {
        #[cfg(target_os = "linux")]
        {
            use std::io::{Read, Write};
            use std::net::Shutdown;
            use std::os::unix::net::UnixStream;
            let sock = self.t2_socket_path.as_path();
            if !sock.exists() {
                return Ok(false);
            }
            let bundle = WireT2PolicyBundle {
                api_version: quartz_types::ApiVersion::CURRENT,
                domain_id,
                generation,
                operation,
                nonce: quartz_types::CommandId::new().to_string(),
                expires_unix_secs: chrono::Utc::now().timestamp() + 60,
            };
            let canonical = serde_json::to_vec(&bundle).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("serialize T2 bundle: {e}"))
            })?;
            let signature_hex = sign_with_t1_socket(&canonical)?.unwrap_or_else(|| self.policy.sign_raw_hex(&canonical));
            let req_bytes = serde_json::to_vec(&WireT1SignedBundleRequest {
                bundle,
                signature_hex,
            })
            .map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("serialize T2 request: {e}"))
            })?;
            let mut stream = UnixStream::connect(sock).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("connect T2 socket: {e}"))
            })?;
            // Never block the daemon (and its global mutex) indefinitely on a
            // slow or wedged privileged helper.
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            stream.write_all(&req_bytes).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("write T2 socket: {e}"))
            })?;
            let _ = stream.shutdown(Shutdown::Write);
            let mut resp_raw = String::new();
            stream.read_to_string(&mut resp_raw).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("read T2 socket: {e}"))
            })?;
            let resp: WireT2Response = serde_json::from_str(&resp_raw).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("parse T2 response: {e}"))
            })?;
            if resp.ok {
                Ok(true)
            } else {
                let err = resp
                    .detail
                    .or(resp.error)
                    .unwrap_or_else(|| "T2 operation failed".to_string());
                Err(QuartzError::new(ErrorClass::ResourceUnavailable, err))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (domain_id, generation, operation);
            Ok(false)
        }
    }
}

fn sign_with_t1_socket(payload: &[u8]) -> QuartzResult<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        let sock = std::path::Path::new("/run/quartz-t1/policy.sock");
        if !sock.exists() {
            return Ok(None);
        }
        let mut hex_str = String::with_capacity(payload.len() * 2);
        for b in payload {
            use std::fmt::Write as _;
            let _ = write!(hex_str, "{b:02x}");
        }
        let req = serde_json::json!({
            "op": "sign_payload",
            "payload_hex": hex_str,
        });
        let mut stream = UnixStream::connect(sock).map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("connect T1 socket: {e}"))
        })?;
        writeln!(stream, "{req}").map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("write T1 socket: {e}"))
        })?;
        let _ = stream.flush();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("read T1 socket: {e}"))
        })?;
        let resp: serde_json::Value = serde_json::from_str(&line).map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("parse T1 response: {e}"))
        })?;
        if resp.get("ok").and_then(|v| v.as_bool()) == Some(true)
            && let Some(sig) = resp.get("signature_hex").and_then(|v| v.as_str())
        {
            return Ok(Some(sig.to_string()));
        }
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("T1 signing failed");
        Err(QuartzError::new(ErrorClass::Unauthorized, err))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = payload;
        Ok(None)
    }
}

fn require_t2_socket() -> bool {
    matches!(
        std::env::var("QUARTZ_REQUIRE_T2_SOCKET").as_deref(),
        Ok("1" | "true" | "yes")
    )
}

/// Whether the Domain's cgroup is currently frozen. The daemon can read this
/// even though T2 owns the control file.
fn domain_cgroup_frozen(id: DomainId) -> bool {
    let root = std::env::var_os("QUARTZ_CGROUP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice"));
    std::fs::read_to_string(root.join(format!("domain-{id}")).join("cgroup.freeze"))
        .map(|value| value.trim() == "1")
        .unwrap_or(false)
}

fn load_t1_policy_service() -> PolicyService {
    if !matches!(
        std::env::var("QUARTZ_ALLOW_DEV_T1_KEY").as_deref(),
        Ok("1" | "true" | "yes")
    ) {
        return PolicyService::new_software();
    }
    let mut candidates = Vec::new();
    if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        candidates.push(std::path::PathBuf::from(cred_dir).join("t1-signing-key"));
    }
    candidates.push(std::path::PathBuf::from("/var/lib/quartz-t1/signing.key"));
    for path in candidates {
        if let Ok(hex_str) = std::fs::read_to_string(&path) {
            let s = hex_str.trim();
            if s.len() == 64 {
                let mut arr = [0u8; 32];
                let mut valid = true;
                for (i, slot) in arr.iter_mut().enumerate() {
                    if let Ok(b) = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16) {
                        *slot = b;
                    } else {
                        valid = false;
                        break;
                    }
                }
                if valid {
                    return PolicyService::from_signing_key_bytes(&arr);
                }
            }
        }
    }
    PolicyService::new_software()
}

/// Classify a local IPC peer from its kernel `/proc/{pid}/cgroup` membership (§5.1, INV-03):
/// processes inside `domain-<uuid>` are `PrincipalClass::Agent` scoped to that Domain;
/// host-session processes outside any Domain cgroup are `PrincipalClass::HumanUser`.
pub fn classify_peer_cgroup_content(
    cgroup_text: &str,
) -> (quartz_identity::PrincipalClass, Option<DomainId>) {
    for line in cgroup_text.lines() {
        for seg in line.split('/') {
            let trimmed = seg.trim();
            if let Some(rest) = trimmed.strip_prefix("domain-")
                && let Ok(dom_id) = DomainId::parse(rest)
            {
                return (quartz_identity::PrincipalClass::Agent, Some(dom_id));
            }
        }
    }
    (quartz_identity::PrincipalClass::HumanUser, None)
}

pub fn classify_peer_from_proc(
    pid: u32,
) -> (quartz_identity::PrincipalClass, Option<DomainId>) {
    let path = format!("/proc/{pid}/cgroup");
    match std::fs::read_to_string(path) {
        Ok(text) => classify_peer_cgroup_content(&text),
        // Fail closed: unreadable /proc metadata must never be treated as a human user.
        Err(_) => (quartz_identity::PrincipalClass::Agent, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use quartz_backend::{DomainSpec, FakeDomainBackend, NetworkMode};
    use quartz_identity::{PeerCredentials, PrincipalClass};
    use quartz_policy::CapabilityToken;
    use quartz_resource::ResourceBudget;
    use quartz_types::{ApiVersion, CommandId, SecurityTier};

    fn peer(uid: u32) -> PeerCredentials {
        PeerCredentials {
            uid,
            gid: uid,
            pid: 4242,
            live_pidfd_verified: true,
            peer_alive: true,
        }
    }

    fn principal(uid: u32) -> Principal {
        Principal {
            id: PrincipalId::new(),
            class: PrincipalClass::HumanUser,
            privilege_tier: PrivilegeTier::T0,
            label: format!("unix-uid-{uid}"),
            active: true,
            created_at: Utc::now(),
            bound_uid: Some(uid),
            bound_agent: None,
        }
    }

    fn inspect_request(
        principal: &Principal,
        uid: u32,
        token: CapabilityToken,
        domain_id: DomainId,
    ) -> ApiRequest {
        ApiRequest {
            schema_version: ApiVersion::CURRENT,
            request_id: CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: peer(uid),
            principal_id: principal.id,
            execution_id: None,
            token: Some(token),
            operation: PlatformOperation::InspectDomain { domain_id },
            deadline: None,
            human_approved: false,
        }
    }

    #[test]
    fn a_principal_cannot_operate_another_principals_domain() {
        let backend = FakeDomainBackend::new_full_enforced();
        let store = PlatformStore::open_in_memory().unwrap();
        let mut daemon = QuartzDaemon::new(backend, store).unwrap();
        let alice = principal(1000);
        let bob = principal(1001);
        daemon.register_principal(alice.clone());
        daemon.register_principal(bob.clone());

        let spec = DomainSpec {
            owner: alice.id,
            label: "alice-domain".into(),
            requested_tier: SecurityTier::Standard,
            allow_degraded: true,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::DefaultDeny,
            writable_workspaces: Vec::new(),
        };
        let record = daemon.domains.create_and_prepare(&daemon.backend, spec).unwrap();
        let ops = |op| [op].into_iter().collect();

        let alice_token = daemon
            .policy
            .mint_root_token(alice.id, ops(CapabilityOp::DomainInspect), chrono::Duration::minutes(5), None)
            .unwrap();
        assert!(daemon.handle_request(inspect_request(&alice, 1000, alice_token, record.id)).is_ok());

        let bob_token = daemon
            .policy
            .mint_root_token(bob.id, ops(CapabilityOp::DomainInspect), chrono::Duration::minutes(5), None)
            .unwrap();
        let err = daemon
            .handle_request(inspect_request(&bob, 1001, bob_token, record.id))
            .unwrap_err();
        assert_eq!(err.class, ErrorClass::Unauthorized);
    }

    #[test]
    fn classifies_domain_cgroup_peer_as_agent_and_blocks_host_ops() {
        let dom_id = DomainId::new();
        let cg = format!("0::/quartz.slice/domain-{}\n", dom_id.as_uuid());
        let (cls, scoped) = classify_peer_cgroup_content(&cg);
        assert_eq!(cls, PrincipalClass::Agent);
        assert_eq!(scoped, Some(dom_id));

        let (host_cls, host_scoped) = classify_peer_cgroup_content("0::/user.slice/user-1000.slice\n");
        assert_eq!(host_cls, PrincipalClass::HumanUser);
        assert_eq!(host_scoped, None);

        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!("quartz-agent-cls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = PlatformStore::open(dir.join("platform.db")).unwrap();
        let mut daemon = QuartzDaemon::with_t2_runtime_root(
            FakeDomainBackend::new_full_enforced(),
            store,
            dir.join("run"),
        )
        .unwrap();

        let agent_p = Principal {
            id: PrincipalId::new(),
            class: PrincipalClass::Agent,
            privilege_tier: PrivilegeTier::T0,
            label: "domain-agent".into(),
            active: true,
            created_at: Utc::now(),
            bound_uid: Some(1000),
            bound_agent: None,
        };
        daemon.register_principal(agent_p.clone());
        let tok = daemon
            .policy
            .mint_root_token(
                agent_p.id,
                [CapabilityOp::DomainCreate].into_iter().collect(),
                chrono::Duration::seconds(60),
                None,
            )
            .unwrap();
        let err = daemon
            .handle_request(ApiRequest {
                schema_version: ApiVersion::CURRENT,
                request_id: CommandId::new(),
                correlation_id: CorrelationId::new(),
                idempotency_key: None,
                peer: peer(1000),
                principal_id: agent_p.id,
                execution_id: None,
                token: Some(tok),
                operation: PlatformOperation::CreateDomain {
                    spec: DomainSpec {
                        owner: agent_p.id,
                        label: "escape".into(),
                        requested_tier: SecurityTier::Standard,
                        allow_degraded: true,
                        budget: ResourceBudget::default(),
                        network_mode: NetworkMode::DefaultDeny,
                        writable_workspaces: Vec::new(),
                    },
                },
                deadline: None,
                human_approved: false,
            })
            .unwrap_err();
        assert_eq!(err.class, ErrorClass::Unauthorized);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn start_fake_t2(
        socket_path: std::path::PathBuf,
        fail_on: Option<&'static str>,
    ) -> (
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let listener = UnixListener::bind(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let ops = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let ops_thread = Arc::clone(&ops);
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        if stream.read_to_end(&mut buf).is_err() {
                            continue;
                        }
                        let Ok(req) =
                            serde_json::from_slice::<WireT1SignedBundleRequest>(&buf)
                        else {
                            continue;
                        };
                        let op = format!("{:?}", req.bundle.operation);
                        ops_thread.lock().unwrap().push(op.clone());
                        let ok = !fail_on.is_some_and(|f| op.starts_with(f));
                        let resp = WireT2Response {
                            ok,
                            error: if ok {
                                None
                            } else {
                                Some("injected_failure".into())
                            },
                            detail: Some(op),
                        };
                        if let Ok(mut json) = serde_json::to_vec(&resp) {
                            json.push(b'\n');
                            let _ = stream.write_all(&json);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (ops, stop, handle)
    }

    fn test_daemon_with_socket(
        dir: &std::path::Path,
    ) -> (QuartzDaemon<FakeDomainBackend>, DomainRecord, FakeDomainBackend) {
        let backend = FakeDomainBackend::new_full_enforced();
        let store = PlatformStore::open(dir.join("platform.db")).unwrap();
        let mut daemon =
            QuartzDaemon::with_t2_runtime_root(backend.clone(), store, dir.join("run")).unwrap();
        let sock = dir.join("t2.sock");
        daemon.set_t2_socket_path(&sock);
        let spec = DomainSpec {
            owner: PrincipalId::new(),
            label: "compromised-domain".into(),
            requested_tier: SecurityTier::Standard,
            allow_degraded: false,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::DefaultDeny,
            writable_workspaces: Vec::new(),
        };
        let record = daemon
            .domains
            .create_and_prepare(&daemon.backend, spec)
            .unwrap();
        (daemon, record, backend)
    }

    #[test]
    fn violation_rollback_is_t2_ordered_and_ends_ready() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-daemon-violation-ok-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), None);
        let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
        let v = monitor::AgentViolation::RootEscalation {
            pid: 4242,
            starttime_ticks: 77,
            domain_id: record.id,
            uid: 0,
            euid: 0,
        };
        let result = daemon.handle_agent_violation(&v, CorrelationId::new());
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap();
        let result = result.expect("violation handling should restore cleanly");
        assert_eq!(result.actual_state, quartz_domain::DomainState::Ready);
        let recorded = ops.lock().unwrap().clone();
        assert!(recorded[0].starts_with("FreezeDomain { freeze: true }"));
        assert!(recorded.iter().any(|o| o.starts_with("KillProcess")));
        assert!(recorded.iter().any(|o| o == "KillDomain"));
        assert!(recorded.iter().any(|o| o.starts_with("RollbackDomain")));
        assert_eq!(
            recorded.last().map(String::as_str),
            Some("FreezeDomain { freeze: false }"),
            "thaw must be the final containment step: {recorded:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn violation_containment_failure_keeps_domain_quarantined_and_frozen() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-daemon-violation-killfail-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), Some("KillProcess"));
        let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
        let v = monitor::AgentViolation::RootEscalation {
            pid: 4242,
            starttime_ticks: 77,
            domain_id: record.id,
            uid: 0,
            euid: 0,
        };
        let err = daemon
            .handle_agent_violation(&v, CorrelationId::new())
            .unwrap_err();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap();
        assert_eq!(err.class, ErrorClass::RecoveryRequired);
        let after = daemon.domains.get(record.id).unwrap();
        assert_eq!(after.actual_state, quartz_domain::DomainState::Quarantined);
        let recorded = ops.lock().unwrap().clone();
        assert!(!recorded.iter().any(|o| o.starts_with("RollbackDomain")));
        assert!(!recorded
            .iter()
            .any(|o| o == "FreezeDomain { freeze: false }"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn violation_rollback_or_canary_failure_never_unfreezes() {
        for (fail_op, fail_canary) in [
            (Some("RollbackDomain"), false),
            (None, true),
            (Some("ApplyNetworkPolicy"), false),
            (Some("FreezeDomain { freeze: false }"), false),
        ] {
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            let dir = std::env::temp_dir().join(format!(
                "quartz-daemon-violation-rbfail-{}-{}",
                std::process::id(),
                DomainId::new()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), fail_op);
            let (mut daemon, record, backend) = test_daemon_with_socket(&dir);
            backend.set_canary_failure(fail_canary);
            let v = monitor::AgentViolation::CgroupEscape {
                pid: 4242,
                starttime_ticks: 77,
                domain_id: record.id,
            };
            let res = daemon.handle_agent_violation(&v, CorrelationId::new());
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.join().unwrap();
            assert!(res.is_err());
            let after = daemon.domains.get(record.id).unwrap();
            assert_eq!(
                after.actual_state,
                quartz_domain::DomainState::Quarantined,
                "failed rollback/canary must leave Domain quarantined"
            );
            let recorded = ops.lock().unwrap().clone();
            if fail_op == Some("FreezeDomain { freeze: false }") {
                assert_eq!(
                    recorded.last().map(String::as_str),
                    Some("FreezeDomain { freeze: true }"),
                    "failed thaw attempt must be followed by refreeze: {recorded:?}"
                );
            } else {
                assert!(
                    !recorded
                        .iter()
                        .any(|o| o == "FreezeDomain { freeze: false }"),
                    "compromised Domain must stay frozen: {recorded:?}"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn restore_domain_failure_keeps_quarantined_and_frozen() {
        for (fail_op, label) in [
            (Some("RestoreDomain"), "clean"),
            (Some("FreezeDomain { freeze: true }"), "clean"),
            (Some("ApplyNetworkPolicy"), "clean"),
            (Some("FreezeDomain { freeze: false }"), "clean"),
        ] {
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            let dir = std::env::temp_dir().join(format!(
                "quartz-daemon-restore-fail-{}-{}",
                std::process::id(),
                DomainId::new()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), fail_op);
            let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
            let owner = record.spec.owner;
            daemon.register_principal(quartz_identity::Principal {
                id: owner,
                class: PrincipalClass::HumanUser,
                privilege_tier: PrivilegeTier::T0,
                label: "owner".into(),
                active: true,
                created_at: chrono::Utc::now(),
                bound_uid: Some(1000),
                bound_agent: None,
            });
            let token = daemon
                .policy
                .mint_root_token(
                    owner,
                    [CapabilityOp::DomainResume].into_iter().collect(),
                    chrono::Duration::minutes(5),
                    Some(record.id),
                )
                .unwrap();
            let res = daemon.handle_request(ApiRequest {
                schema_version: quartz_types::ApiVersion::CURRENT,
                request_id: quartz_types::CommandId::new(),
                correlation_id: CorrelationId::new(),
                idempotency_key: None,
                peer: PeerCredentials {
                    uid: 1000,
                    gid: 1000,
                    pid: 1234,
                    live_pidfd_verified: true,
                    peer_alive: true,
                },
                principal_id: owner,
                execution_id: None,
                token: Some(token),
                operation: PlatformOperation::RestoreDomain {
                    domain_id: record.id,
                    label: label.into(),
                },
                deadline: None,
                human_approved: false,
            });
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.join().unwrap();
            assert!(res.is_err(), "restore failure must surface as an error");
            let after = daemon.domains.get(record.id).unwrap();
            assert_eq!(
                after.actual_state,
                quartz_domain::DomainState::Quarantined,
                "failed restore must persist quarantine"
            );
            let recorded = ops.lock().unwrap().clone();
            if fail_op == Some("FreezeDomain { freeze: false }") {
                assert_eq!(
                    recorded.last().map(String::as_str),
                    Some("FreezeDomain { freeze: true }"),
                    "failed thaw attempt must be followed by refreeze: {recorded:?}"
                );
            } else {
                assert!(
                    !recorded
                        .iter()
                        .any(|o| o == "FreezeDomain { freeze: false }"),
                    "failed restore must never thaw the Domain: {recorded:?}"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn restore_request(
        owner: PrincipalId,
        token: quartz_policy::CapabilityToken,
        domain_id: DomainId,
    ) -> ApiRequest {
        ApiRequest {
            schema_version: quartz_types::ApiVersion::CURRENT,
            request_id: quartz_types::CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: PeerCredentials {
                uid: 1000,
                gid: 1000,
                pid: 1234,
                live_pidfd_verified: true,
                peer_alive: true,
            },
            principal_id: owner,
            execution_id: None,
            token: Some(token),
            operation: PlatformOperation::RestoreDomain {
                domain_id,
                label: "clean".into(),
            },
            deadline: None,
            human_approved: false,
        }
    }

    #[test]
    fn restore_domain_and_violation_without_t2_socket_fail_closed() {
        for mode in ["restore", "violation"] {
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            let dir = std::env::temp_dir().join(format!(
                "quartz-daemon-no-t2-{mode}-{}-{}",
                std::process::id(),
                DomainId::new()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
            let res = if mode == "restore" {
                let owner = record.spec.owner;
                daemon.register_principal(quartz_identity::Principal {
                    id: owner,
                    class: PrincipalClass::HumanUser,
                    privilege_tier: PrivilegeTier::T0,
                    label: "owner".into(),
                    active: true,
                    created_at: chrono::Utc::now(),
                    bound_uid: Some(1000),
                    bound_agent: None,
                });
                let token = daemon
                    .policy
                    .mint_root_token(
                        owner,
                        [CapabilityOp::DomainResume].into_iter().collect(),
                        chrono::Duration::minutes(5),
                        Some(record.id),
                    )
                    .unwrap();
                daemon
                    .handle_request(restore_request(owner, token, record.id))
                    .map(|_| ())
            } else {
                let v = monitor::AgentViolation::RootEscalation {
                    pid: 4242,
                    starttime_ticks: 77,
                    domain_id: record.id,
                    uid: 0,
                    euid: 0,
                };
                daemon
                    .handle_agent_violation(&v, CorrelationId::new())
                    .map(|_| ())
            };
            assert!(res.is_err(), "{mode} must fail without T2");
            let after = daemon.domains.get(record.id).unwrap();
            assert_eq!(
                after.actual_state,
                quartz_domain::DomainState::Quarantined,
                "{mode} must leave Domain quarantined"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn quarantine_domain_requires_t2_containment() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-daemon-quarantine-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), Some("ApplyNetworkPolicy"));
        let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
        let owner = record.spec.owner;
        daemon.register_principal(quartz_identity::Principal {
            id: owner,
            class: PrincipalClass::HumanUser,
            privilege_tier: PrivilegeTier::T0,
            label: "owner".into(),
            active: true,
            created_at: chrono::Utc::now(),
            bound_uid: Some(1000),
            bound_agent: None,
        });
        let token = daemon
            .policy
            .mint_root_token(
                owner,
                [CapabilityOp::DomainSuspend].into_iter().collect(),
                chrono::Duration::minutes(5),
                Some(record.id),
            )
            .unwrap();
        let res = daemon.handle_request(ApiRequest {
            schema_version: quartz_types::ApiVersion::CURRENT,
            request_id: quartz_types::CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: PeerCredentials {
                uid: 1000,
                gid: 1000,
                pid: 1234,
                live_pidfd_verified: true,
                peer_alive: true,
            },
            principal_id: owner,
            execution_id: None,
            token: Some(token),
            operation: PlatformOperation::QuarantineDomain {
                domain_id: record.id,
            },
            deadline: None,
            human_approved: false,
        });
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap();
        assert!(res.is_err(), "quarantine must fail if containment policy cannot apply");
        let after = daemon.domains.get(record.id).unwrap();
        assert_eq!(after.actual_state, quartz_domain::DomainState::Quarantined);
        let recorded = ops.lock().unwrap().clone();
        assert!(recorded.iter().any(|o| o.starts_with("FreezeDomain { freeze: true }")));
        assert!(
            !recorded
                .iter()
                .any(|o| o == "FreezeDomain { freeze: false }"),
            "quarantine failure must never thaw: {recorded:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn violation_batch_kills_every_identity_before_rollback_and_thaw() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-daemon-batch-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), None);
        let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
        let violations = vec![
            monitor::AgentViolation::RootEscalation {
                pid: 4242,
                starttime_ticks: 77,
                domain_id: record.id,
                uid: 0,
                euid: 0,
            },
            monitor::AgentViolation::CgroupEscape {
                pid: 4243,
                starttime_ticks: 88,
                domain_id: record.id,
            },
        ];
        let restored = daemon
            .handle_agent_violations(&violations, CorrelationId::new())
            .expect("batch should restore cleanly");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap();
        assert_eq!(restored.actual_state, quartz_domain::DomainState::Ready);
        let recorded = ops.lock().unwrap().clone();
        let first_rollback = recorded
            .iter()
            .position(|o| o.starts_with("RollbackDomain"))
            .expect("rollback recorded");
        let kill_positions: Vec<usize> = recorded
            .iter()
            .enumerate()
            .filter(|(_, o)| o.starts_with("KillProcess"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(kill_positions.len(), 2, "both identities must be killed: {recorded:?}");
        assert!(kill_positions.iter().all(|&i| i < first_rollback));
        let first_thaw = recorded
            .iter()
            .position(|o| o == "FreezeDomain { freeze: false }")
            .expect("thaw recorded");
        assert!(first_rollback < first_thaw);
        assert_eq!(
            recorded.last().map(String::as_str),
            Some("FreezeDomain { freeze: false }")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_sweep_thaws_only_after_a_passing_canary() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-daemon-recovery-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (ops, stop, handle) = start_fake_t2(dir.join("t2.sock"), None);
        let (mut daemon, record, backend) = test_daemon_with_socket(&dir);
        let _ = daemon
            .domains
            .quarantine_domain(&daemon.backend, record.id)
            .unwrap();
        std::fs::create_dir_all(&daemon.recovery_dir).unwrap();
        std::fs::write(
            daemon.recovery_dir.join(record.id.to_string()),
            b"recovery-required\n",
        )
        .unwrap();

        assert_eq!(daemon.recovery_sweep(CorrelationId::new()), 1);
        assert_eq!(
            daemon.domains.get(record.id).unwrap().actual_state,
            quartz_domain::DomainState::Ready
        );
        let recorded = ops.lock().unwrap().clone();
        assert!(recorded.iter().any(|op| op.starts_with("ApplyNetworkPolicy")));
        assert!(recorded.iter().any(|op| op == "FreezeDomain { freeze: false }"));
        assert!(!daemon.recovery_dir.join(record.id.to_string()).exists());

        // A failing canary must never thaw the Domain.
        let _ = daemon
            .domains
            .quarantine_domain(&daemon.backend, record.id)
            .unwrap();
        backend.set_canary_failure(true);
        std::fs::write(
            daemon.recovery_dir.join(record.id.to_string()),
            b"recovery-required\n",
        )
        .unwrap();
        let before = ops.lock().unwrap().len();
        assert_eq!(daemon.recovery_sweep(CorrelationId::new()), 0);
        let after = ops.lock().unwrap().clone();
        assert!(
            !after[before..]
                .iter()
                .any(|op| op == "FreezeDomain { freeze: false }"),
            "failed canary must leave the Domain frozen: {:?}",
            &after[before..]
        );

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}