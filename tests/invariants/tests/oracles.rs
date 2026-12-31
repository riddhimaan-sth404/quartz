//! System-wide invariant test oracles (INV-01 through INV-25, §56)
//! and Phase 1 end-to-end integration tests (§43).

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use quartz_api::{ApiRequest, ApiResponse, PlatformOperation};
use quartz_audit::{AuditChain, EventAuthority, PlatformEventKind};
use quartz_backend::{
    BackendCapabilities, DomainBackend, DomainSpec, ExecutionSpec, FakeDomainBackend, NetworkMode,
};
use quartz_core::ContentDigest;
use quartz_domain::{DomainState, ReconciliationOutcome};
use quartz_identity::{PeerCredentials, Principal, PrincipalClass};
use quartz_linux_backend::LinuxDomainBackend;
use quartz_policy::{CapabilityOp, Caveat, PolicyService, check_rule_of_two};
use quartz_privileged_helpers::{T2Operation, T2PrivilegedHelper};
use quartz_resource::ResourceBudget;
use quartz_store::PlatformStore;
use quartz_types::{
    AgentId, ApiVersion, CommandId, ControlEnforcement, CorrelationId, DomainId, ErrorClass,
    ExecutionId, ObjectGeneration, PrincipalId, PrivilegeTier, SecurityTier, StateClass,
    TrustClass,
};
use quartzd::QuartzDaemon;
use rand::rngs::OsRng;

fn make_user_principal(uid: u32) -> Principal {
    Principal {
        id: PrincipalId::new(),
        class: PrincipalClass::HumanUser,
        privilege_tier: PrivilegeTier::T0,
        label: "test-operator".into(),
        active: true,
        created_at: Utc::now(),
        bound_uid: Some(uid),
        bound_agent: None,
    }
}

fn live_peer(uid: u32) -> PeerCredentials {
    PeerCredentials {
        uid,
        gid: uid,
        pid: 4242,
        live_pidfd_verified: true,
        peer_alive: true,
    }
}

fn standard_domain_spec(owner: PrincipalId) -> DomainSpec {
    DomainSpec {
        owner,
        label: "test-domain".into(),
        requested_tier: SecurityTier::Standard,
        allow_degraded: false,
        budget: ResourceBudget::default(),
        network_mode: NetworkMode::DefaultDeny,
        writable_workspaces: vec![],
    }
}

/// INV-02: Orchestration is not authority (direct T0-to-T2 request is denied).
#[test]
fn security_no_daemon_bypass() {
    let policy = PolicyService::new_software();
    let t2 = T2PrivilegedHelper::with_runtime_root(
        policy.verifying_key(),
        std::env::temp_dir().join("quartz-oracle-bypass"),
    );
    let domain_id = DomainId::new();

    let bundle = policy
        .compile_policy_bundle(
            domain_id,
            ObjectGeneration::INITIAL,
            SecurityTier::Standard,
            ResourceBudget::default(),
            false,
            vec![],
        )
        .unwrap();

    // T0 (`quartzd`) attempting to call T2 directly MUST fail.
    let err = t2
        .execute_typed_op(
            PrivilegeTier::T0,
            &bundle,
            T2Operation::SetupNamespaces { domain_id },
        )
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // T1 with valid signed bundle succeeds.
    t2.execute_typed_op(
        PrivilegeTier::T1,
        &bundle,
        T2Operation::SetupNamespaces { domain_id },
    )
    .unwrap();
}

/// INV-03: Authenticated callers (forged/dead peer is rejected).
#[test]
fn ipc_live_peer_identity() {
    let backend = FakeDomainBackend::new_full_enforced();
    let store = PlatformStore::open_in_memory().unwrap();
    let mut daemon = QuartzDaemon::with_t2_runtime_root(
        backend,
        store,
        std::env::temp_dir().join("quartz-oracle-stale"),
    )
    .unwrap();

    let principal = make_user_principal(1000);
    daemon.register_principal(principal.clone());

    let dead_peer = PeerCredentials {
        uid: 1000,
        gid: 1000,
        pid: 4242,
        live_pidfd_verified: false,
        peer_alive: false,
    };

    let req = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: dead_peer,
        principal_id: principal.id,
        execution_id: None,
        token: None,
        operation: PlatformOperation::ProbeCapabilities,
        deadline: None,
        human_approved: false,
    };

    let err = daemon.handle_request(req).unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthenticated);
}

/// INV-04 & INV-05: Per-operation authorization, no ambient authority, and revocation.
#[test]
fn authz_per_operation_and_no_ambient_authority() {
    let backend = FakeDomainBackend::new_full_enforced();
    let store = PlatformStore::open_in_memory().unwrap();
    let mut daemon = QuartzDaemon::with_t2_runtime_root(
        backend,
        store,
        std::env::temp_dir().join("quartz-oracle-stale"),
    )
    .unwrap();

    let principal = make_user_principal(1000);
    daemon.register_principal(principal.clone());

    // No token => CapabilityMissing (INV-05: no ambient authority).
    let req_no_token = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: live_peer(1000),
        principal_id: principal.id,
        execution_id: None,
        token: None,
        operation: PlatformOperation::CreateDomain {
            spec: standard_domain_spec(principal.id),
        },
        deadline: None,
        human_approved: false,
    };
    let err = daemon.handle_request(req_no_token).unwrap_err();
    assert_eq!(err.class, ErrorClass::CapabilityMissing);

    // Mint token, then revoke it; subsequent request MUST fail with CapabilityRevoked.
    let ops = BTreeSet::from([CapabilityOp::DomainCreate]);
    let token = daemon
        .policy
        .mint_root_token(principal.id, ops, Duration::minutes(5), None)
        .unwrap();
    daemon.policy.revoke_grant(token.grant_id);

    let req_revoked = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: live_peer(1000),
        principal_id: principal.id,
        execution_id: None,
        token: Some(token),
        operation: PlatformOperation::CreateDomain {
            spec: standard_domain_spec(principal.id),
        },
        deadline: None,
        human_approved: false,
    };
    let err = daemon.handle_request(req_revoked).unwrap_err();
    assert_eq!(err.class, ErrorClass::CapabilityRevoked);
}

// INV-06: Property-based test proving attenuation NEVER expands permitted operations.
proptest! {
    #[test]
    fn capability_attenuation_property(
        allow_create in any::<bool>(),
        allow_start in any::<bool>(),
        allow_destroy in any::<bool>(),
    ) {
        let policy = PolicyService::new_software();
        let pid = PrincipalId::new();
        let root_ops = BTreeSet::from([CapabilityOp::DomainCreate, CapabilityOp::DomainInspect]);
        let token = policy
            .mint_root_token(pid, root_ops.clone(), Duration::minutes(5), None)
            .unwrap();

        let mut subset = BTreeSet::new();
        if allow_create { subset.insert(CapabilityOp::DomainCreate); }
        if allow_start { subset.insert(CapabilityOp::DomainStart); }
        if allow_destroy { subset.insert(CapabilityOp::DomainDestroy); }

        let attenuated = token.attenuate(Caveat::AllowedOps(subset));
        let eff = attenuated.effective_ops();
        prop_assert!(eff.is_subset(&token.effective_ops()));
    }
}

/// INV-07: Distinct typed IDs cannot be substituted at compile time or runtime.
#[test]
fn identity_scope_separation() {
    let a = AgentId::new();
    let e = ExecutionId::new();
    let p = PrincipalId::new();
    let d = DomainId::new();
    assert!(a.to_string().starts_with("agt_"));
    assert!(e.to_string().starts_with("exe_"));
    assert!(p.to_string().starts_with("pri_"));
    assert!(d.to_string().starts_with("dom_"));
}

/// INV-09: Hard resource limits are platform-enforced and child cannot exceed parent.
#[test]
fn resource_limit_hierarchical_enforcement() {
    let parent = ResourceBudget::default();
    let mut excessive = parent.clone();
    excessive.memory_bytes = parent.memory_bytes + 1;
    let err = parent.validate_child_request(&excessive).unwrap_err();
    assert_eq!(err.class, ErrorClass::BudgetExceeded);

    let mut valid_child = parent.clone();
    valid_child.cpu_millicores = 500;
    valid_child.memory_bytes = 256 * 1024 * 1024;
    parent.validate_child_request(&valid_child).unwrap();
}

/// INV-10 & Phase 1 End-to-End Flow:
/// Create -> Start -> Stale generation rejected -> Suspend -> Resume -> Idempotent Destroy.
#[test]
fn stale_generation_and_idempotent_teardown() {
    let backend = FakeDomainBackend::new_full_enforced();
    let store = PlatformStore::open_in_memory().unwrap();
    let mut daemon = QuartzDaemon::with_t2_runtime_root(
        backend,
        store,
        std::env::temp_dir().join("quartz-oracle-stale"),
    )
    .unwrap();

    let principal = make_user_principal(1000);
    daemon.register_principal(principal.clone());

    let ops = BTreeSet::from([
        CapabilityOp::DomainCreate,
        CapabilityOp::DomainStart,
        CapabilityOp::DomainSuspend,
        CapabilityOp::DomainResume,
        CapabilityOp::DomainDestroy,
    ]);
    let token = daemon
        .policy
        .mint_root_token(principal.id, ops, Duration::minutes(10), None)
        .unwrap();

    // 1. Create Domain (with idempotency key)
    let create_req = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: Some("create-dom-1".into()),
        peer: live_peer(1000),
        principal_id: principal.id,
        execution_id: None,
        token: Some(token.clone()),
        operation: PlatformOperation::CreateDomain {
            spec: standard_domain_spec(principal.id),
        },
        deadline: None,
        human_approved: false,
    };
    let ApiResponse::Domain(dom) = daemon.handle_request(create_req.clone()).unwrap() else {
        panic!("expected Domain response");
    };
    assert_eq!(dom.actual_state, DomainState::Ready);

    // Retry with same idempotency key returns identical Domain without duplicating.
    let ApiResponse::Domain(dom_retry) = daemon.handle_request(create_req).unwrap() else {
        panic!("expected cached Domain response");
    };
    assert_eq!(dom.id, dom_retry.id);

    // 2. Start Execution with current generation
    let start_req = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: live_peer(1000),
        principal_id: principal.id,
        execution_id: Some(ExecutionId::new()),
        token: Some(token.clone()),
        operation: PlatformOperation::StartExecution {
            domain_id: dom.id,
            expected_generation: dom.generation,
            exec_spec: ExecutionSpec {
                execution_id: ExecutionId::new(),
                command: "agent-worker".into(),
                args: vec![],
            },
        },
        deadline: None,
        human_approved: false,
    };
    let ApiResponse::Domain(active_dom) = daemon.handle_request(start_req).unwrap() else {
        panic!("expected Active Domain");
    };
    assert_eq!(active_dom.actual_state, DomainState::Active);

    // 3. Stale generation command MUST be rejected (INV-10).
    let stale_req = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: live_peer(1000),
        principal_id: principal.id,
        execution_id: None,
        token: Some(token.clone()),
        operation: PlatformOperation::SuspendDomain {
            domain_id: dom.id,
            expected_generation: dom.generation, // stale!
        },
        deadline: None,
        human_approved: false,
    };
    let err = daemon.handle_request(stale_req).unwrap_err();
    assert_eq!(err.class, ErrorClass::CommandStale);

    // 4. Idempotent teardown (Destroy twice succeeds cleanly).
    for _ in 0..2 {
        let destroy_req = ApiRequest {
            schema_version: ApiVersion::CURRENT,
            request_id: CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: live_peer(1000),
            principal_id: principal.id,
            execution_id: None,
            token: Some(token.clone()),
            operation: PlatformOperation::DestroyDomain {
                domain_id: dom.id,
                expected_generation: None,
            },
            deadline: None,
            human_approved: false,
        };
        let ApiResponse::Domain(destroyed) = daemon.handle_request(destroy_req).unwrap() else {
            panic!("expected Destroyed Domain");
        };
        assert_eq!(destroyed.actual_state, DomainState::Destroyed);
    }
}

/// INV-11: In-Domain canary failure marks Domain Degraded and blocks start.
#[test]
fn canary_matches_effective_policy() {
    let backend = FakeDomainBackend::new_full_enforced();
    backend.set_canary_failure(true);
    let store = PlatformStore::open_in_memory().unwrap();
    let mut daemon = QuartzDaemon::new(backend, store).unwrap();

    let principal = make_user_principal(1000);
    daemon.register_principal(principal.clone());
    let token = daemon
        .policy
        .mint_root_token(
            principal.id,
            BTreeSet::from([CapabilityOp::DomainCreate]),
            Duration::minutes(5),
            None,
        )
        .unwrap();

    let req = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: live_peer(1000),
        principal_id: principal.id,
        execution_id: None,
        token: Some(token),
        operation: PlatformOperation::CreateDomain {
            spec: standard_domain_spec(principal.id),
        },
        deadline: None,
        human_approved: false,
    };
    let err = daemon.handle_request(req).unwrap_err();
    assert_eq!(err.class, ErrorClass::SecurityDegraded);
}

/// INV-12: Audit chain tamper detection & signed external anchor verification.
#[test]
fn audit_chain_tamper_detection() {
    let mut chain = AuditChain::new(EventAuthority::PlatformAudit);
    chain
        .append(
            PlatformEventKind::DomainReady,
            CorrelationId::new(),
            StateClass::Domain,
            serde_json::json!({"ok": true}),
        )
        .unwrap();
    chain
        .append(
            PlatformEventKind::DomainActivated,
            CorrelationId::new(),
            StateClass::Domain,
            serde_json::json!({"active": true}),
        )
        .unwrap();

    let anchor_key = SigningKey::generate(&mut OsRng);
    let anchor = chain.sign_anchor(&anchor_key);
    chain
        .verify_against_anchor(&anchor, &anchor_key.verifying_key())
        .unwrap();

    // Tamper with payload of record 0 => verify_chain MUST detect it.
    let mut tampered_records = chain.records().to_vec();
    tampered_records[0].payload = serde_json::json!({"ok": false});
    let err =
        AuditChain::from_records(EventAuthority::PlatformAudit, tampered_records).unwrap_err();
    assert_eq!(err.class, ErrorClass::ArtifactIntegrityFailed);
}

/// INV-17: Bumping global revocation epoch invalidates prior tokens.
#[test]
fn restore_current_revocation_epoch() {
    let mut policy = PolicyService::new_software();
    let principal = make_user_principal(1000);
    let auth =
        quartz_identity::AuthenticationContext::authenticate(&principal, live_peer(1000), None)
            .unwrap();

    let token = policy
        .mint_root_token(
            principal.id,
            BTreeSet::from([CapabilityOp::DomainCreate]),
            Duration::minutes(5),
            None,
        )
        .unwrap();

    policy.bump_global_epoch();

    let err = policy
        .authorize(&auth, &token, CapabilityOp::DomainCreate, None, None, false)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::CapabilityRevoked);
}

/// INV-18: Immutable content digest changes when content mutates.
#[test]
fn immutable_artifact_generation() {
    let d1 = ContentDigest::from_bytes(b"generation-1");
    let d2 = ContentDigest::from_bytes(b"generation-2");
    assert_ne!(d1, d2);
}

/// INV-21: Unexpected Domain loss is detected by reconciliation.
#[test]
fn partial_failure_and_domain_lost_visible() {
    let backend = FakeDomainBackend::new_full_enforced();
    let store = PlatformStore::open_in_memory().unwrap();
    let mut daemon = QuartzDaemon::with_t2_runtime_root(
        backend.clone(),
        store,
        std::env::temp_dir().join("quartz-oracle-partial"),
    )
    .unwrap();

    let principal = make_user_principal(1000);
    daemon.register_principal(principal.clone());
    let token = daemon
        .policy
        .mint_root_token(
            principal.id,
            BTreeSet::from([CapabilityOp::DomainCreate, CapabilityOp::DomainInspect]),
            Duration::minutes(5),
            None,
        )
        .unwrap();

    let ApiResponse::Domain(dom) = daemon
        .handle_request(ApiRequest {
            schema_version: ApiVersion::CURRENT,
            request_id: CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: live_peer(1000),
            principal_id: principal.id,
            execution_id: None,
            token: Some(token.clone()),
            operation: PlatformOperation::CreateDomain {
                spec: standard_domain_spec(principal.id),
            },
            deadline: None,
            human_approved: false,
        })
        .unwrap()
    else {
        panic!("expected domain");
    };

    // Simulate OS-level crash/loss of the Domain
    backend.simulate_domain_lost(dom.id);
    let mut draft = quartz_domain::DomainManager::from_records(vec![dom.clone()]);
    let failed_commit = draft.reconcile_and_commit(&backend, dom.id, |_, _| {
        Err(quartz_types::QuartzError::new(
            ErrorClass::RecoveryRequired,
            "injected commit failure",
        ))
    });
    assert!(failed_commit.is_err());
    assert_eq!(draft.get(dom.id).unwrap(), &dom);

    let ApiResponse::Reconciled { domain, outcome } = daemon
        .handle_request(ApiRequest {
            schema_version: ApiVersion::CURRENT,
            request_id: CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: live_peer(1000),
            principal_id: principal.id,
            execution_id: None,
            token: Some(token),
            operation: PlatformOperation::ReconcileDomain { domain_id: dom.id },
            deadline: None,
            human_approved: false,
        })
        .unwrap()
    else {
        panic!("expected reconciliation");
    };

    assert_eq!(outcome, ReconciliationOutcome::DomainLostRecorded);
    assert_eq!(domain.actual_state, DomainState::Degraded);
    assert!(domain.generation > dom.generation);
    // Recreate the persisted pre-crash state in a separate database, as if the
    // daemon had stopped before it could service ReconcileDomain.
    let mut interrupted = PlatformStore::open_in_memory().unwrap();
    let mut before_crash = AuditChain::new(EventAuthority::PlatformAudit);
    let event = before_crash
        .append(
            PlatformEventKind::DomainReady,
            CorrelationId::new(),
            StateClass::Domain,
            serde_json::json!({ "domain_id": dom.id }),
        )
        .unwrap();
    interrupted.commit_domain_and_event(&dom, &event).unwrap();
    let restarted =
        QuartzDaemon::new(quartz_linux_backend::LinuxDomainBackend::new(), interrupted).unwrap();
    let recovered = restarted.store.get_domain(dom.id).unwrap().unwrap();
    assert_eq!(recovered.actual_state, DomainState::Degraded);
    assert_eq!(recovered.generation, dom.generation.next());
    assert!(recovered.last_canary.is_none());
    assert_eq!(
        restarted.audit.records()[1].event_type,
        PlatformEventKind::DomainLost
    );
    let restarted = QuartzDaemon::new(
        quartz_linux_backend::LinuxDomainBackend::new(),
        restarted.store,
    )
    .unwrap();
    assert_eq!(restarted.audit.len(), 2);
    assert_eq!(restarted.store.get_domain(dom.id).unwrap(), Some(recovered));
}

/// INV-22 & INV-23: Missing controls are refused or explicitly degraded, never falsely enforced.
#[test]
fn degraded_security_is_explicit() {
    let unsupported_caps = BackendCapabilities {
        backend_name: "limited".into(),
        namespaces: ControlEnforcement::Unsupported,
        cgroups_v2: ControlEnforcement::Unsupported,
        seccomp: ControlEnforcement::Unsupported,
        landlock: ControlEnforcement::Unsupported,
        netns_egress_proxy: ControlEnforcement::Unsupported,
        rootless: ControlEnforcement::Unsupported,
        pidfd: ControlEnforcement::Unsupported,
        supports_freeze: false,
    };
    let err = unsupported_caps
        .satisfies_tier(SecurityTier::Strict, false)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::SecurityProfileUnsatisfied);

    // Explicit allow_degraded acknowledgement succeeds.
    unsupported_caps
        .satisfies_tier(SecurityTier::Strict, true)
        .unwrap();

    // LinuxDomainBackend probes honestly on current host.
    let linux = LinuxDomainBackend::new();
    let probed = linux.probe_capabilities().unwrap();
    #[cfg(not(target_os = "linux"))]
    assert_eq!(probed.namespaces, ControlEnforcement::Unsupported);
    #[cfg(target_os = "linux")]
    let _ = probed;
}

/// INV-25: Taint propagation and Rule of Two enforcement.
#[test]
fn taint_and_rule_of_two() {
    // Model output inherits least-trusted input.
    let combined = TrustClass::Platform.combine(TrustClass::External);
    assert_eq!(combined, TrustClass::External);

    // Private data + External content + External egress without human approval => DENIED.
    let err = check_rule_of_two(true, TrustClass::External, true, false).unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // With explicit human approval => ALLOWED.
    check_rule_of_two(true, TrustClass::External, true, true).unwrap();
}

#[test]
fn caveat_chain_authenticates_the_complete_delegation() {
    let policy = PolicyService::new_software();
    let principal = make_user_principal(1000);
    let auth =
        quartz_identity::AuthenticationContext::authenticate(&principal, live_peer(1000), None)
            .unwrap();
    let domain = DomainId::new();
    let root = policy
        .mint_root_token(
            principal.id,
            BTreeSet::from([CapabilityOp::DomainInspect]),
            Duration::minutes(5),
            None,
        )
        .unwrap();
    let child = root
        .attenuate(Caveat::ScopedDomain(domain))
        .attenuate(Caveat::AllowedOps(root.root_ops.clone()));
    let verify = |token: &_| {
        policy.authorize(
            &auth,
            token,
            CapabilityOp::DomainInspect,
            Some(domain),
            None,
            false,
        )
    };
    verify(&child).unwrap();

    let mut incomplete = child.clone();
    incomplete.caveats.pop();
    assert_eq!(
        verify(&incomplete).unwrap_err().class,
        ErrorClass::DelegationInvalid
    );
    let mut reordered = child.clone();
    reordered.caveats.reverse();
    assert_eq!(
        verify(&reordered).unwrap_err().class,
        ErrorClass::DelegationInvalid
    );
    let mut changed_root = child;
    changed_root.root_expires_at += Duration::minutes(1);
    assert_eq!(
        verify(&changed_root).unwrap_err().class,
        ErrorClass::DelegationInvalid
    );
}

#[test]
fn retry_requires_current_authority_and_the_original_payload() {
    let store = PlatformStore::open_in_memory().unwrap();
    let mut daemon = QuartzDaemon::with_t2_runtime_root(
        FakeDomainBackend::new_full_enforced(),
        store,
        std::env::temp_dir().join("quartz-oracle-retry"),
    )
    .unwrap();
    let user = make_user_principal(1000);
    let other = make_user_principal(1001);
    daemon.register_principal(user.clone());
    daemon.register_principal(other.clone());
    let token = daemon
        .policy
        .mint_root_token(
            user.id,
            BTreeSet::from([CapabilityOp::DomainCreate]),
            Duration::minutes(5),
            None,
        )
        .unwrap();
    let request = ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: Some("test-retry".into()),
        peer: live_peer(1000),
        principal_id: user.id,
        execution_id: None,
        token: Some(token.clone()),
        operation: PlatformOperation::CreateDomain {
            spec: standard_domain_spec(user.id),
        },
        deadline: None,
        human_approved: false,
    };
    daemon.handle_request(request.clone()).unwrap();
    let mut other_query = request.clone();
    other_query.operation = PlatformOperation::QueryCommand {
        idempotency_key: "test-retry".into(),
    };
    other_query.idempotency_key = None;
    other_query.principal_id = other.id;
    other_query.peer = live_peer(1001);
    other_query.token = None;
    assert_eq!(
        daemon.handle_request(other_query).unwrap_err().class,
        ErrorClass::ObjectNotFound
    );
    let mut conflict = request.clone();
    if let PlatformOperation::CreateDomain { spec } = &mut conflict.operation {
        spec.label = "different".into();
    }
    assert_eq!(
        daemon.handle_request(conflict).unwrap_err().class,
        ErrorClass::ObjectConflict
    );
    daemon.policy.revoke_grant(token.grant_id);
    assert_eq!(
        daemon.handle_request(request).unwrap_err().class,
        ErrorClass::CapabilityRevoked
    );
    assert_eq!(daemon.domains.list().len(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_native_domain_probe_and_canary_acceptance() {
    let backend = quartz_linux_backend::LinuxDomainBackend::new();
    let caps = backend.probe_capabilities().unwrap();
    assert_eq!(caps.backend_name, "linux-native");

    let principal = make_user_principal(1000);
    let mut spec = standard_domain_spec(principal.id);
    spec.requested_tier = SecurityTier::Degraded;
    spec.allow_degraded = true;
    let domain_id = DomainId::new();
    let observed = backend
        .create_domain(domain_id, &spec, ObjectGeneration::INITIAL)
        .unwrap();
    assert_eq!(observed.domain_id, domain_id);

    let canary = backend.prepare_domain(domain_id).unwrap();
    assert_eq!(canary.domain_id, domain_id);
    assert!(!canary.details.is_empty());
    if !canary.passed {
        let exec_err = backend
            .start_execution(
                domain_id,
                &ExecutionSpec {
                    execution_id: ExecutionId::new(),
                    command: "/bin/true".into(),
                    args: vec![],
                },
            )
            .unwrap_err();
        assert_eq!(exec_err.class, ErrorClass::SecurityProfileUnsatisfied);
    }

    let inspected = backend.inspect_domain(domain_id).unwrap();
    assert_eq!(inspected.domain_id, domain_id);
    backend.destroy_domain(domain_id).unwrap();
}

#[test]
fn tuf_pinned_root_rollback_and_freeze_acceptance() {
    use quartz_release::{
        ReleaseChannel, TufClientState, TufRoot, TufSnapshot, TufTargets, TufTimestamp,
    };
    use std::collections::BTreeMap;

    let now = Utc::now();
    let pinned = "aa".repeat(32);
    let mut client = TufClientState::with_pinned_root(vec![pinned.clone()], false);

    let root = TufRoot {
        version: 2,
        threshold: 2,
        key_holders: vec![pinned, "bb".repeat(32), "cc".repeat(32)],
        signatures_present: 2,
        expires_at: now + Duration::days(30),
    };
    let ts = TufTimestamp {
        version: 2,
        snapshot_version: 2,
        expires_at: now + Duration::hours(2),
    };
    let snap = TufSnapshot {
        version: 2,
        targets_version: 2,
        expires_at: now + Duration::days(1),
    };
    let targets = TufTargets {
        version: 2,
        channel: ReleaseChannel::Stable,
        artifacts: BTreeMap::new(),
        expires_at: now + Duration::days(7),
    };
    client
        .verify_update(&root, &ts, &snap, &targets, now)
        .unwrap();

    // Monotonic rollback attempt must fail.
    let mut rolled_back_targets = targets.clone();
    rolled_back_targets.version = 1;
    assert!(
        client
            .verify_update(&root, &ts, &snap, &rolled_back_targets, now)
            .is_err()
    );

    // Expired timestamp (freeze attack) must fail.
    let mut expired_ts = ts;
    expired_ts.version = 3;
    expired_ts.expires_at = now - Duration::seconds(1);
    assert!(
        client
            .verify_update(&root, &expired_ts, &snap, &targets, now)
            .is_err()
    );
}

#[test]
fn persistent_store_restart_and_audit_acceptance() {
    let dir = std::env::temp_dir().join("quartz-oracle-persist");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("platform.db");

    let principal = make_user_principal(1000);
    let domain_id = {
        let store = PlatformStore::open(&db_path).unwrap();
        let mut daemon = QuartzDaemon::with_t2_runtime_root(
            FakeDomainBackend::new_full_enforced(),
            store,
            dir.join("t2-run"),
        )
        .unwrap();
        daemon.register_principal(principal.clone());
        let token = daemon
            .policy
            .mint_root_token(
                principal.id,
                BTreeSet::from([CapabilityOp::DomainCreate]),
                Duration::minutes(5),
                None,
            )
            .unwrap();
        let ApiResponse::Domain(dom) = daemon
            .handle_request(ApiRequest {
                schema_version: ApiVersion::CURRENT,
                request_id: CommandId::new(),
                correlation_id: CorrelationId::new(),
                idempotency_key: Some("persist-dom-1".into()),
                peer: live_peer(1000),
                principal_id: principal.id,
                execution_id: None,
                token: Some(token),
                operation: PlatformOperation::CreateDomain {
                    spec: standard_domain_spec(principal.id),
                },
                deadline: None,
                human_approved: false,
            })
            .unwrap()
        else {
            panic!("expected domain");
        };
        dom.id
    };

    // Reopen daemon from same SQLite WAL store and verify domain + audit chain integrity.
    let reopened = PlatformStore::open(&db_path).unwrap();
    let daemon2 = QuartzDaemon::with_t2_runtime_root(
        FakeDomainBackend::new_full_enforced(),
        reopened,
        dir.join("t2-run"),
    )
    .unwrap();
    assert!(daemon2.domains.list().iter().any(|d| d.id == domain_id));
    daemon2.audit.verify_chain().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_domain_enforcement_and_recovery_acceptance() {
    use quartz_linux_backend::LinuxDomainBackend;
    use quartz_recovery::{RecoveryManager, SnapshotConsistency};
    use quartz_types::RevocationEpoch;
    use quartz_workspace::{MergePolicy, Workspace};

    let backend = LinuxDomainBackend::new();
    let principal = make_user_principal(1000);
    let mut spec = standard_domain_spec(principal.id);
    spec.requested_tier = SecurityTier::Standard;
    spec.allow_degraded = true;
    spec.network_mode = NetworkMode::DefaultDeny;
    spec.budget = ResourceBudget {
        cpu_millicores: 500,
        memory_bytes: 128 * 1024 * 1024,
        ..ResourceBudget::default()
    };

    let domain_id = DomainId::new();
    backend
        .create_domain(domain_id, &spec, ObjectGeneration::INITIAL)
        .unwrap();

    // 1. Adversarial canary (Landlock sentinel, Seccomp=2, NoNewPrivs=1, namespaces, RLIMITs).
    let canary = backend.prepare_domain(domain_id).unwrap();
    assert!(canary.passed, "canary failed: {}", canary.details);
    assert!(canary.privilege_escalation_denied);
    assert!(canary.readonly_mount_write_denied);
    assert!(canary.host_path_denied);
    assert!(canary.network_loopback_denied);

    // 2. Start a real workload and verify lifecycle + termination cleanup.
    let exec_id = ExecutionId::new();
    backend
        .start_execution(
            domain_id,
            &ExecutionSpec {
                execution_id: exec_id,
                command: "/bin/sh".into(),
                args: vec!["-c".into(), "sleep 3".into()],
            },
        )
        .unwrap();

    let obs = backend.inspect_domain(domain_id).unwrap();
    assert!(obs.running);
    assert_eq!(obs.active_pids, 1);

    backend.terminate_execution(domain_id, exec_id).unwrap();
    assert_eq!(backend.inspect_domain(domain_id).unwrap().active_pids, 0);
    let residuals = backend.destroy_domain(domain_id).unwrap();
    assert!(residuals.is_empty());

    // 3. Verify recovery against deliberately corrupted state.
    let base = std::env::temp_dir().join(format!(
        "quartz-domain-recovery-acceptance-{}-{}",
        std::process::id(),
        domain_id
    ));
    let wks = Workspace::new(principal.id, base.join("workspace"), 4096).unwrap();
    wks.write_file(
        principal.id,
        exec_id,
        "state.txt",
        b"trusted-state-v1",
        MergePolicy::AutoScratch,
    )
    .unwrap();

    let mut rec = RecoveryManager::open(base.join("snapshots.db")).unwrap();
    let snap = rec
        .capture_snapshot(
            &wks,
            principal.id,
            domain_id,
            ObjectGeneration::INITIAL,
            SnapshotConsistency::Quiesced,
            10,
            &["state.txt"],
            Vec::new(),
        )
        .unwrap();

    wks.write_file(
        principal.id,
        exec_id,
        "state.txt",
        b"CORRUPTED-STATE!",
        MergePolicy::AutoScratch,
    )
    .unwrap();
    assert_eq!(
        wks.read_file(principal.id, "state.txt").unwrap(),
        b"CORRUPTED-STATE!"
    );

    rec.selective_restore(
        snap.id,
        &wks,
        principal.id,
        exec_id,
        &["state.txt"],
        RevocationEpoch::INITIAL.next(),
    )
    .unwrap();
    assert_eq!(
        wks.read_file(principal.id, "state.txt").unwrap(),
        b"trusted-state-v1"
    );

    let _ = std::fs::remove_dir_all(&base);
}
