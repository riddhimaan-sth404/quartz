//! 50 edge-case tests covering Quartz OS domain lifecycle, fail-closed snapshot/restore,
//! distro portability, egress/secret/safety enforcement, and runtime isolation invariants.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use quartz_architecture::{
    Architecture, ContextPolicy, ExecutionPolicy, MemoryStrategy, PlannerStrategy,
};
use quartz_audit::anchor::{
    AuditAnchorSink, FileAnchorSink, SignedAuditAnchor, verify_against_anchors,
};
use quartz_backend::egress::{EgressAllowRule, EgressProxyGate, EgressProxyPolicy};
use quartz_backend::egress_proxy::EgressProxyServer;
use quartz_backend::{
    BackendCapabilities, DomainBackend, DomainSpec, FakeDomainBackend, NetworkMode,
};
use quartz_context::{ContextBuilder, ContextItem, QuarantinedReader};
use quartz_domain::DomainManager;
use quartz_evaluation::HoldoutEvaluator;
use quartz_evolution::promote_candidate;
use quartz_identity::{PeerCredentials, Principal, PrincipalClass};
use quartz_linux_backend::vm::VmDomainBackend;
use quartz_policy::safety::{ApprovalGate, SafetyController};
use quartz_policy::{CapabilityOp, Caveat, PolicyService};
use quartz_recovery::classifier::{MetadataFeatures, PersistenceClassifier, PersistenceTier};
use quartz_release::{SbomManifest, TufRoot, verify_threshold_tuf_root};
use quartz_resource::ResourceBudget;
use quartz_secret::{
    BootIntegrityStatus, ModelGatewayDomain, SecretAccessRequest, SecretClassification,
    SecretMaterial, SecretPolicy, SecretService, probe_boot_integrity,
};
use quartz_semantic::SemanticIndex;
use quartz_store::PlatformStore;
use quartz_types::{
    AgentId, ApiVersion, CommandId, ControlEnforcement, CorrelationId, DomainId, ErrorClass,
    ExecutionId, ObjectGeneration, PrincipalId, PrivilegeTier, SecurityTier, TrustClass,
};
use quartzd::QuartzDaemon;

fn test_peer(uid: u32, pid: u32) -> PeerCredentials {
    PeerCredentials {
        uid,
        gid: uid,
        pid,
        live_pidfd_verified: true,
        peer_alive: true,
    }
}

fn new_daemon(name: &str) -> (QuartzDaemon<FakeDomainBackend>, PrincipalId, PathBuf) {
    let dir = std::env::temp_dir().join(format!("quartz-edge-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = PlatformStore::open(dir.join("platform.db")).unwrap();
    let mut daemon = QuartzDaemon::with_t2_runtime_root(
        FakeDomainBackend::new_full_enforced(),
        store,
        dir.join("run"),
    )
    .unwrap();
    let principal = PrincipalId::new();
    daemon.register_principal(Principal {
        id: principal,
        class: PrincipalClass::HumanUser,
        privilege_tier: PrivilegeTier::T0,
        label: "tester".into(),
        active: true,
        created_at: Utc::now(),
        bound_uid: Some(1000),
        bound_agent: None,
    });
    (daemon, principal, dir)
}

// 1-5: Typed ID & prefix parsing edge cases
#[test]
fn edge_01_domain_id_parses_dom_prefix() {
    let id = DomainId::new();
    let prefixed = format!("dom_{}", id.as_uuid());
    assert_eq!(DomainId::parse(&prefixed).unwrap(), id);
}

#[test]
fn edge_02_domain_id_parses_bare_uuid() {
    let id = DomainId::new();
    assert_eq!(DomainId::parse(&id.as_uuid().to_string()).unwrap(), id);
}

#[test]
fn edge_03_domain_id_rejects_wrong_prefix() {
    let id = DomainId::new();
    assert!(DomainId::parse(&format!("agt_{}", id.as_uuid())).is_err());
}

#[test]
fn edge_04_agent_id_parses_agt_prefix() {
    let id = AgentId::new();
    assert_eq!(
        AgentId::parse(&format!("agt_{}", id.as_uuid())).unwrap(),
        id
    );
}

#[test]
fn edge_05_domain_id_rejects_empty_and_garbage() {
    assert!(DomainId::parse("").is_err());
    assert!(DomainId::parse("dom_not-a-uuid").is_err());
}

fn create_domain_via_daemon(
    daemon: &mut QuartzDaemon<FakeDomainBackend>,
    p: PrincipalId,
    label: &str,
) -> quartz_domain::DomainRecord {
    let tok = daemon
        .policy
        .mint_root_token(
            p,
            [CapabilityOp::DomainCreate].into_iter().collect(),
            Duration::seconds(60),
            None,
        )
        .unwrap();
    let resp = daemon
        .handle_request(quartz_api::ApiRequest {
            schema_version: ApiVersion::CURRENT,
            request_id: CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: test_peer(1000, 1234),
            principal_id: p,
            execution_id: None,
            token: Some(tok),
            operation: quartz_api::PlatformOperation::CreateDomain {
                spec: DomainSpec {
                    owner: p,
                    label: label.into(),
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
        .unwrap();
    match resp {
        quartz_api::ApiResponse::Domain(rec) => rec,
        other => panic!("unexpected response: {other:?}"),
    }
}

// 6-12: Domain lifecycle, fail-closed snapshot/restore, stale gen, strict tier
#[test]
fn edge_06_snapshot_fails_closed_when_t2_socket_unavailable() {
    let (mut daemon, p, dir) = new_daemon("snap-fail");
    let rec = create_domain_via_daemon(&mut daemon, p, "snap-test");
    let tok = daemon
        .policy
        .mint_root_token(
            p,
            [CapabilityOp::DomainResume].into_iter().collect(),
            Duration::seconds(60),
            Some(rec.id),
        )
        .unwrap();
    let res = daemon.handle_request(quartz_api::ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: test_peer(1000, 1234),
        principal_id: p,
        execution_id: None,
        token: Some(tok),
        operation: quartz_api::PlatformOperation::SnapshotDomain {
            domain_id: rec.id,
            label: "s1".into(),
        },
        deadline: None,
        human_approved: false,
    });
    assert!(res.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edge_07_restore_fails_closed_when_t2_socket_unavailable() {
    let (mut daemon, p, dir) = new_daemon("restore-fail");
    let rec = create_domain_via_daemon(&mut daemon, p, "restore-test");
    let tok = daemon
        .policy
        .mint_root_token(
            p,
            [CapabilityOp::DomainResume].into_iter().collect(),
            Duration::seconds(60),
            Some(rec.id),
        )
        .unwrap();
    let res = daemon.handle_request(quartz_api::ApiRequest {
        schema_version: ApiVersion::CURRENT,
        request_id: CommandId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: None,
        peer: test_peer(1000, 1234),
        principal_id: p,
        execution_id: None,
        token: Some(tok),
        operation: quartz_api::PlatformOperation::RestoreDomain {
            domain_id: rec.id,
            label: "s1".into(),
        },
        deadline: None,
        human_approved: false,
    });
    assert!(res.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edge_08_strict_tier_rejected_when_landlock_unsupported() {
    let caps = BackendCapabilities {
        backend_name: "fake".into(),
        namespaces: ControlEnforcement::Enforced,
        cgroups_v2: ControlEnforcement::Enforced,
        seccomp: ControlEnforcement::Enforced,
        landlock: ControlEnforcement::Unsupported,
        netns_egress_proxy: ControlEnforcement::Enforced,
        rootless: ControlEnforcement::Enforced,
        pidfd: ControlEnforcement::Enforced,
        supports_freeze: true,
    };
    let backend = FakeDomainBackend::with_capabilities(caps);
    let mut reg = DomainManager::new();
    let err = reg
        .create_and_prepare(
            &backend,
            DomainSpec {
                owner: PrincipalId::new(),
                label: "strict".into(),
                requested_tier: SecurityTier::Strict,
                allow_degraded: false,
                budget: ResourceBudget::default(),
                network_mode: NetworkMode::DefaultDeny,
                writable_workspaces: Vec::new(),
            },
        )
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::SecurityProfileUnsatisfied);
}

#[test]
fn edge_09_degraded_allowed_when_control_unsupported() {
    let caps = BackendCapabilities {
        backend_name: "fake".into(),
        namespaces: ControlEnforcement::Enforced,
        cgroups_v2: ControlEnforcement::Enforced,
        seccomp: ControlEnforcement::Enforced,
        landlock: ControlEnforcement::Unsupported,
        netns_egress_proxy: ControlEnforcement::Enforced,
        rootless: ControlEnforcement::Enforced,
        pidfd: ControlEnforcement::Enforced,
        supports_freeze: true,
    };
    let backend = FakeDomainBackend::with_capabilities(caps);
    let mut reg = DomainManager::new();
    let rec = reg
        .create_and_prepare(
            &backend,
            DomainSpec {
                owner: PrincipalId::new(),
                label: "deg".into(),
                requested_tier: SecurityTier::Strict,
                allow_degraded: true,
                budget: ResourceBudget::default(),
                network_mode: NetworkMode::DefaultDeny,
                writable_workspaces: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(rec.desired_state, quartz_domain::DomainState::Ready);
}

#[test]
fn edge_10_stale_generation_rejected_on_execution() {
    let (mut daemon, p, dir) = new_daemon("stale-gen");
    let rec = create_domain_via_daemon(&mut daemon, p, "stale");
    let tok = daemon
        .policy
        .mint_root_token(
            p,
            [CapabilityOp::DomainStart].into_iter().collect(),
            Duration::seconds(60),
            Some(rec.id),
        )
        .unwrap();
    let err = daemon
        .handle_request(quartz_api::ApiRequest {
            schema_version: ApiVersion::CURRENT,
            request_id: CommandId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: None,
            peer: test_peer(1000, 1234),
            principal_id: p,
            execution_id: None,
            token: Some(tok),
            operation: quartz_api::PlatformOperation::StartExecution {
                domain_id: rec.id,
                expected_generation: ObjectGeneration::INITIAL, // actual is 2
                exec_spec: quartz_backend::ExecutionSpec {
                    execution_id: ExecutionId::new(),
                    command: "/bin/true".into(),
                    args: Vec::new(),
                },
            },
            deadline: None,
            human_approved: false,
        })
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::CommandStale);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edge_11_duplicate_domain_id_conflict() {
    let backend = VmDomainBackend::new();
    let id = DomainId::new();
    let spec = DomainSpec {
        owner: PrincipalId::new(),
        label: "dup".into(),
        requested_tier: SecurityTier::Standard,
        allow_degraded: true,
        budget: ResourceBudget::default(),
        network_mode: NetworkMode::DefaultDeny,
        writable_workspaces: Vec::new(),
    };
    backend
        .create_domain(id, &spec, ObjectGeneration::INITIAL)
        .unwrap();
    let err = backend
        .create_domain(id, &spec, ObjectGeneration::INITIAL)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::ObjectConflict);
}

#[test]
fn edge_12_canary_failure_blocks_strict_domain_start() {
    let backend = FakeDomainBackend::new_full_enforced();
    backend.set_canary_failure(true);
    let mut reg = DomainManager::new();
    let err = reg
        .create_and_prepare(
            &backend,
            DomainSpec {
                owner: PrincipalId::new(),
                label: "bad-canary".into(),
                requested_tier: SecurityTier::Standard,
                allow_degraded: false,
                budget: ResourceBudget::default(),
                network_mode: NetworkMode::DefaultDeny,
                writable_workspaces: Vec::new(),
            },
        )
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::SecurityDegraded);
}

// 13-18: VM backend & Live Egress Proxy edge cases
#[test]
fn edge_13_vm_backend_freezes_and_blocks_start_while_frozen() {
    let vm = VmDomainBackend::new();
    let id = DomainId::new();
    vm.create_domain(
        id,
        &DomainSpec {
            owner: PrincipalId::new(),
            label: "vm".into(),
            requested_tier: SecurityTier::Standard,
            allow_degraded: true,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::DefaultDeny,
            writable_workspaces: Vec::new(),
        },
        ObjectGeneration::INITIAL,
    )
    .unwrap();
    vm.freeze_domain(id).unwrap();
    assert!(
        vm.start_execution(
            id,
            &quartz_backend::ExecutionSpec {
                execution_id: ExecutionId::new(),
                command: "/bin/sh".into(),
                args: Vec::new(),
            },
        )
        .is_err()
    );
    vm.resume_domain(id).unwrap();
    assert!(
        vm.start_execution(
            id,
            &quartz_backend::ExecutionSpec {
                execution_id: ExecutionId::new(),
                command: "/bin/sh".into(),
                args: Vec::new(),
            },
        )
        .is_ok()
    );
}

#[test]
fn edge_14_egress_gate_blocks_all_loopback_forms() {
    let gate = EgressProxyGate::new(EgressProxyPolicy::default());
    for host in [
        "127.0.0.1",
        "127.0.1.1",
        "localhost",
        "::1",
        "0.0.0.0",
        "2130706433",
    ] {
        assert!(
            gate.check_request(host, 80, "GET", 0).is_err(),
            "failed to block {host}"
        );
    }
}

#[test]
fn edge_15_egress_gate_blocks_disallowed_http_method() {
    let mut methods = BTreeSet::new();
    methods.insert("GET".into());
    let gate = EgressProxyGate::new(EgressProxyPolicy {
        allow_rules: vec![EgressAllowRule {
            host: "api.example.com".into(),
            port: 443,
            allowed_methods: methods,
        }],
        ..Default::default()
    });
    assert!(
        gate.check_request("api.example.com", 443, "GET", 10)
            .is_ok()
    );
    assert!(
        gate.check_request("api.example.com", 443, "POST", 10)
            .is_err()
    );
}

#[test]
fn edge_16_egress_gate_blocks_oversized_request() {
    let mut methods = BTreeSet::new();
    methods.insert("POST".into());
    let gate = EgressProxyGate::new(EgressProxyPolicy {
        max_request_bytes: 128,
        allow_rules: vec![EgressAllowRule {
            host: "api.example.com".into(),
            port: 443,
            allowed_methods: methods,
        }],
        ..Default::default()
    });
    assert!(
        gate.check_request("api.example.com", 443, "POST", 256)
            .is_err()
    );
}

#[test]
fn edge_17_egress_gate_blocks_wrong_port() {
    let mut methods = BTreeSet::new();
    methods.insert("GET".into());
    let gate = EgressProxyGate::new(EgressProxyPolicy {
        allow_rules: vec![EgressAllowRule {
            host: "api.example.com".into(),
            port: 443,
            allowed_methods: methods,
        }],
        ..Default::default()
    });
    assert!(gate.check_request("api.example.com", 80, "GET", 0).is_err());
}

#[test]
fn edge_18_live_egress_proxy_returns_403_on_external_host() {
    let server = EgressProxyServer::bind_loopback(EgressProxyPolicy::default()).unwrap();
    let mut c = TcpStream::connect(server.addr()).unwrap();
    c.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(c).read_line(&mut line).unwrap();
    assert!(line.contains("403 Forbidden"));
}

// 19-26: SecretService, ModelGateway, MeasuredBoot
#[test]
fn edge_19_secret_material_debug_is_redacted() {
    let mat = SecretMaterial::new(b"super-secret-api-key".to_vec());
    let dbg = format!("{mat:?}");
    assert!(!dbg.contains("super-secret-api-key"));
    assert!(dbg.contains("REDACTED"));
}

#[test]
fn edge_20_secret_service_rejects_expired_secret() {
    let owner = PrincipalId::new();
    let mut svc = SecretService::new();
    svc.store_secret(
        SecretPolicy {
            name: "old".into(),
            classification: SecretClassification::ExternalToken,
            owner,
            allowed_callers: vec![owner],
            allowed_purposes: vec!["sync".into()],
            allowed_destinations: vec!["dest".into()],
            expires_at: Some(Utc::now() - Duration::seconds(5)),
            revoked: false,
        },
        SecretMaterial::new(b"tok".to_vec()),
    )
    .unwrap();
    let err = svc
        .authorize_and_use(&SecretAccessRequest {
            caller: owner,
            execution_id: None,
            secret_name: "old".into(),
            purpose: "sync".into(),
            destination: "dest".into(),
            uncertain_outbound_payload: false,
        })
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::CapabilityExpired);
}

#[test]
fn edge_21_secret_service_rejects_revoked_secret() {
    let owner = PrincipalId::new();
    let mut svc = SecretService::new();
    svc.store_secret(
        SecretPolicy {
            name: "rev".into(),
            classification: SecretClassification::UserPrivate,
            owner,
            allowed_callers: vec![owner],
            allowed_purposes: vec!["read".into()],
            allowed_destinations: vec!["local".into()],
            expires_at: None,
            revoked: false,
        },
        SecretMaterial::new(b"val".to_vec()),
    )
    .unwrap();
    svc.revoke_secret("rev").unwrap();
    let err = svc
        .authorize_and_use(&SecretAccessRequest {
            caller: owner,
            execution_id: None,
            secret_name: "rev".into(),
            purpose: "read".into(),
            destination: "local".into(),
            uncertain_outbound_payload: false,
        })
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::CapabilityRevoked);
}

#[test]
fn edge_22_secret_service_rejects_wrong_caller_and_purpose() {
    let owner = PrincipalId::new();
    let intruder = PrincipalId::new();
    let mut svc = SecretService::new();
    svc.store_secret(
        SecretPolicy {
            name: "k".into(),
            classification: SecretClassification::ApiCredential,
            owner,
            allowed_callers: vec![owner],
            allowed_purposes: vec!["infer".into()],
            allowed_destinations: vec!["api".into()],
            expires_at: None,
            revoked: false,
        },
        SecretMaterial::new(b"k".to_vec()),
    )
    .unwrap();
    assert!(
        svc.authorize_and_use(&SecretAccessRequest {
            caller: intruder,
            execution_id: None,
            secret_name: "k".into(),
            purpose: "infer".into(),
            destination: "api".into(),
            uncertain_outbound_payload: false,
        })
        .is_err()
    );
    assert!(
        svc.authorize_and_use(&SecretAccessRequest {
            caller: owner,
            execution_id: None,
            secret_name: "k".into(),
            purpose: "exfiltrate".into(),
            destination: "api".into(),
            uncertain_outbound_payload: false,
        })
        .is_err()
    );
}

#[test]
fn edge_23_model_gateway_rejects_unknown_lease() {
    let mut gw = ModelGatewayDomain::new(DomainId::new(), PrincipalId::new());
    assert!(gw.authorize_gateway_call("nonexistent", 10, false).is_err());
}

#[test]
fn edge_24_model_gateway_rejects_uncertain_payload() {
    let gw_p = PrincipalId::new();
    let mut gw = ModelGatewayDomain::new(DomainId::new(), gw_p);
    gw.register_provider_key("openai", SecretMaterial::new(b"sk-123".to_vec()))
        .unwrap();
    let lease = gw.issue_lease(PrincipalId::new(), DomainId::new(), "openai", 500, 60);
    assert!(
        gw.authorize_gateway_call(&lease.lease_id, 10, true)
            .is_err()
    );
}

#[test]
fn edge_25_measured_boot_detects_missing_component_digest() {
    let mut expected = HashMap::new();
    expected.insert("initramfs".into(), "1111".into());
    let observed = HashMap::new();
    let rep = probe_boot_integrity(&expected, &observed);
    assert!(matches!(
        rep.status,
        BootIntegrityStatus::DegradedIntegrity(_)
    ));
}

#[test]
fn edge_26_measured_boot_reports_unavailable_without_tpm() {
    let rep = probe_boot_integrity(&HashMap::new(), &HashMap::new());
    if !rep.tpm_present {
        assert!(matches!(rep.status, BootIntegrityStatus::Unavailable(_)));
    }
}

// 27-35: SafetyController, ApprovalGate, AuditAnchor, PersistenceClassifier
#[test]
fn edge_27_approval_gate_rejects_param_mutation() {
    let mut gate = ApprovalGate::new();
    let ch = gate.issue_challenge("restore", "dom-1", r#"{"label":"clean"}"#);
    assert!(
        gate.verify_and_consume(
            &ch.nonce,
            "restore",
            "dom-1",
            r#"{"label":"evil"}"#,
            &ch.sha256_digest
        )
        .is_err()
    );
}

#[test]
fn edge_28_approval_gate_rejects_wrong_digest() {
    let mut gate = ApprovalGate::new();
    let ch = gate.issue_challenge("restore", "dom-1", r#"{"label":"clean"}"#);
    assert!(
        gate.verify_and_consume(
            &ch.nonce,
            "restore",
            "dom-1",
            r#"{"label":"clean"}"#,
            "0000"
        )
        .is_err()
    );
}

#[test]
fn edge_29_lockdown_blocks_grants_until_two_distinct_approvers_lift() {
    let mut sc = SafetyController::default();
    let a1 = PrincipalId::new();
    let a2 = PrincipalId::new();
    sc.trigger_lockdown("intrusion");
    assert_eq!(
        sc.check_grant_allowed().unwrap_err().class,
        ErrorClass::SecurityDegraded
    );
    assert!(!sc.approve_lift_lockdown(a1).unwrap());
    assert!(sc.approve_lift_lockdown(a1).is_err());
    assert!(sc.approve_lift_lockdown(a2).unwrap());
    assert!(sc.check_grant_allowed().is_ok());
}

#[test]
fn edge_30_break_glass_requires_second_approver_on_multi_human_host() {
    let mut sc = SafetyController::default();
    let u1 = PrincipalId::new();
    assert!(
        sc.request_break_glass(u1, None, true, 120, "incident")
            .is_err()
    );
    assert!(sc.request_break_glass(u1, None, false, 120, "solo").is_ok());
}

#[test]
fn edge_31_audit_anchor_rejects_wrong_verifying_key() {
    let k1 = SigningKey::from_bytes(&[1u8; 32]);
    let k2 = SigningKey::from_bytes(&[2u8; 32]);
    let anchor = SignedAuditAnchor::sign(5, "abc", &k1);
    assert!(anchor.verify(&k2.verifying_key()).is_err());
}

#[test]
fn edge_32_audit_anchor_detects_truncation() {
    let k = SigningKey::from_bytes(&[3u8; 32]);
    let dir = std::env::temp_dir().join(format!("quartz-anc-e32-{}", std::process::id()));
    let sink = FileAnchorSink::new(dir.join("a.jsonl"));
    sink.append_anchor(&SignedAuditAnchor::sign(20, "h20", &k))
        .unwrap();
    let loaded = sink.read_anchors().unwrap();
    assert!(verify_against_anchors(19, "h19", &loaded, &k.verifying_key()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edge_33_persistence_classifier_scores_build_cache_as_ephemeral() {
    let clf = PersistenceClassifier::default();
    let rec = clf.classify(MetadataFeatures {
        size_bytes: 900 * 1024 * 1024,
        age_secs: 90 * 86400,
        mtime_age_secs: 60 * 86400,
        is_build_or_cache_ext: true,
        domain_role_priority: 0,
    });
    assert!(rec.advisory_only);
    assert_eq!(rec.proposed_tier, PersistenceTier::EphemeralNoRetention);
}

#[test]
fn edge_34_persistence_classifier_degrades_on_holdout_drift() {
    let mut clf = PersistenceClassifier::default();
    let feat = MetadataFeatures {
        size_bytes: 1024,
        age_secs: 10,
        mtime_age_secs: 5,
        is_build_or_cache_ext: false,
        domain_role_priority: 2,
    };
    let acc = clf.evaluate_holdout(&[(feat, PersistenceTier::EphemeralNoRetention); 5]);
    assert!(acc < 0.75);
    assert!(!clf.enabled);
    assert!(clf.classify(feat).degraded_to_default);
}

#[test]
fn edge_35_t1_policy_attenuation_never_widens_operations() {
    let pol = PolicyService::new_software();
    let dom = DomainId::new();
    let owner = PrincipalId::new();
    let mut ops = BTreeSet::new();
    ops.insert(CapabilityOp::WorkspaceRead);
    let root = pol
        .mint_root_token(owner, ops, Duration::seconds(60), Some(dom))
        .unwrap();
    let mut extra = BTreeSet::new();
    extra.insert(CapabilityOp::WorkspaceWrite);
    let att = root.attenuate(Caveat::AllowedOps(extra));
    let auth = quartz_identity::AuthenticationContext {
        principal_id: owner,
        principal_class: PrincipalClass::HumanUser,
        privilege_tier: PrivilegeTier::T0,
        execution_id: None,
        peer: test_peer(1000, 1234),
        authenticated_at: Utc::now(),
    };
    assert!(
        pol.authorize(
            &auth,
            &att,
            CapabilityOp::WorkspaceWrite,
            Some(dom),
            None,
            false
        )
        .is_err()
    );
}

// 36-45: Context taint, QuarantinedReader, SemanticIndex, Holdout, Evolution, SBOM, TUF, i18n
#[test]
fn edge_36_quarantined_reader_rejects_oversized_payload() {
    let big = ContextItem {
        source_id: "w".into(),
        content: "x".repeat(70 * 1024),
        trust: TrustClass::External,
        estimated_tokens: 100,
    };
    assert!(QuarantinedReader::extract_typed_json::<serde_json::Value>(&big).is_err());
}

#[test]
fn edge_37_quarantined_reader_rejects_malformed_json() {
    let bad = ContextItem {
        source_id: "w".into(),
        content: "not json".into(),
        trust: TrustClass::External,
        estimated_tokens: 2,
    };
    assert!(QuarantinedReader::extract_typed_json::<serde_json::Value>(&bad).is_err());
}

#[test]
fn edge_38_context_builder_prioritized_excludes_external_when_quarantined() {
    let items = vec![
        ContextItem {
            source_id: "ext".into(),
            content: "untrusted".into(),
            trust: TrustClass::External,
            estimated_tokens: 10,
        },
        ContextItem {
            source_id: "op".into(),
            content: "operator".into(),
            trust: TrustClass::Operator,
            estimated_tokens: 10,
        },
    ];
    let pkg = ContextBuilder::new(100)
        .build_prioritized(items, false)
        .unwrap();
    assert_eq!(pkg.items.len(), 1);
    assert_eq!(pkg.effective_trust, TrustClass::Operator);
}

#[test]
fn edge_39_semantic_index_removes_deleted_symbols_on_update() {
    let mut files = BTreeMap::new();
    files.insert("a.rs".into(), "pub fn old_fn() {}\n".into());
    let mut idx = SemanticIndex::rebuild_from_sources(&files);
    idx.update_file("a.rs", "pub fn new_fn() {}\n");
    assert!(idx.query("old_fn").is_empty());
    assert_eq!(idx.query("new_fn").len(), 1);
}

#[test]
fn edge_40_holdout_evaluator_enforces_exact_probe_limit() {
    let mut eval = HoldoutEvaluator::new(0.8, 1);
    let a = AgentId::new();
    assert!(eval.evaluate_candidate(a, 0.9).unwrap());
    assert_eq!(
        eval.evaluate_candidate(a, 0.9).unwrap_err().class,
        ErrorClass::QuotaExceeded
    );
}

#[test]
fn edge_41_evolution_rejects_capability_expansion() {
    let base = Architecture {
        id: quartz_types::ArchitectureId::new(),
        version: "1".into(),
        model_provider: "p".into(),
        model_name: "m".into(),
        planner: PlannerStrategy::Adaptive,
        memory: MemoryStrategy::Hybrid,
        context_policy: ContextPolicy::default(),
        execution_policy: ExecutionPolicy::default(),
        required_capabilities: BTreeSet::new(),
        resource_request: ResourceBudget::default(),
        requested_tier: SecurityTier::Standard,
        role_profile: "r".into(),
    };
    let mut cand = base.clone();
    cand.required_capabilities
        .insert(CapabilityOp::ShellExecute);
    assert_eq!(
        promote_candidate(&base, &cand, true, true)
            .unwrap_err()
            .class,
        ErrorClass::PromotionDenied
    );
}

#[test]
fn edge_42_evolution_blocks_promotion_when_deterministic_checks_fail() {
    let base = Architecture {
        id: quartz_types::ArchitectureId::new(),
        version: "1".into(),
        model_provider: "p".into(),
        model_name: "m".into(),
        planner: PlannerStrategy::Adaptive,
        memory: MemoryStrategy::Hybrid,
        context_policy: ContextPolicy::default(),
        execution_policy: ExecutionPolicy::default(),
        required_capabilities: BTreeSet::new(),
        resource_request: ResourceBudget::default(),
        requested_tier: SecurityTier::Standard,
        role_profile: "r".into(),
    };
    assert!(promote_candidate(&base, &base, false, true).is_err());
}

#[test]
fn edge_43_tuf_threshold_rejects_expired_root() {
    let k1 = SigningKey::from_bytes(&[1u8; 32]);
    let k2 = SigningKey::from_bytes(&[2u8; 32]);
    let vks = vec![k1.verifying_key(), k2.verifying_key()];
    let root = TufRoot {
        version: 1,
        threshold: 2,
        key_holders: vec!["h1".into(), "h2".into()],
        signatures_present: 2,
        expires_at: Utc::now() - Duration::seconds(10),
    };
    let payload = serde_json::to_vec(&root).unwrap();
    let sigs = vec![(0, k1.sign(&payload)), (1, k2.sign(&payload))];
    assert_eq!(
        verify_threshold_tuf_root(&root, &vks, &sigs)
            .unwrap_err()
            .class,
        ErrorClass::CapabilityExpired
    );
}

#[test]
fn edge_44_tuf_threshold_rejects_duplicate_signer_index() {
    let k1 = SigningKey::from_bytes(&[1u8; 32]);
    let k2 = SigningKey::from_bytes(&[2u8; 32]);
    let vks = vec![k1.verifying_key(), k2.verifying_key()];
    let root = TufRoot {
        version: 1,
        threshold: 2,
        key_holders: vec!["h1".into(), "h2".into()],
        signatures_present: 2,
        expires_at: Utc::now() + Duration::days(1),
    };
    let payload = serde_json::to_vec(&root).unwrap();
    let sig = k1.sign(&payload);
    assert!(verify_threshold_tuf_root(&root, &vks, &[(0, sig), (0, sig)]).is_err());
}

#[test]
fn edge_45_sbom_from_cargo_lock_handles_workspace_and_checksummed_pkgs() {
    let lock = "[[package]]\nname = \"a\"\nversion = \"1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"2.0\"\nchecksum = \"cafe\"\n";
    let sbom = SbomManifest::from_cargo_lock(lock);
    assert_eq!(sbom.components.len(), 2);
    assert_eq!(sbom.components[0].sha256, "workspace-local");
    assert_eq!(sbom.components[1].sha256, "cafe");
}

// 47-50: Restore Verification & Distro Portability
#[test]
fn edge_47_t2_helper_rejects_unsigned_bundle() {
    let pol = PolicyService::new_software();
    let helper = quartz_privileged_helpers::T2PrivilegedHelper::new(pol.verifying_key());
    let dom = DomainId::new();
    let mut bundle = pol
        .compile_policy_bundle(
            dom,
            ObjectGeneration::INITIAL,
            SecurityTier::Standard,
            ResourceBudget::default(),
            false,
            Vec::new(),
        )
        .unwrap();
    bundle.signature_hex = "00".repeat(64);
    assert!(
        helper
            .execute_typed_op(
                PrivilegeTier::T1,
                &bundle,
                quartz_privileged_helpers::T2Operation::SetupNamespaces { domain_id: dom },
            )
            .is_err()
    );
}

#[test]
fn edge_48_workspace_snapshot_and_selective_restore_removes_tamper() {
    let dir = std::env::temp_dir().join(format!("quartz-e48-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let owner = PrincipalId::new();
    let exec_id = ExecutionId::new();
    let wks = quartz_workspace::Workspace::new(owner, dir.join("wks"), 4096).unwrap();
    wks.write_file(
        owner,
        exec_id,
        "config.txt",
        b"trusted-v1",
        quartz_workspace::MergePolicy::AutoScratch,
    )
    .unwrap();
    let mut mgr = quartz_recovery::RecoveryManager::open(dir.join("snapshots.db")).unwrap();
    let snap = mgr
        .capture_snapshot(
            &wks,
            owner,
            DomainId::new(),
            ObjectGeneration::INITIAL,
            quartz_recovery::SnapshotConsistency::Quiesced,
            10,
            &["config.txt"],
            Vec::new(),
        )
        .unwrap();
    wks.write_file(
        owner,
        exec_id,
        "config.txt",
        b"corrupted2",
        quartz_workspace::MergePolicy::AutoScratch,
    )
    .unwrap();
    mgr.selective_restore(
        snap.id,
        &wks,
        owner,
        exec_id,
        &["config.txt"],
        quartz_types::RevocationEpoch::INITIAL.next(),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(dir.join("wks/config.txt")).unwrap(),
        b"trusted-v1"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edge_49_service_units_include_quartz_slice_and_apparmor() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let slice = std::fs::read_to_string(repo.join("system/service-units/quartz.slice")).unwrap();
    assert!(slice.contains("Delegate=cpu memory pids io"));
    let aa = std::fs::read_to_string(repo.join("system/service-units/apparmor-quartz")).unwrap();
    assert!(aa.contains("userns,"));
}
