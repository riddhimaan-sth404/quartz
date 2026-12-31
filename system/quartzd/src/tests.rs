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
    let record = daemon
        .domains
        .create_and_prepare(&daemon.backend, spec)
        .unwrap();
    let ops = |op| [op].into_iter().collect();

    let alice_token = daemon
        .policy
        .mint_root_token(
            alice.id,
            ops(CapabilityOp::DomainInspect),
            chrono::Duration::minutes(5),
            None,
        )
        .unwrap();
    assert!(
        daemon
            .handle_request(inspect_request(&alice, 1000, alice_token, record.id))
            .is_ok()
    );

    let bob_token = daemon
        .policy
        .mint_root_token(
            bob.id,
            ops(CapabilityOp::DomainInspect),
            chrono::Duration::minutes(5),
            None,
        )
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
                    let Ok(req) = serde_json::from_slice::<WireT1SignedBundleRequest>(&buf) else {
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
) -> (
    QuartzDaemon<FakeDomainBackend>,
    DomainRecord,
    FakeDomainBackend,
) {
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
    assert!(
        !recorded
            .iter()
            .any(|o| o == "FreezeDomain { freeze: false }")
    );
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
    assert!(
        res.is_err(),
        "quarantine must fail if containment policy cannot apply"
    );
    let after = daemon.domains.get(record.id).unwrap();
    assert_eq!(after.actual_state, quartz_domain::DomainState::Quarantined);
    let recorded = ops.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|o| o.starts_with("FreezeDomain { freeze: true }"))
    );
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
    assert_eq!(
        kill_positions.len(),
        2,
        "both identities must be killed: {recorded:?}"
    );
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
    assert!(
        recorded
            .iter()
            .any(|op| op.starts_with("ApplyNetworkPolicy"))
    );
    assert!(
        recorded
            .iter()
            .any(|op| op == "FreezeDomain { freeze: false }")
    );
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

#[test]
fn verified_rollback_queues_only_affected_domain_for_clean_restart() {
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let dir = std::env::temp_dir().join(format!(
        "quartz-daemon-restart-{}-{}",
        std::process::id(),
        DomainId::new()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (mut daemon, record, _backend) = test_daemon_with_socket(&dir);
    let (_ops, stop, handle) = start_fake_t2(daemon.t2_socket_path().to_path_buf(), None);

    daemon.register_domain_entrypoint(
        record.id,
        DomainEntrypoint {
            command: vec!["/usr/bin/agent".into()],
            cwd: Some(std::path::PathBuf::from("/workspace")),
            auto_restart: true,
        },
    );
    let violation = monitor::AgentViolation::RootEscalation {
        pid: 4242,
        starttime_ticks: 999,
        domain_id: record.id,
        uid: 0,
        euid: 0,
    };
    let restored = daemon
        .handle_agent_violation(&violation, CorrelationId::new())
        .unwrap();
    assert_eq!(restored.actual_state, quartz_domain::DomainState::Ready);

    let pending = daemon.take_pending_restarts();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, record.id);
    assert_eq!(pending[0].1.command, vec!["/usr/bin/agent"]);
    assert!(daemon.take_pending_restarts().is_empty());

    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
