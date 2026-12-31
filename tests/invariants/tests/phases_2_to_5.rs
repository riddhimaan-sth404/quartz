//! Phase 2–5 integration & invariant tests:
//! - Phase 2: Linux SO_PEERCRED + pidfd_open live peer verification, egress proxy allow-list
//! - Phase 3: Workspace path/symlink boundary, quotas, ChangeSet merge gates
//! - Phase 4: Content-addressed ArtifactStore, trust vs digest, host-vs-project isolation
//! - Phase 5: Generations, Saga transactions + compensation, selective restore + external effects

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use quartz_artifact::{ArtifactKind, ArtifactStore, TrustStatus};
use quartz_backend::egress::{EgressAllowRule, EgressProxyGate, EgressProxyPolicy};
use quartz_core::ContentDigest;
use quartz_generation::GenerationManager;
use quartz_package::{EnvironmentManager, PackageLayer, PackageRef};
use quartz_recovery::{
    ExternalEffectRecord, PersistenceClassifier, RecoveryManager, RetentionTier,
    SnapshotConsistency,
};
use quartz_transaction::{OperationGuarantee, TransactionManager, TransactionState};
use quartz_types::{
    DomainId, ErrorClass, ExecutionId, ExternalEffectClass, ObjectGeneration, PrincipalId,
    RevocationEpoch,
};
use quartz_workspace::{ChangeSetRegistry, ChangeSetStatus, MergePolicy, Workspace};
use rand::rngs::OsRng;

/// Phase 2: Per-Domain egress proxy default-deny, loopback denial, and allow-list.
#[test]
fn phase2_egress_proxy_policy() {
    let mut methods = BTreeSet::new();
    methods.insert("GET".to_string());
    let policy = EgressProxyPolicy {
        allow_rules: vec![EgressAllowRule {
            host: "api.example.org".into(),
            port: 443,
            allowed_methods: methods,
        }],
        ..Default::default()
    };
    let gate = EgressProxyGate::new(policy);

    // Allowed host + method succeeds
    gate.check_request("api.example.org", 443, "GET", 128)
        .unwrap();

    // Disallowed HTTP method denied
    let err = gate
        .check_request("api.example.org", 443, "POST", 128)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // Host loopback denied
    let err = gate
        .check_request("127.0.0.1", 8080, "GET", 128)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // Non-allowlisted DNS resolver denied
    let err = gate.check_dns_resolver("8.8.8.8:53").unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);
}

/// Phase 1-2 (Linux-only): Real Unix domain socket `SO_PEERCRED` + `pidfd_open` verification.
#[cfg(target_os = "linux")]
#[test]
fn phase2_linux_so_peercred_and_pidfd() {
    use quartz_api::ipc_linux::extract_live_peer_credentials;
    use std::os::unix::net::UnixStream;

    let (a, _b) = UnixStream::pair().unwrap();
    let creds = extract_live_peer_credentials(&a).unwrap();
    creds.validate_live().unwrap();
    assert_eq!(creds.pid, std::process::id());
    assert!(creds.live_pidfd_verified);
}

/// Phase 3: Workspace path boundary, quota enforcement, and ChangeSet merge policies.
#[test]
fn phase3_workspace_boundary_and_changesets() {
    let dir = std::env::temp_dir().join(format!("quartz_wks_{}", ExecutionId::new()));
    let owner = PrincipalId::new();
    let other = PrincipalId::new();
    let exec_id = ExecutionId::new();

    let wks = Workspace::new(owner, &dir, 64).unwrap();

    // Path traversal outside workspace MUST fail
    let err = wks.resolve_safe_path("../outside.txt").unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // Unauthorized caller cannot write
    let err = wks
        .write_file(
            other,
            exec_id,
            "notes.txt",
            b"hello",
            MergePolicy::AutoScratch,
        )
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // Exceeding quota MUST fail
    let big = vec![b'x'; 128];
    let err = wks
        .write_file(owner, exec_id, "big.bin", &big, MergePolicy::AutoScratch)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::QuotaExceeded);

    // Valid write produces a ChangeSet gated by TestGated policy
    let cs = wks
        .write_file(
            owner,
            exec_id,
            "src/main.rs",
            b"fn main() {}",
            MergePolicy::TestGated,
        )
        .unwrap();
    let cs_id = cs.id;
    let mut reg = ChangeSetRegistry::default();
    reg.register(cs);

    // Cannot merge before tests pass
    let err = reg.try_merge(cs_id).unwrap_err();
    assert_eq!(err.class, ErrorClass::VerificationFailed);

    reg.mark_tests_passed(cs_id).unwrap();
    let merged = reg.try_merge(cs_id).unwrap();
    assert_eq!(merged.status, ChangeSetStatus::Merged);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Phase 4: Immutable ArtifactStore, trust != digest, and host-vs-project isolation.
#[test]
fn phase4_artifacts_and_environment_isolation() {
    let producer = PrincipalId::new();
    let key = SigningKey::generate(&mut OsRng);
    let mut store = ArtifactStore::new();

    let art = store.publish(
        ArtifactKind::Package,
        "1.0.0",
        producer,
        b"quartz-pkg-bytes",
        vec![],
        vec![],
        Some(&key),
    );
    // Digest exists, but trust starts Untrusted
    assert_eq!(art.trust_status, TrustStatus::Untrusted);

    // Verify signature promotes trust to Verified
    let verified = store.verify(art.id, &key.verifying_key()).unwrap();
    assert_eq!(verified.trust_status, TrustStatus::Verified);
    let pkg_ref = PackageRef {
        name: "ripgrep".into(),
        version: "14.1".into(),
        artifact_id: verified.id,
        digest: verified.digest.clone(),
    };

    let mut envs = EnvironmentManager::new();
    let host_env = envs
        .create_environment(
            &store,
            "host-base",
            PackageLayer::HostSystem,
            vec![],
            BTreeMap::new(),
        )
        .unwrap();
    let proj_env = envs
        .create_environment(
            &store,
            "proj-a",
            PackageLayer::ProjectOrAgent,
            vec![],
            BTreeMap::new(),
        )
        .unwrap();

    // Project package mutation cannot target HostSystem
    let err = envs
        .add_project_package(&store, host_env.id, pkg_ref.clone())
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // Project package mutation succeeds on ProjectOrAgent
    let updated = envs
        .add_project_package(&store, proj_env.id, pkg_ref)
        .unwrap();
    assert_eq!(updated.packages.len(), 1);
}

/// Phase 5: Immutable generations, Saga compensation, selective restore, and external effects.
#[test]
fn phase5_generations_transactions_and_recovery() {
    // 1. Generations
    let mut gens = GenerationManager::new();
    let g1 = gens.publish_candidate(
        None,
        vec![ContentDigest::from_bytes(b"g1")],
        ContentDigest::from_bytes(b"cfg1"),
    );
    assert_eq!(
        gens.promote(g1.id).unwrap_err().class,
        ErrorClass::PromotionDenied
    );
    gens.mark_verified(g1.id).unwrap();
    gens.promote(g1.id).unwrap();

    let g2 = gens.publish_candidate(
        Some(g1.id),
        vec![ContentDigest::from_bytes(b"g2")],
        ContentDigest::from_bytes(b"cfg2"),
    );
    gens.mark_verified(g2.id).unwrap();
    gens.promote(g2.id).unwrap();
    assert_eq!(gens.active().unwrap().id, g2.id);

    // Rollback to g1
    gens.rollback_to(g1.id).unwrap();
    assert_eq!(gens.active().unwrap().id, g1.id);

    // 2. Saga transaction compensation
    let mut txs = TransactionManager::new();
    let tx = txs.begin(
        "deploy-domain",
        vec![
            ("alloc-workspace", OperationGuarantee::Compensatable),
            ("notify-external", OperationGuarantee::BestEffort),
        ],
    );
    txs.mark_step_completed(tx.id, 0).unwrap();
    txs.mark_step_completed(tx.id, 1).unwrap();
    let failed = txs.fail_and_compensate(tx.id, "injected crash").unwrap();
    // BestEffort step cannot be automatically compensated => RecoveryRequired
    assert_eq!(failed.state, TransactionState::RecoveryRequired);

    // 3. Selective snapshot & restore + external effects (INV-16, INV-17)
    let dir = std::env::temp_dir().join(format!("quartz_rec_{}", ExecutionId::new()));
    let owner = PrincipalId::new();
    let exec_id = ExecutionId::new();
    let mut wks = Workspace::new(owner, dir.join("workspace"), 4096).unwrap();
    let reader = PrincipalId::new();
    wks.shared_readers.insert(reader);

    wks.write_file(
        owner,
        exec_id,
        "important.txt",
        b"v1",
        MergePolicy::AutoScratch,
    )
    .unwrap();
    wks.write_file(
        owner,
        exec_id,
        "user_newer.txt",
        b"keep-me",
        MergePolicy::AutoScratch,
    )
    .unwrap();

    let db = dir.join("snapshots.db");
    let mut rec = RecoveryManager::open(&db).unwrap();
    let snap = rec
        .capture_snapshot(
            &wks,
            reader,
            DomainId::new(),
            ObjectGeneration::INITIAL,
            SnapshotConsistency::Quiesced,
            10,
            &["important.txt"],
            vec![ExternalEffectRecord {
                description: "git push origin main".into(),
                effect_class: ExternalEffectClass::ExternalIrreversible,
            }],
        )
        .unwrap();
    drop(rec);
    let rec = RecoveryManager::open(&db).unwrap();

    // Corrupt important.txt, then selectively restore only important.txt
    wks.write_file(
        owner,
        exec_id,
        "important.txt",
        b"corrupted",
        MergePolicy::AutoScratch,
    )
    .unwrap();
    let denied = rec
        .selective_restore(
            snap.id,
            &wks,
            reader,
            exec_id,
            &["important.txt"],
            RevocationEpoch::INITIAL.next(),
        )
        .unwrap_err();
    assert_eq!(denied.class, ErrorClass::Unauthorized);
    assert_eq!(wks.read_file(owner, "important.txt").unwrap(), b"corrupted");
    let missing = rec
        .selective_restore(
            snap.id,
            &wks,
            owner,
            exec_id,
            &["important.txt", "missing.txt"],
            RevocationEpoch::INITIAL.next(),
        )
        .unwrap_err();
    assert_eq!(missing.class, ErrorClass::ObjectNotFound);
    assert_eq!(wks.read_file(owner, "important.txt").unwrap(), b"corrupted");

    let outcome = rec
        .selective_restore(
            snap.id,
            &wks,
            owner,
            exec_id,
            &["important.txt"],
            RevocationEpoch::INITIAL.next(),
        )
        .unwrap();

    assert_eq!(wks.read_file(owner, "important.txt").unwrap(), b"v1");
    assert_eq!(wks.read_file(owner, "user_newer.txt").unwrap(), b"keep-me");
    assert!(!outcome.grants_reissued);
    assert_eq!(outcome.irreversible_external_effects.len(), 1);

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::symlink;
        let outside = dir.join("outside");
        std::fs::write(&outside, b"outside").unwrap();
        symlink(&outside, wks.root_path.join("outside-link")).unwrap();
        std::fs::hard_link(&outside, wks.root_path.join("outside-hard-link")).unwrap();
        for link in ["outside-link", "outside-hard-link"] {
            assert_eq!(
                wks.read_file(owner, link).unwrap_err().class,
                ErrorClass::Unauthorized
            );
            assert_eq!(
                wks.write_file(owner, exec_id, link, b"replace", MergePolicy::AutoScratch)
                    .unwrap_err()
                    .class,
                ErrorClass::Unauthorized,
            );
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
        wks.write_file(
            owner,
            exec_id,
            "nested/path/file",
            b"value",
            MergePolicy::AutoScratch,
        )
        .unwrap();
        assert_eq!(wks.read_file(owner, "nested/path/file").unwrap(), b"value");
    }

    // 4. Advisory persistence classifier degrades to FrequentSnapshot on drift (§14.7)
    let drifted = PersistenceClassifier {
        model_version: "lgbm-v0.1".into(),
        holdout_accuracy: 0.50,
        min_accuracy_threshold: 0.85,
    };
    assert_eq!(
        drifted.classify_metadata(500 * 1024 * 1024, true),
        RetentionTier::FrequentSnapshot
    );

    let _ = std::fs::remove_dir_all(&dir);
}
