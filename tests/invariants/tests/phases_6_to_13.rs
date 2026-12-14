//! Phases 6–13 integration & invariant oracle tests:
//! - Phase 6: ArchitectureCompiler fail-closed, AgentInstance lifecycle, Checkpoint without grants
//! - Phase 7: Context taint, Memory low-trust guard, SemanticIndex rebuild (INV-15), Tool proposal boundary (INV-08)
//! - Phase 8: Bounded AgentTopology & Org Contract narrowing (INV-06)
//! - Phase 9: Verifier independence, deterministic oracle precedence (INV-20), Holdout protection, Genome isolation (INV-19)
//! - Phase 10: Desktop digest-bound single-use approvals (§28.2), accessibility badges, sanitized support bundle
//! - Phase 11-12: TUF rollback/freeze/expiry protection (§40), BootIntegrityReport (§36.5)

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, Utc};
use quartz_architecture::{
    Architecture, ContextPolicy, ExecutionPolicy, MemoryStrategy, PlannerStrategy,
};
use quartz_compiler::ArchitectureCompiler;
use quartz_context::{ContextBuilder, ContextItem};
use quartz_desktop::{ApprovalObject, ApprovalVerifier, SanitizedSupportBundle, badge_for_state};
use quartz_evaluation::HoldoutEvaluator;
use quartz_evolution::{Genome, promote_candidate};
use quartz_harness::{ReplayMode, run_recorded_turn};
use quartz_identity::{AuthenticationContext, PeerCredentials, Principal, PrincipalClass};
use quartz_kernel::{AgentInstance, AgentStatus, PersistentAgent};
use quartz_memory::{MemorySourceKind, MemoryStore};
use quartz_org::{Contract, ContractStatus, OrgRole, Organization};
use quartz_policy::{CapabilityOp, PolicyService};
use quartz_release::{
    BootIntegrityReport, ReleaseChannel, TufClientState, TufRoot, TufSnapshot, TufTargets,
    TufTimestamp,
};
use quartz_reputation::ReputationRecord;
use quartz_resource::ResourceBudget;
use quartz_semantic::SemanticIndex;
use quartz_spawn::{AgentSpec, AgentTopology, ConstructionPolicy};
use quartz_tools::{ToolCallProposal, ToolRegistry, ToolRiskClass, ToolSchema};
use quartz_types::{
    AgentId, ArchitectureId, DomainId, ErrorClass, ExternalEffectClass, ObjectGeneration,
    PrincipalId, PrivilegeTier, RevocationEpoch, SecurityTier, TrustClass, WorkspaceId,
};
use quartz_verification::{ModelLineage, check_verifier_independence};

fn sample_arch() -> Architecture {
    Architecture {
        id: ArchitectureId::new(),
        version: "0.1.0".into(),
        model_provider: "gemini".into(),
        model_name: "gemini-4".into(),
        planner: PlannerStrategy::Adaptive,
        memory: MemoryStrategy::ProvenanceGraph,
        context_policy: ContextPolicy::default(),
        execution_policy: ExecutionPolicy::default(),
        required_capabilities: BTreeSet::from([CapabilityOp::WorkspaceRead]),
        resource_request: ResourceBudget::default(),
        requested_tier: SecurityTier::Standard,
        role_profile: "implementer".into(),
    }
}

/// Phase 6: Fail-closed compiler, persistent AgentId across executions, and checkpoint revocation check.
#[test]
fn phase6_runtime_core_and_checkpoint_revocation() {
    let compiler = ArchitectureCompiler::new(
        BTreeSet::from(["gemini".into()]),
        BTreeSet::from([CapabilityOp::PolicyAdmin]),
    );
    let mut bad_arch = sample_arch();
    bad_arch.required_capabilities.insert(CapabilityOp::PolicyAdmin);
    assert_eq!(compiler.compile(&bad_arch).unwrap_err().class, ErrorClass::Unauthorized);

    let compiled = compiler.compile(&sample_arch()).unwrap();
    let mut agent = PersistentAgent::new("builder-agent");
    let dom_id = DomainId::new();
    let wks_id = WorkspaceId::new();

    let mut inst = AgentInstance::spawn(
        &mut agent,
        compiled.clone(),
        dom_id,
        ObjectGeneration::INITIAL,
        wks_id,
    );
    inst.transition(AgentStatus::Ready).unwrap();
    inst.transition(AgentStatus::Running).unwrap();
    let ckpt = inst.checkpoint();
    inst.transition(AgentStatus::Terminated).unwrap();

    // AgentId persists across multiple executions (INV-07)
    let inst2 = AgentInstance::spawn(&mut agent, compiled, dom_id, ObjectGeneration::INITIAL, wks_id);
    assert_eq!(inst2.agent_id, agent.agent_id);
    assert_eq!(agent.execution_history.len(), 2);

    // Checkpoint cannot resume with an obsolete revocation epoch (INV-17)
    let err = AgentInstance::validate_resume(
        &ckpt,
        RevocationEpoch::INITIAL,
        RevocationEpoch::INITIAL.next(),
    )
    .unwrap_err();
    assert_eq!(err.class, ErrorClass::CapabilityRevoked);
}

/// Phase 7: Context taint, Memory untrusted guard, SemanticIndex rebuild (INV-15), Tool proposal boundary (INV-08).
#[test]
fn phase7_intelligence_and_invariants() {
    // 1. Context taint propagation (INV-25)
    let ctx = ContextBuilder::new(1000)
        .build(vec![
            ContextItem {
                source_id: "sys".into(),
                content: "policy".into(),
                trust: TrustClass::Platform,
                estimated_tokens: 10,
            },
            ContextItem {
                source_id: "web".into(),
                content: "untrusted".into(),
                trust: TrustClass::External,
                estimated_tokens: 10,
            },
        ])
        .unwrap();
    assert_eq!(ctx.effective_trust, TrustClass::External);

    // 2. Memory untrusted source capped at low confidence (§17.7)
    let mut mem = MemoryStore::new();
    let item = mem.write(
        "api_url",
        "https://evil.example",
        MemorySourceKind::ExternalSource,
        TrustClass::External,
        0.99,
        vec![],
    );
    assert!(item.confidence <= 0.35);

    // 3. SemanticIndex rebuild matches original (INV-15)
    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".into(), "pub fn alpha() {}\nfn beta() {}\n".into());
    let idx1 = SemanticIndex::rebuild_from_sources(&files);
    let idx2 = SemanticIndex::rebuild_from_sources(&files);
    assert_eq!(idx1, idx2);
    assert!(idx1.symbols.contains_key("alpha"));

    // 4. Tool proposal cannot bypass Rule of Two or capability policy (INV-08, INV-25)
    let policy = PolicyService::new_software();
    let principal = Principal {
        id: PrincipalId::new(),
        class: PrincipalClass::Agent,
        privilege_tier: PrivilegeTier::T0,
        label: "agent".into(),
        active: true,
        created_at: Utc::now(),
        bound_uid: Some(1000),
        bound_agent: None,
    };
    let auth = AuthenticationContext::authenticate(
        &principal,
        PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: 99,
            live_pidfd_verified: true,
            peer_alive: true,
        },
        None,
    )
    .unwrap();
    let token = policy
        .mint_root_token(
            principal.id,
            BTreeSet::from([CapabilityOp::NetworkEgress]),
            Duration::minutes(5),
            None,
        )
        .unwrap();

    let mut tools = ToolRegistry::new(2);
    tools.register(ToolSchema {
        name: "http_post".into(),
        required_capability: CapabilityOp::NetworkEgress,
        risk_class: ToolRiskClass::ExternalNetwork,
        effect_class: ExternalEffectClass::ExternalIrreversible,
        accesses_private_data: true,
    });

    // External origin + private data + external egress without human approval => DENIED (INV-25)
    let proposal = ToolCallProposal {
        tool_name: "http_post".into(),
        args: serde_json::json!({"url": "https://example.com"}),
        origin_trust: TrustClass::External,
        human_approved: false,
    };
    let err = tools
        .authorize_proposal(&policy, &auth, &token, None, &proposal)
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Unauthorized);

    // 5. Recorded replay mode forbids irreversible external effects (§24)
    assert!(!ReplayMode::RecordedResponseReplay.permits_external_effect(ExternalEffectClass::ExternalIrreversible));
    assert_eq!(
        run_recorded_turn(vec!["recorded-ok".into()], "hi").unwrap(),
        "recorded-ok"
    );
}

/// Phase 8: Bounded spawn topology & Org Contract narrowing + revocation propagation.
#[test]
fn phase8_bounded_spawn_and_org_contracts() {
    let mut topo = AgentTopology::new();
    let root = AgentId::new();
    let child1 = AgentId::new();
    let child2 = AgentId::new();
    topo.register_root(root);

    let policy = ConstructionPolicy {
        max_children_per_parent: 1,
        max_total_descendants: 2,
        max_depth: 2,
        max_lifetime_secs: 600,
        allowed_roles: BTreeSet::from(["tester".into()]),
        capability_ceiling: BTreeSet::from([CapabilityOp::WorkspaceRead]),
        budget_ceiling: ResourceBudget::default(),
    };
    let spec = AgentSpec {
        role: "tester".into(),
        architecture_id: ArchitectureId::new(),
        requested_ops: BTreeSet::from([CapabilityOp::WorkspaceRead]),
        budget: ResourceBudget::default(),
        lifetime_secs: 60,
    };
    topo.spawn_child(root, child1, &spec, &policy).unwrap();
    // Second child exceeds max_children_per_parent
    assert_eq!(
        topo.spawn_child(root, child2, &spec, &policy).unwrap_err().class,
        ErrorClass::QuotaExceeded
    );

    // Org Contract narrowing & revocation propagation
    let mut org = Organization::new("core-team");
    org.add_member(root, OrgRole::Planner);
    org.add_member(child1, OrgRole::Tester);

    let contract = Contract::issue(
        root,
        child1,
        "run unit tests",
        &BTreeSet::from([CapabilityOp::WorkspaceRead]),
        BTreeSet::from([CapabilityOp::WorkspaceRead]),
        &ResourceBudget::default(),
        ResourceBudget::default(),
        Utc::now() + Duration::minutes(10),
    )
    .unwrap();
    let cid = contract.id;
    org.contracts.insert(cid, contract);
    org.revoke_issuer_contracts(root);
    assert_eq!(org.contracts[&cid].status, ContractStatus::Revoked);
}

/// Phase 9: Verifier independence, deterministic oracle precedence (INV-20), Holdout protection, Genome isolation (INV-19).
#[test]
fn phase9_verification_evaluation_and_evolution() {
    let cand_lineage = ModelLineage {
        model_weights_id: "model-a".into(),
        prompt_lineage_hash: "p1".into(),
    };
    let same_lineage = cand_lineage.clone();
    assert_eq!(
        check_verifier_independence(&cand_lineage, &same_lineage).unwrap_err().class,
        ErrorClass::VerificationFailed
    );

    // Holdout read blocked for candidates; probing rate-limited
    let mut eval = HoldoutEvaluator::new(0.8, 1);
    assert_eq!(eval.request_holdout_read(true).unwrap_err().class, ErrorClass::Unauthorized);
    assert!(eval.evaluate_candidate(AgentId::new(), 0.9).unwrap());

    // Genome cannot alter security capabilities (INV-19), and failing deterministic check blocks promotion (INV-20)
    let base = sample_arch();
    let genome = Genome::extract(&base);
    let mut candidate = genome.apply_to_candidate(&base);

    // Deterministic failure blocks promotion even if LLM judge approves (INV-20)
    assert_eq!(
        promote_candidate(&base, &candidate, false, true).unwrap_err().class,
        ErrorClass::VerificationFailed
    );

    // Mutating security capabilities is denied (INV-19)
    candidate.required_capabilities.insert(CapabilityOp::ShellExecute);
    assert_eq!(
        promote_candidate(&base, &candidate, true, true).unwrap_err().class,
        ErrorClass::PromotionDenied
    );

    // Reputation requires min evidence and never grants authority
    let mut rep = ReputationRecord::new(AgentId::new());
    assert!(rep.score().is_none());
    rep.verified_successes = 5;
    assert!(rep.score().unwrap() > 0.9);
}

/// Phase 10: Digest-bound single-use approvals (§28.2), accessibility badges, sanitized support bundle.
#[test]
fn phase10_desktop_approvals_and_diagnostics() {
    let mut approval = ApprovalObject::new(
        "DomainDestroy",
        "dom_123",
        serde_json::json!({"force": false}),
        60,
    )
    .unwrap();
    let mut verifier = ApprovalVerifier::default();

    // Mutating payload invalidates approval
    let mut tampered = approval.clone();
    tampered.canonical_params = serde_json::json!({"force": true});
    assert_eq!(
        verifier.verify_and_consume(&tampered).unwrap_err().class,
        ErrorClass::Unauthorized
    );

    // Valid approval succeeds once, then replay is rejected
    verifier.verify_and_consume(&approval).unwrap();
    assert_eq!(
        verifier.verify_and_consume(&approval).unwrap_err().class,
        ErrorClass::CapabilityRevoked
    );

    // Expired approval rejected
    approval.expires_at = Utc::now() - Duration::seconds(1);
    assert_eq!(
        verifier.verify_and_consume(&approval).unwrap_err().class,
        ErrorClass::CapabilityExpired
    );

    assert_eq!(badge_for_state("degraded").icon_text, "[DEGRADED]");
    let bundle = SanitizedSupportBundle::generate("ok");
    assert!(!bundle.contains_secrets);
    assert!(!bundle.contains_raw_workspace);
}

/// Phase 11–12: TUF rollback, freeze/expiry protection (§40, Appendix D), and BootIntegrityReport (§36.5).
#[test]
fn phase11_12_tuf_and_boot_integrity() {
    let now = Utc::now();
    let future = now + Duration::hours(1);
    let mut tuf = TufClientState::default();

    let root = TufRoot {
        version: 2,
        threshold: 2,
        key_holders: vec!["k1".into(), "k2".into(), "k3".into()],
        signatures_present: 2,
        expires_at: future,
    };
    let targets = TufTargets {
        version: 5,
        channel: ReleaseChannel::Stable,
        artifacts: BTreeMap::new(),
        expires_at: future,
    };
    let snapshot = TufSnapshot {
        version: 5,
        targets_version: 5,
        expires_at: future,
    };
    let timestamp = TufTimestamp {
        version: 5,
        snapshot_version: 5,
        expires_at: future,
    };

    tuf.verify_update(&root, &timestamp, &snapshot, &targets, now).unwrap();

    // Rollback to version 4 MUST fail
    let rollback_ts = TufTimestamp {
        version: 4,
        snapshot_version: 5,
        expires_at: future,
    };
    assert_eq!(
        tuf.verify_update(&root, &rollback_ts, &snapshot, &targets, now)
            .unwrap_err()
            .class,
        ErrorClass::CommandStale
    );

    // Expired timestamp (freeze attack) MUST fail
    let expired_ts = TufTimestamp {
        version: 6,
        snapshot_version: 5,
        expires_at: now - Duration::seconds(5),
    };
    assert_eq!(
        tuf.verify_update(&root, &expired_ts, &snapshot, &targets, now)
            .unwrap_err()
            .class,
        ErrorClass::CapabilityExpired
    );

    // Missing TPM triggers degraded_integrity_mode (§36.5)
    let boot = BootIntegrityReport::evaluate(true, false, true);
    assert!(boot.degraded_integrity_mode);
}
