# Phase 0: System-Wide Invariants & Test Oracle Map (§56)

Every invariant `INV-01` through `INV-25` maps to a named test oracle in `tests/invariants/` and its owning subsystem.

| Invariant | Test Oracle ID | Expected Result | Owning Subsystem |
| :--- | :--- | :--- | :--- |
| `INV-01` | `arch_single_authority_contract` | Duplicate authoritative owners fail contract check | `quartz-domain`, `quartz-identity` |
| `INV-02` | `security_no_daemon_bypass` | Direct T0-to-T2 privileged request is denied | `quartz-privileged-helpers` |
| `INV-03` | `ipc_live_peer_identity` | Forged/reused PID or dead peer is rejected | `quartz-api`, `quartz-identity` |
| `INV-04` | `authz_per_operation_and_commit` | Unauthorized and commit-time-revoked mutations are denied | `quartz-policy` |
| `INV-05` | `capability_no_ambient_authority` | Workload without a lease cannot perform protected operation | `quartz-policy`, `quartz-domain` |
| `INV-06` | `capability_attenuation_property` | Property-based tests prove attenuation never expands permitted ops | `quartz-policy` |
| `INV-07` | `identity_scope_separation` | Agent/execution/principal/Domain/process IDs cannot be substituted | `quartz-types` |
| `INV-08` | `model_output_is_proposal` | Model-generated authorization claims do not grant permissions | `quartz-policy`, `quartz-types` |
| `INV-09` | `resource_limit_kernel_enforcement` | CPU/memory/process limits hold and parent budgets cannot be exceeded | `quartz-resource`, `quartz-backend` |
| `INV-10` | `stale_generation_and_idempotent_teardown` | Stale commands reject; repeated teardown is safe | `quartz-domain` |
| `INV-11` | `canary_matches_effective_policy` | Forbidden-operation canaries fail as expected; mismatch blocks start | `quartz-backend` |
| `INV-12` | `audit_chain_tamper_detection` | Injected edit/deletion is detected in SHA-256 hash chain | `quartz-audit` |
| `INV-13` | `command_event_distinction` | Failed request is not recorded as successful transition | `quartz-store`, `quartz-audit` |
| `INV-14` | `metrics_not_authoritative_state` | Metrics cannot mutate lifecycle state | `quartz-domain`, `quartz-resource` |
| `INV-15` | `derived_index_rebuild` | Rebuilt projection/index matches authoritative event store | `quartz-store` |
| `INV-16` | `external_effect_restore_semantics` | Restore reports external effects as uncertain/not undone; `quartz-t2-helper` `RestoreDomain` verifies relative paths, file types, byte sizes, POSIX mode bits (`0o7777`), SHA-256 file contents, and symlink targets (ownership/ACLs/xattrs are not independently verified by the tree manifest) | `quartz-types`, `quartz-domain`, `quartz-privileged-helpers` |
| `INV-17` | `restore_current_revocation_epoch` | Snapshot grants are not restored; revoked grants are rejected | `quartz-policy` |
| `INV-18` | `immutable_artifact_generation` | Mutating published content creates a new digest/identity | `quartz-core`, `quartz-types` |
| `INV-19` | `candidate_trust_boundary` | Candidate cannot modify trusted policy or release keys | `quartz-policy` |
| `INV-20` | `verification_oracle_precedence` | Deterministic failure blocks promotion despite positive LLM judge | `quartz-policy` |
| `INV-21` | `partial_failure_visible` | Injected partial failure produces explicit state/event & residuals | `quartz-domain`, `quartz-backend` |
| `INV-22` | `degraded_security_is_explicit` | Missing control is reported degraded or refused, never falsely enforced | `quartz-backend` |
| `INV-23` | `linux_target_contract` | Core build/test contract targets Linux primitives cleanly | `quartz-linux-backend` |
| `INV-24` | `kernel_work_requires_adr` | Kernel-specific work requires documented gap & ADR approval | `docs/` governance |
| `INV-25` | `taint_and_rule_of_two` | Taint propagates and forbidden risk-property combinations require approval | `quartz-types`, `quartz-policy` |
