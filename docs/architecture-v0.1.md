# **Quartz — Canonical Architecture and Implementation Plan**

**Document status:** Canonical working baseline v0.1. This is an early design document, not a release version, stable interface, or commitment that every proposed feature exists. Incompatible changes are expected during implementation; the first release-designated architecture is planned no earlier than one year after 17 October 2026\. This revision integrates the remediation and hardening mechanisms directly into the canonical plan.  
**Date:** 17 October 2026  
**Implementation target:** Linux-native platform and autonomous software runtime  
**Primary implementation language:** Rust for platform and runtime components, with other languages permitted where justified by tooling or integration needs

---

## **Document authority and purpose**

This document is the self-contained architectural and implementation baseline for Quartz v0.1. It consolidates the agent runtime specification, the Linux operating-system architecture, and the consolidated platform implementation plan. It contains the definitions, invariants, subsystem boundaries, implementation strategy, security rules, release model, and acceptance criteria required to plan and implement the system without depending on separate architecture documents.

Where older designs describe overlapping mechanisms, this document defines one authoritative interpretation. Implementation details that remain intentionally undecided are marked as decisions to be made through the architecture-freeze process; they are not permission to create competing authorities.

### **Canonical architectural statement**

**Quartz is a Linux-native autonomous computing platform. Its operating-system substrate provides authoritative identity enforcement, isolation, resource control, system state, artifact management, transactions, audit, and recovery. Its agent runtime provides intelligence, planning, memory, delegation, experimentation, and goal-directed execution. The runtime uses the substrate through explicit, authenticated, authorized interfaces; it does not replace the substrate's authority.**

### **Primary audience and design priorities**

Quartz's initial audience is developers, security researchers, and power users who run autonomous/agentic workloads and want strong, inspectable isolation rather than implicit trust in a model. Desktop polish, accessibility, and general-consumer onboarding are explicit later priorities (Phase 10+), not drivers of core architecture. Where a trade-off pits transparency/inspectability against convenience, this document resolves it toward transparency for the initial audience; convenience work is scheduled, not dropped.

### **Normative language**

- **MUST / MUST NOT**: required for correctness or security.  
- **SHOULD / SHOULD NOT**: default requirement; deviations require a recorded rationale.  
- **MAY**: optional capability.  
- **Platform authority**: the service or store that owns the authoritative state and validates transitions for a concept.  
- **Orchestration**: coordination of authorized operations; orchestration itself does not confer authority.

### **Project goals**

1. Make autonomous software executions first-class, supervised, resource-bounded workloads.  
2. Make system and project state understandable, traceable, and recoverable.  
3. Provide strong, inspectable isolation and explicit capabilities for agents and applications.  
4. Preserve a useful Linux software ecosystem while progressively providing a coherent Quartz system environment and distribution.  
5. Make agent behavior observable and verifiable through events, provenance, evidence, reproducible workspaces, and independent checks.  
6. Support persistent agents, architecture changes, delegated work, controlled experiments, and evidence-gated evolution without granting them implicit system authority.  
7. Keep deterministic enforcement separate from probabilistic model decisions.

### **Non-goals for the initial releases**

- A custom kernel merely for the sake of having one.  
- Immediate replacement of all Linux tooling, desktop software, package ecosystems, or system services.  
- A new general-purpose programming language.  
- Unrestricted agent self-modification or self-promotion.  
- Treating model agreement, agent reputation, or a generated explanation as proof of correctness.  
- A Windows or macOS product. Quartz is Linux-first and Linux-native; portability abstractions may still be used for testability and clean interfaces, but cross-platform products are not a roadmap objective.  
- Making every logical service a separate daemon before operational need is demonstrated.

---

# **Part I — Unified system architecture**

## **1\. Architectural principles**

### **1.1 Platform authority versus orchestration**

The Quartz platform owns authoritative definitions and transitions for Domains, principals, policies, grants, resources, artifacts, transactions, generations, system state, recovery, and platform audit. The orchestrator—primarily `quartzd`—interprets user or runtime intent, composes operations, coordinates workflows, and exposes convenient APIs.

**Orchestration is not authority.** `quartzd` MUST NOT become an unrestricted escape hatch around platform authorization. It requests state transitions through services that validate the caller, the requested operation, the target object's current generation, and the caller's effective authority.

### **1.2 Agent identity is not architecture, authority, or model identity**

These distinctions are invariants:

- `AgentId != ArchitectureId`: an agent retains its identity as its architecture evolves.  
- `Authority != Reputation`: permissions answer what an entity may do; reputation records evidence about prior performance.  
- `Agent != Model`: an LLM is a replaceable component of an agent architecture, not the agent itself.  
- `Agent != Execution`: the agent identity can outlive many individual executions.  
- `Domain != Container`: a Domain is a logical lifecycle, authority, state, and resource boundary that may be implemented by a container, a process scope, a VM, or another backend.  
- `Ownership != Access`: permission to access a resource does not transfer ownership of it.  
- `Proposal != Action`: plans, model outputs, and tool requests are untrusted proposals until validated and authorized.  
- `Snapshot != Audit`: a snapshot records state; events record transitions and observations around that state.

### **1.3 Deterministic mechanisms own enforcement**

Policy evaluation, capability compilation, process supervision, resource enforcement, lifecycle transitions, transaction commit, audit persistence, and recovery decisions MUST have deterministic rules. Models may propose goals, plans, policies, architecture changes, and explanations, but cannot bypass those mechanisms.

### **1.4 Linux first, deeper OS work only when justified**

The initial platform uses mature Linux primitives: namespaces, cgroups v2, Linux capabilities, seccomp, filesystem permissions, mount isolation, nftables or equivalent network controls, systemd integration where useful, and filesystem snapshot/copy-on-write capabilities where available. Any kernel module, eBPF subsystem, custom scheduler integration, or deeper kernel change requires a documented limitation, alternatives analysis, measurable benefit, and rollback plan.

### **1.5 One authority per concept**

Every durable concept MUST have a clearly identified authoritative owner. Caches, indexes, dashboards, summaries, project databases, and agent memory can project or interpret authoritative information but MUST NOT silently become a second source of truth.

### **1.6 Failure is a normal operating condition**

Every external action and state transition must account for timeout, cancellation, partial failure, process crash, stale requests, retries, duplicate delivery, revoked authority, resource exhaustion, and recovery. Operations should be idempotent where possible and use generation/fencing tokens where stale commands could affect newer state.

## **2\. System layers**

```
┌────────────────────────────────────────────────────────────┐
│ Quartz Experience                                           │
│ Desktop · CLI · API clients · developer tools · reports     │
├────────────────────────────────────────────────────────────┤
│ Quartz Agent Runtime                                        │
│ Planning · memory · model routing · tools · delegation      │
│ architecture · evaluation · experiments · evolution         │
├────────────────────────────────────────────────────────────┤
│ Authenticated Platform API and Policy Boundary              │
│ principals · authorization · grants · contracts · audit     │
├────────────────────────────────────────────────────────────┤
│ Quartz Platform Services                                    │
│ Domains · resources · state · transactions · artifacts      │
│ generations · recovery · package environments · supervision │
├────────────────────────────────────────────────────────────┤
│ Linux                                                       │
│ kernel · namespaces · cgroups · LSM · filesystems · network │
├────────────────────────────────────────────────────────────┤
│ Hardware                                                    │
└────────────────────────────────────────────────────────────┘
```

These are conceptual layers, not a requirement to create a process for every box. The first implementation should use a small number of processes with explicit internal interfaces. Sensitive services may be split into separately privileged processes when a concrete security or reliability boundary justifies the cost.

## **3\. Trust boundaries**

1. **Untrusted model output:** plain text, structured proposals, generated code, tool arguments, and agent-authored policy are untrusted.  
2. **Agent execution boundary:** agent code and tools run with explicitly granted capabilities and bounded resources.  
3. **Runtime boundary:** runtime services manage agent state and requests but are not inherently authorized to perform every platform operation.  
4. **Platform API boundary:** authenticates callers and evaluates authority for each operation.  
5. **Privileged platform services:** perform narrow privileged operations and enforce invariants independently of caller claims.  
6. **Linux kernel boundary:** enforces OS-level isolation and resource controls to the extent supported by the configured backend.  
7. **External effect boundary:** network services, remote APIs, shared resources, user devices, and third-party systems may not be reversible by local snapshots.  
8. **Content-injection boundary:** text, code, and data an agent *reads* (web pages, files, repository contents, tool output, other agents' messages) are untrusted content, not instructions. Directives embedded in ingested content MUST NOT be treated as capability requests, policy changes, or authorization; context construction (§22) must tag content provenance/trust class so the runtime and reviewers can distinguish operator intent from ingested text.

Baseline adversary classes this document assumes, pending the full threat model deliverable in §42: a malicious or compromised tool/MCP server; adversarial content ingested by an agent (indirect injection); a compromised dependency or build input; a human operator misusing local CLI/API access; a network-adjacent attacker if remote access is later enabled; and a candidate architecture or delegated agent attempting to exceed or launder its granted authority. Physical-access and nation-state-grade adversaries are out of scope for the initial releases.

A process name, executable path, environment variable, socket path, or caller-supplied `AgentId` is not sufficient proof of identity. Local IPC MUST use OS-backed peer credentials or an equivalent protected channel, then map the authenticated process principal to an authorization policy. Every privileged request must be checked against the operation, object, scope, current policy, and delegated authority. A compromised but genuine `quartzd` process must not automatically gain arbitrary rights outside its service role.

---

# **Part II — Quartz Platform**

## **4\. Platform responsibility and authoritative ownership**

The platform is the trusted system substrate. It defines and enforces:

- Principal and service identity, authentication context, authorization, capability grants, revocation, and delegation limits.  
- Domain lifecycle, actual isolation configuration, process containment, and backend reconciliation.  
- Resource requests, reservations, quotas, accounting, priorities, and enforcement.  
- Ownership, access policy, resource sharing, and state classification.  
- Workspace mounts, artifact references, package/environment boundaries, and persistent state locations.  
- Transactions, immutable generations, snapshots, recovery points, restore validation, and selective recovery.  
- Authoritative platform events, audit records, provenance links, and state transition history.  
- Platform API contracts, schema versions, compatibility guarantees, and failure semantics.

The platform does not decide an agent's long-term goal, write its reasoning strategy, choose its model solely on behalf of the agent, or treat a model-generated result as verified. Those belong to the runtime and user-facing policy.

## **5\. Core platform objects**

### **5.1 Principal**

A `Principal` is an authenticated identity participating in platform operations. Principal classes include human users, system services, runtime services, agents, executions, and externally authenticated callers where supported. Principal IDs are stable and are never reused. An agent identity is not itself a Linux process identity; a live process is bound to an execution and Domain through platform-managed records.

### **5.2 Domain**

A `Domain` is a uniquely identified, lifecycle-managed execution and authority boundary governing a set of execution contexts, a collection of mutable state, access to external resources, and enforceable policies.

A Domain is not merely a container, VM, user account, filesystem, application, or environment. It spans:

- **Execution:** processes, services, jobs, process trees, and permitted IPC relationships.  
- **Security:** filesystem, network, device, syscall, privilege, secret, and IPC policies.  
- **Resources:** CPU, memory, process count, storage, I/O, GPU and other device constraints where available.  
- **State:** private configuration, runtime state, project data, caches, snapshots, and explicit shared mounts.  
- **Identity and policy:** stable Domain ID, owner, trust state, policy, capability grants, and current generation.  
- **Lifecycle and recovery:** provisioning, ready, active, suspended, degraded, terminating, archived, and destroyed states.  
- **Audit:** requests, grants, denials, commands, transitions, observed side effects, and recovery records.

Recommended lifecycle:

```
Defined → Provisioning → Ready → Active ↔ Suspended
                                ↘ Degraded
Any live state → Terminating → Archived or Destroyed
```

Transitions are validated and recorded. Invalid transitions are rejected. Commands target a Domain ID and generation; stale commands are rejected. Destruction is idempotent and must account for descendants, cgroups, mounts, network resources, file descriptors, and orphan cleanup.

### **5.3 Resource**

A `Resource` is a managed capacity or object with an owner, policy, lifecycle, and accounting rules. Examples include CPU capacity, memory, storage quota, GPU access, a workspace, a secret class, a network route, or a shared service.

Resource access never transfers ownership. Shared mutable resources require stable identity, explicit access policy, lifecycle rules, and an owner responsible for conflicts and deletion semantics.

### **5.4 Environment**

An `Environment` is a reproducible collection of runtime, libraries, tools, configuration, and dependency references used to execute software. Environments may be system-wide, runtime-specific, project-specific, Domain-specific, or execution-specific. Dependencies should be pinned or content-addressed where practical. Installing a project dependency must not silently mutate the immutable host/base environment.

### **5.5 Workspace**

A `Workspace` is a managed working area associated with a project, Domain, agent, execution, or task. It supports ownership, access control, quotas, cleanup, copy-on-write snapshots where available, Git association, provenance, and change capture. A workspace may reference a shared repository without owning the repository itself.

### **5.6 Project**

A `Project` groups source repositories, workspaces, tasks, environments, artifacts, indexes, evidence, and agent activities. Project metadata is a coordination/indexing layer, not a replacement for the authoritative filesystem, Git repository, artifact store, platform event log, or runtime event log.

### **5.7 Artifact**

An `Artifact` is an immutable or versioned object such as a package, build output, environment manifest, source archive, model configuration, report, evidence bundle, or release image. Artifact metadata should include a stable identity, content digest, type, version, producer, source inputs, dependencies, provenance, verification status, signature information where applicable, and retention policy.

### **5.8 Generation**

A `Generation` is an immutable published description of a coherent system or environment state. It may reference a base image, package closure, configuration, platform version, artifact digests, and migration metadata. Published generations are immutable. Updating the system creates a new generation rather than mutating the prior generation in place.

### **5.9 Transaction**

A `Transaction` coordinates a multi-step operation across platform services. It records intent, participating objects, preconditions, staged changes, commit/abort status, and compensation or recovery actions. Transactions must define the consistency guarantees they provide; a multi-service operation must not claim atomicity where only partial completion and compensation are possible.

### **5.10 Snapshot and recovery point**

A snapshot captures a defined portion of state at a specific point in time. Its scope, consistency level, included/excluded state, external-effect limitations, and restore requirements must be explicit. A recovery point may reference multiple snapshots and event cursors, but a snapshot is not itself a complete audit trail or a promise that external effects can be undone.

## **6\. Ownership, access, and state classification**

Every persistent object and mutable state area must have an explicit owner and access policy. The system distinguishes:

1. **System state:** boot configuration, base OS, system service configuration, platform policy, system generations.  
2. **Domain state:** private runtime files, private configuration, local services, caches, and Domain-specific data.  
3. **Environment state:** package manifests, dependency closures, environment variables/configuration, toolchain references.  
4. **Application state:** app databases, settings, and user-facing application data.  
5. **Workspace/project state:** source tree, build outputs, test outputs, Git worktree state, task-specific files.  
6. **User state:** personal files, preferences, credentials metadata, and user-owned settings.  
7. **External/shared state:** remote services, network systems, shared databases, devices, and shared mutable resources.  
8. **Derived state:** indexes, embeddings, AST graphs, summaries, caches, and dashboards that can be rebuilt from authoritative inputs.

Derived state must be rebuildable or explicitly declared non-rebuildable. Restoring a snapshot must not silently overwrite newer unrelated user data, revoke newer policy, or reinstate obsolete permissions. Restore operations must separately validate data state, current identity, current grants, trust state, and external effects.

Secrets are a separately classified resource, not ordinary environment variables. A secret service mediates every read/use, checks principal, execution, purpose, destination/provider, scope, expiry, and current policy, and records the decision in the audit stream. There is no ambient secret injection. Provider disclosure requires explicit policy authorization; uncertain outbound payload classification is denied or escalated to approval. Secret values and raw sensitive payloads are excluded from logs by default.

## **7\. Platform service architecture**

### **7.1 Logical services**

- `quartz-identity`: principals, authentication context, principal bindings, identity lifecycle.  
- `quartz-policy`: authorization, capability policy, trust state, delegation and revocation.  
- `quartz-secret`: mediated secret storage/access, purpose and destination checks, expiry, audit, and provider-disclosure policy; no ambient secret injection.  
- `quartz-domain`: Domain model, lifecycle state machine, backend contract and reconciliation.  
- `quartz-resource`: reservations, quotas, accounting, priority, fairness, and Linux enforcement adapters.  
- `quartz-workspace`: workspace lifecycle, mounts, ownership, ChangeSets, snapshot associations.  
- `quartz-state`: persistent state classification and state references.  
- `quartz-generation`: immutable system/environment generation model and publication.  
- `quartz-artifact`: content identity, provenance, signatures, dependency references and verification metadata.  
- `quartz-package`: package/environment composition and host-versus-project isolation.  
- `quartz-transaction`: transaction orchestration, preconditions, commit, abort and compensation.  
- `quartz-recovery`: snapshots, restore plans, selective recovery, consistency validation and recovery records.  
- `quartz-audit`: authoritative platform events, security decisions and durable audit history.  
- `quartz-backend`: Linux backend capability detection and implementation adapters.  
- `quartz-api`: authenticated IPC/API contracts, versioning, request validation and response types.  
- `quartz-core` / `quartz-types`: shared IDs, enums, errors, versioned schemas and foundational types.  
- `quartzd`: unprivileged-or-minimally-privileged orchestration facade, workflow coordinator and API endpoint where practical.

These are logical ownership boundaries. Early versions may implement several in a single process or crate, but modules must not maintain competing authoritative state for the same concept.

### **7.2 Process boundaries and privilege separation**

The initial implementation uses three privilege tiers from the first prototype:

| Tier | Process | Authority and keys | Accepted callers |
| :---- | :---- | :---- | :---- |
| T0 | `quartzd`, runtime, CLI/desktop clients | No host-privileged capability and no signing keys | Authenticated local clients |
| T1 | Policy service | Signs capability tokens and compiled policy bundles; no host privilege | T0 over authenticated IPC |
| T2 | Privileged helper | Narrow Linux operations: namespace setup, cgroup writes, nftables programming, and mount operations | T1 only, using signed bundles and typed operations |

This is a real privilege boundary, not merely a source-code layout. T2 exposes a fixed set of typed operations, accepts no shell strings or generic command execution, and does not accept requests directly from T0, a Domain, or an agent. Its code size and operation surface are tracked; changes require security review, and it is a primary fuzzing target. A Domain cannot contact T1 or T2 except through a restricted socket carrying its own leased token. Peer identity uses a pidfd-backed live-process reference where supported; authorization verifies that the peer is still the expected live process at check time.

Development may use a software-held signing key, but tokens and bundles must mark `key-protection: software`, and the UI must report degraded key protection. Hardware-backed key storage is a later release target. No single process holds both broad request-handling authority and host-level enforcement authority.

### **7.3 `quartzd` responsibilities and limits**

`quartzd` may:

- interpret authorized user/runtime requests;  
- coordinate transactions and multi-service workflows;  
- call Domain, resource, artifact, workspace, and recovery services;  
- expose a stable local API;  
- manage lifecycle reconciliation;  
- deliver events and status to clients;  
- provide policy/UI integration.

`quartzd` MUST NOT:

- be treated as trusted solely because its process name or path matches;  
- allow a caller to choose arbitrary principal IDs or forge delegation;  
- bypass platform policy when invoking privileged helpers;  
- hold unrestricted authority for every user or agent operation;  
- silently rewrite authoritative state outside the appropriate service contract;  
- accept stale generation commands as current;  
- use a model's output as authorization evidence.

## **8\. Authenticated platform API and authorization**

### **8.1 Request identity**

Each API request must bind to an authenticated OS process principal or another protected authentication mechanism. The platform maps that identity to a Quartz principal and validates the binding. Requests include a correlation ID, operation, target object, target generation where relevant, declared scope, and any delegation chain.

### **8.2 Authorization decision**

An authorization decision considers at minimum:

- authenticated caller principal;  
- initiating human/agent/execution principal when different from the service caller;  
- operation and target object;  
- current policy and trust state;  
- capability grants and scope;  
- resource ownership and ACLs;  
- delegation constraints and expiration;  
- Domain and object generation;  
- operation risk and required approval;  
- relevant security mode and backend capabilities.

A successful authorization decision is not a permanent blanket grant. Sensitive operations revalidate current authority at execution/commit time. Revocation must propagate to future operations and, where feasible, terminate or constrain already-running work according to explicit policy.

### **8.3 Delegation**

Delegation is explicit and bounded. A parent can delegate only a subset of its own authority, within the target Domain, operation scope, resource budget, and lifetime. Child grants cannot outlive the parent grant and cannot widen it. Delegation is recorded and revocable.

Capabilities use signed, attenuable tokens. Only the policy service can mint a root token; a holder can add caveats/restrictions but cannot remove them. Verification checks signature, caveats, expiry, Domain and generation scope, policy generation, and current global/per-Domain revocation epochs. Revocation combines short token lifetimes (runtime-issued tokens should have maximum lifetimes measured in minutes) with monotonically increasing epochs. Every mutation revalidates its token at commit. Biscuit is the reference candidate, with macaroons an acceptable alternative; the concrete format remains open, but attenuation and verification properties are mandatory.

A restored checkpoint carries no reusable tokens. Grants are reissued from current policy only after restore, and any token from an older revocation epoch is rejected.

### **8.4 API semantics**

Every local IPC request carries a protocol/schema version, request ID, authenticated peer identity, principal and execution context where applicable, operation name, typed payload, deadline/expiry where relevant, and idempotency key for retryable mutations. The receiver derives identity from the operating system and checks it against the claimed principal; caller-supplied PID or identity strings are never sufficient. On Linux, use pidfds or an equivalent live-process handle where supported and verify that it still refers to the expected peer at authorization time. Kernel/API availability remains an assumption until the supported kernel matrix is tested.

Authorization is per operation and occurs both at admission and commit for state-mutating operations. Delegated requests record the parent grant, attenuation chain, originating principal, target Domain/generation, policy generation, and revocation epoch. Missing, stale, expired, over-broad, or incorrectly scoped provenance is rejected. Each operation defines cancellation behavior and how partial completion is reported. Retries with the same idempotency key return the original result or a defined in-progress state; they must not duplicate external effects. After service restart, clients query request ID and transaction state rather than guessing whether an operation succeeded. Unknown schema versions and unknown privileged operation variants fail closed. The transport and IDL remain an architecture decision, but these semantics are required regardless of choice.

## **9\. Domain backend and Linux enforcement**

### **9.1 Backend contract**

The Domain backend exposes typed operations such as:

- `probe_capabilities()`  
- `create_domain(spec, generation)`  
- `prepare_domain(domain_id)`  
- `start_execution(domain_id, execution_spec)`  
- `inspect_domain(domain_id)`  
- `freeze_domain(domain_id)` / `resume_domain(domain_id)` where supported  
- `terminate_execution(domain_id, execution_id)`  
- `destroy_domain(domain_id)`  
- `collect_metrics(domain_id)`  
- `mount_workspace(domain_id, workspace_ref, policy)`  
- `apply_policy(domain_id, compiled_policy)`

The backend contract defines timeouts, cancellation, partial failures, idempotency, cleanup, actual-versus-desired state, and capability reporting. Callers must not assume every backend supports every feature. Unsupported guarantees must be explicit and must not be reported as enforced.

### **9.2 Initial Linux container backend**

The initial implementation should prefer rootless execution where it can meet the required security contract. It may use namespaces, cgroups v2, seccomp, Linux capabilities, Landlock and/or AppArmor, filesystem mount controls, network namespaces and nftables, and systemd scopes/slices where useful. Exact combinations depend on kernel, distribution, user namespace support, and detected capabilities.

Required controls include:

- process-tree containment and reliable cleanup;  
- CPU, memory, process-count, and supported I/O limits;  
- read-only system/artifact mounts and explicitly writable workspace areas;  
- network default-deny where the contract requires it, with each Domain in a network namespace without a default route and all traffic routed through a per-Domain egress proxy;  
- egress proxy allow-lists by host/port and HTTP method, request-size/rate limits, and a single permitted DNS resolver;  
- least-privilege execution identity;  
- device access denial by default, with explicit device grants;  
- secret access through a controlled service, not ambient environment inheritance;  
- syscall and filesystem restrictions appropriate to the isolation tier;  
- inspection of actual applied controls after startup;  
- a versioned in-Domain canary that attempts disallowed host-path access, network access including host loopback, privilege changes, sibling `ptrace`, writes to read-only mounts, device access, process-limit excess, and disallowed egress destinations.

A canary result that succeeds where policy denies it, or contradicts observed kernel state, marks the Domain degraded and blocks start. Canary runs are platform events and are included in Phase 2 exit tests. Canary coverage proves only the operations actually tested; the version and coverage are part of the release security claim.

A container is not automatically a sufficient security boundary for every threat. Higher-risk workloads may require stronger isolation, including a VM backend, once the container baseline and threat model are measured.

### **9.3 VM backend**

A VM backend is a later optional implementation for workloads needing a stronger kernel boundary or a different guest environment. It must implement the same logical Domain contract where possible and report its distinct capabilities, costs, state semantics, and limitations. It is not required before the native Linux Domain milestone works.

### **9.4 Desired state and reconciliation**

The platform records desired lifecycle state and compares it with observed Linux/backend state. Reconciliation handles unexpected loss, orphan resources, partial startup, failed teardown, and restart policy. It must distinguish deliberate termination from unexpected failure, emit a durable event, and avoid duplicate execution during retries.

Example failure rules:

- Desired active, actual missing: classify failure, record `DomainLost`, and apply explicit restart policy.  
- Desired destroyed, actual resources remain: run containment/cleanup and record any residual resources.  
- Command generation stale: reject with a stale-generation result.  
- Termination timeout: continue containment, report residual processes/resources, and do not falsely mark complete.  
- Backend capability disappears: mark the Domain degraded and avoid claiming the missing control remains enforced.

## **10\. Capability architecture**

Capabilities describe what an execution may do, not what it claims to be. They are explicit, scoped to a principal/Domain/resource, attributable, and revocable. The runtime requests capabilities through the platform API; it does not mint them. Enforcement occurs at the operation boundary, not only during planning.

Root grants are signed by the policy service and represented as attenuable tokens. Every attenuation can add restrictions only. Verification checks signature, caveats, expiry, Domain/generation, policy generation, and revocation epoch. Revocation uses short token lifetimes plus monotonically increasing global and per-Domain epochs. Mutations revalidate authority at commit. A compiled policy bundle includes the generation and epoch, effective Domain controls, per-control `enforced`/`unsupported`/`degraded` status, and a policy-service signature. T2 rejects unsigned or stale bundles and any claim of enforcement it cannot reproduce from kernel state. Cedar is the reference policy-language candidate; policy analysis in CI should identify overly broad permits and unreachable rules.

### **10.1 Security tiers**

A Domain's requested security tier is a contract. The platform probes kernel and backend features and reports actual effective controls. If a required control is unavailable, the system denies the requested tier or reports an explicitly acknowledged degraded mode; it never infers enforcement from configuration intent alone.

### **10.2 Ambient authority invariant**

No agent receives ambient host authority, provider credentials, or generic privileged command execution. Provider API keys remain in a dedicated model-gateway Domain; callers use a leased token and the gateway applies per-principal budgets. Software-held development signing keys are visibly marked as weaker protection; hardware-backed keys are a release goal.

## **11\. Resource management and agent-aware scheduling**

Operational safety controls are part of the platform contract: global lockdown freezes all Domains through cgroup freezing, rejects new grants, and preserves audit writes; lifting lockdown requires a second approval factor. Safe mode boots the base generation with no Domains and no runtime autostart. Break-glass access is time-limited, logged, and requires two-person approval when multiple human accounts exist; it cannot bypass the audit chain. Platform APIs enforce per-principal request-rate/concurrency quotas, and the model gateway enforces per-execution/per-agent spend and tool-call circuit breakers, including configurable repeated-identical-tool-call loop detection.

The platform enforces resource budgets; the runtime supplies workload intent. These are complementary responsibilities.

### **11.1 Resource budgets**

Budgets may cover:

- CPU quota/weight and scheduling priority;  
- memory limits and pressure policy;  
- process/thread count;  
- storage capacity and quota;  
- I/O limits where supported;  
- network policy and optional traffic budgets;  
- GPU/device access where available;  
- wall-clock duration, model token/cost budgets, and tool-call limits at runtime level.

Resource budgets are hierarchical. A child workload cannot exceed the effective budget of its parent or delegator. Requested resources are not grants; the platform validates availability, policy, and parent budget before reservation.

### **11.2 Scheduler responsibilities**

The OS/platform scheduler handles enforcement, fair allocation, priority, quota, and resource accounting. The agent runtime scheduler handles goals, task dependencies, agent readiness, delegation, deadline intent, and workload importance. The two communicate using typed workload metadata and requests rather than sharing unrestricted internal state.

Possible user/system profiles include Quartz-priority, balanced, development-focused, desktop-focused, or gaming/interactive modes. These profiles tune allocation policy but cannot bypass hard limits, safety policy, or platform-critical reservations. Adaptive profile changes should be explainable, observable, bounded, and reversible.

### **11.3 Process supervision**

A supervisor tracks process tree, exit status, resource use, descendants, timeouts, crashes, cancellation, and cleanup. An execution ending must not leave uncontrolled descendants, mounts, cgroups, network state, or leaked handles. Cleanup results are observable and failures are reported rather than hidden.

## **12\. Workspace, Git, and change control**

### **12.1 Workspace lifecycle**

A workspace has a stable ID, owner, project association, Domain/execution association, root reference, access policy, quotas, snapshot references, Git metadata, and cleanup policy. Workspaces may be shared, but write access requires explicit policy.

### **12.2 Structured operations and shell access**

Prefer typed workspace operations for common actions: read, list, create, write, move, delete, patch, search, inspect diff, and submit a change. Raw shell/process execution is a separate, lower-level capability with a broader risk profile. Shell access must not be implied by filesystem access.

### **12.3 ChangeSet**

A `ChangeSet` is a reviewed collection of proposed modifications. It includes changed paths, before/after references or digests, provenance, origin execution, tests/verification, risk classification, and merge policy. ChangeSets support review, approval, merge, rejection, and rollback where possible. A tool writing a file does not automatically imply that the change is accepted into a shared or protected workspace.

### **12.4 Merge policies**

Policies may range from automatic merge for isolated low-risk scratch work, through test-gated merge, to human approval for protected paths, system configuration, security policy, package manifests, release artifacts, and externally consequential changes. The policy must be deterministic and auditable.

### **12.5 Git and filesystem snapshots**

Git and filesystem snapshots solve different problems. Git records repository history and semantic code changes; filesystem snapshots capture a broader state boundary including untracked files, local configuration, generated files, and environment data where configured. Neither replaces the other. Snapshot rollback must not silently rewrite shared external state or treat a local filesystem restore as undoing a pushed commit or remote API call.

### **12.6 Symlink, path, and storage policy**

Workspace operations must validate path resolution, symlink traversal, mount boundaries, ownership, and path races. Policies must explicitly define whether symlinks are allowed and whether targets outside the workspace can be accessed. Storage quotas and copy-on-write semantics must be documented; a logical quota is not a guarantee if the backing filesystem cannot enforce it.

## **13\. Artifacts, package environments, and immutable base**

### **13.1 Artifact store**

Use content-addressed identity where suitable, immutable published objects, dependency references, provenance, signatures/verification metadata, and retention policy. The store should distinguish artifact content from mutable labels and channels. A digest proves content identity, not that the content is trustworthy; trust requires provenance, verification, and policy.

### **13.2 Package/environment boundaries**

Distinguish:

1. host/system packages required to boot and operate the OS;  
2. Quartz platform/runtime environment;  
3. project or agent environment;  
4. per-execution temporary dependencies;  
5. user-installed applications and user data.

Project/agent package installation must not mutate host state. A shared immutable store may be mounted read-only into Domains while per-project or per-agent profiles remain separately writable. Changes to environment manifests and package profiles are captured, audited, and associated with ChangeSets or generation updates as appropriate.

### **13.3 Immutable/reproducible base**

The OS should publish coherent, versioned base generations rather than relying only on ad hoc package pinning. A generation references exact artifacts and configuration. Updates produce a new candidate generation, run validation, and are promoted only after verification. The prior generation remains available for recovery subject to storage and policy.

### **13.4 Distribution strategy**

Start by prototyping on a mature Linux distribution. Evaluate Nix/NixOS as a strong candidate for reproducible environments and coherent system generations, while retaining a clear interface between Quartz's artifact/environment model and the selected host package system. The final base distribution and package-management choice must be recorded at architecture freeze based on reproducibility, hardware support, update control, build complexity, package availability, and recovery requirements. Do not implement two independent package authorities.

## **14\. State, generations, transactions, snapshots, and recovery**

### **14.1 State authority**

Authoritative state is owned by the relevant subsystem: filesystem, Git, runtime state store, platform state store, artifact store, explicit configuration, or external service. A project database may index these sources but must not become a universal source of truth. AST indexes, embeddings, summaries, dependency graphs, and visualizations are derived state and should be rebuildable.

### **14.2 Generations**

A generation is immutable after publication. It has a stable ID, parent/reference relationship, platform and schema versions, artifact digests, configuration, creation provenance, verification results, and promotion status. Updating a generation creates another generation; it does not rewrite a published one.

### **14.3 Transaction model**

A transaction has a declared scope and preconditions. A typical lifecycle is:

```
Requested → Validating → Prepared → Applying → Verifying
                                      ↘ Failed
Verifying → Committed
Failed → Compensating / RecoveryRequired → Aborted or Recovered
```

Each operation declares whether it is atomic, idempotent, compensatable, or only best-effort. Multi-service transactions should use explicit prepare/commit or saga-style compensation where true atomicity is unavailable. The system records partial completion and never reports success merely because the coordinator lost an error.

### **14.4 Snapshot consistency**

Snapshot metadata includes scope, storage backend, consistency level, included/excluded paths/state, associated Domain generation, event cursor(s), Git reference if any, and restore constraints. For application data, consistency may require quiescing or application-specific hooks. Snapshots must be validated before restore and may require migrations.

### **14.5 Selective recovery**

Recovery should support, where the underlying resources allow it:

- checkpoint, snapshot, restore, branch, archive, and reconstruction;  
- restore of a Domain/workspace without rolling back the host;  
- restore of a prior system generation;  
- selective recovery of files, configuration, environments, or artifacts;  
- replay of runtime decisions from an event cursor;  
- recovery of execution after crash using a runtime checkpoint;  
- preserving newer unrelated user data and current security policy.

Restore is not a security rollback. Current authorization, trust, revocation, and security policy remain authoritative. An old snapshot must not resurrect expired credentials, removed capabilities, outdated ACLs, or obsolete trusted software without an explicit new authorization decision.

### **14.6 External effects**

Network requests, pushed commits, sent messages, remote database writes, and actions on external systems may be irreversible. Every tool/operation should classify external effects. Checkpoint/replay must distinguish deterministic replay, simulation, re-execution with possible duplicate effects, and analysis-only replay. Idempotency keys and compensation actions should be used where available; the UI must communicate effects that cannot be rolled back.

### **14.7 Intelligent persistence classification**

Quartz includes a learned classifier (e.g. gradient-boosted trees such as LightGBM/XGBoost) that scores workspace and Domain state by expected retention value, change volatility, and recovery priority, to recommend which state tiers belong in frequent snapshots, archival snapshots, or ephemeral/no-retention storage. Per §1.3, this classifier is advisory only: it proposes a persistence tier, and the platform's deterministic snapshot/quota rules in §14.1–§14.5 decide and enforce the actual policy. Inputs are metadata only (size, age, modification/access times, file type, and Domain role); file content is never read by the classifier. Training data comes from platform-observed outcomes, such as restores actually performed and data actually needed. The model is a versioned artifact with provenance and its version is recorded with every recommendation. Drift is measured against a fixed holdout; a below-threshold result disables the classifier and restores default retention. A classifier recommendation is logged as a `PersistenceClassified` observation, never as a `SnapshotCreated`\-class authoritative event, and a misclassification must degrade gracefully to the existing default retention policy rather than silently drop state.

## **15\. Platform events, audit, and observability**

### **15.1 Separate event authorities**

Platform audit events and runtime events have separate authoritative writers and separate hash chains. Correlation IDs link activity across the platform/runtime boundary without giving either writer authority over the other's state. Metrics are not authoritative state and remain separate from durable transitions.

### **15.2 Event envelope and tamper evidence**

Each durable event carries a sequence number, previous hash, schema version, type, timestamp, and payload hash. A canonical encoding is hashed with SHA-256 to form a per-authority chain. Corrections are new events referencing prior records, not rewrites. Every configured number of records or interval, the chain head is signed and anchored to a separate append-only sink, preferably off-host and outside the host's root trust domain. Without an external anchor, a root attacker can truncate and rebuild a valid-looking tail; Quartz must not claim detection of that case.

Event records inherit the classification of the state they reference. Retention and access follow the same ownership and access rules as the underlying state, rather than a looser audit-log policy. By default, records store metadata and payload digests rather than raw secrets or workspace content.

### **15.3 Commands versus events and transactional outbox**

Requests and successful state transitions are distinct. A state change and its event/outbox row commit in the same SQLite transaction; a relay then publishes the event to consumers. For consequential actions, the authorization decision is committed before execution, and the outcome is recorded afterward with references to both. Crash-injection tests exercise every commit boundary. SQLite with WAL is the initial metadata/event store; exact version, backup cadence, migration, and corruption recovery must be tested.

### **15.4 Metrics**

High-frequency resource, latency, and model-usage observations are stored as metrics, not as authoritative lifecycle transitions. Metrics can inform scheduling and diagnostics but cannot mutate policy or platform state.

### **15.5 Flight records and failure analysis**

Flight records correlate request, authorization decision, command, process/Domain transition, resource observation, and outcome. They must identify partial completion and uncertainty rather than flattening them into success/failure.

### **15.6 Observability**

Logs, traces, event timelines, and diagnostic bundles are inspectable and access-controlled. Telemetry is off-host disabled by default. Any future opt-in requires explicit, revocable consent and documented minimization. Secrets and raw workspace content are excluded from support bundles unless an authorized user explicitly adds them.

# **Part III — Quartz Agent Runtime**

## **16\. Runtime responsibility**

The runtime manages persistent autonomous agents and their execution. It provides architecture representation and compilation, goals and planning, model routing, context construction, memory, tool use, delegation, structured communication, evaluation, experiments, and controlled evolution. It requests system resources through the platform and operates only within granted capabilities.

The runtime can be run on an ordinary Linux installation during development. On the intended Quartz OS, it integrates directly with the platform API and uses native Domains and platform-managed workspaces. Linux-only system functionality is permitted in the OS integration layer; the agent planning and memory layers should not depend on direct privileged kernel manipulation.

## **17\. Runtime primitives**

### **17.1 Agent identity and execution identity**

- `AgentId`: immutable, globally unique identity minted at creation, never reused or transferred.  
- `ExecutionId`: unique identity for one run/attempt of an agent or task.  
- `ArchitectureId`: identity of a particular architecture version.  
- `PrincipalId`: authenticated security principal associated with an agent/service/user.  
- `DomainId`: platform-managed execution/security/state boundary.

Identity links are explicit: an AgentId may have many executions; each execution binds to a specific architecture, effective authority, resource budget, Domain generation, workspace/environment, and event cursor. These IDs must not be conflated.

### **17.2 Architecture**

`Architecture` is a versioned declarative description of how an agent operates. It may define:

- model provider/name and routing policy;  
- planner strategy (reactive, tree search, adaptive, or registered implementation);  
- memory strategy (episodic, semantic, hybrid, provenance graph);  
- context/windowing/deduplication/caching policy;  
- tool-selection policy;  
- evaluator/verifier/critic configuration;  
- communication protocol and delegation constraints;  
- execution policy, turn/cost/time limits, and resource request;  
- required capabilities and role profile.

Architecture data is not arbitrary executable code. A compiler validates the declarative specification, resolves registered implementations, verifies component compatibility, checks capability requirements and resource bounds, and emits a `CompiledArch` plus dependency manifest. The runtime executes a compiled, validated architecture rather than interpreting unchecked user/model data as privileged instructions.

### **17.3 CompiledArch**

A `CompiledArch` contains resolved component references, architecture and schema IDs, capability requirements, resource policy, evaluation policy, compatibility metadata, and a reproducibility manifest. Compilation fails closed when required components are missing, incompatible, or require unavailable authority.

### **17.4 Instance and lifecycle**

An `Instance` is a live agent execution context combining stable AgentId, active CompiledArch, current status, effective capabilities, resource budget, active goals, memory reference, organization memberships, workspace, Domain, and event cursor.

Recommended lifecycle:

```
CREATED → READY → RUNNING ↔ WAITING
                     ↕         ↘
                 SUSPENDED → TERMINATED
```

`WAITING` covers external input, approval, delegation response, or a tool. `SUSPENDED` means execution has stopped and the relevant state has been checkpointed. `TERMINATED` is final for that execution; identity and history remain. Lifecycle transitions are validated and recorded.

### **17.5 Goal and task**

A `Goal` defines desired outcome, scope, constraints, success criteria, deadline or budget where relevant, and provenance. A `Task` is a bounded unit of work that can be assigned, delegated, verified, retried, cancelled, or marked blocked. A goal is not automatically authorized to perform every action that might advance it.

### **17.6 Checkpoint**

A runtime `Checkpoint` captures agent state at a defined event cursor, including goal stack, execution state, working memory references, architecture version, active task/delegation references, and workspace/environment/Domain-generation references. It may also carry a Git reference and metadata. It is a runtime recovery/replay object, not an OS generation and not a grant of authority. On resume, current policy and capability grants are revalidated.

### **17.7 Memory**

Memory is a provenance-aware knowledge store, not merely a vector cache. A memory item includes identity, content/reference, source classification (observed fact, inference, correction, external source), provenance event IDs, confidence, timestamp, scope, expiry, revision/supersession links, and contradiction links where relevant.

The runtime should support questions such as:

- What did the agent believe at time T?  
- Which observations/events support that belief?  
- What contradicts it?  
- Which source or inference caused a change?  
- Has the supporting evidence become stale?

Memory can contain errors. It must preserve source and confidence, permit correction, and avoid converting an inference into an observed fact. Sensitive memory access is subject to platform policy and data classification. Memory items sourced from untrusted content (§3 content-injection boundary) carry a low default trust weight and must not silently promote to high-confidence belief without corroborating evidence from an independent, higher-trust source; the runtime should flag memory revisions that originate from a single untrusted source and would change an agent's authorized behavior.

### **17.8 Capability, lease, and escalation request**

Runtime capability references represent platform-issued authority. A `CapabilityLease` records scope and validity. An `EscalationRequest` asks for additional authority and includes the purpose, target, expected side effects, duration, evidence, and requested scope. A request is not a grant. Approval is evaluated by policy or an authorized human; the resulting grant is enforced by the platform.

### **17.9 Reputation**

Reputation is a derived, time-decayed record of performance weighted by evidence source: outcomes confirmed by independent verification (§26) weight more than self-reported success, and a minimum evidence count is required before reputation materially affects review intensity or task assignment. It may inform task assignment or review intensity, but never grants permissions or substitutes for verification.

### **17.10 EvaluationProfile**

An `EvaluationProfile` defines a versioned set of objectives, metrics, constraints, weights/priority rules, and acceptance thresholds for comparing architectures or execution strategies. Multi-objective evaluation should preserve Pareto trade-offs rather than hiding them in a single score. The evaluation profile and dataset split must be recorded with results. The candidate being evaluated MUST NOT have read access to the holdout set or the evaluation profile's acceptance thresholds, and repeated evaluation requests against the same holdout set must be rate-limited and logged so probing/overfitting attempts are visible rather than silently tolerated.

### **17.11 Experiment and counterfactual environment**

An `Experiment` compares a control and candidate under declared conditions, ideally starting from equivalent checkpoints and environment references. A `CounterfactualEnv` is an isolated alternative branch used to test an intervention. Experiments must record hypotheses, variants, inputs, evaluation protocol, results, uncertainty, and cleanup. Candidate experiments cannot mutate trusted production architecture or state before passing promotion gates.

### **17.12 Genome and controlled evolution**

A `Genome` is the explicitly evolvable subset of an Architecture, potentially including model choice, planner strategy, memory strategy, context policy, tool policy, and evaluator selection. Stable identity, security grants, communication constraints, and hard execution limits are not evolvable by an agent without separately authorized policy changes. Evolution is a research subsystem, not an unrestricted self-modification mechanism.

### **17.13 Contract and delegation**

A `Contract` is a state machine governing delegated work: issuer, recipient, task, scope, expected deliverables, budget, capability ceiling, deadlines, acceptance criteria, cancellation, and result. Delegated authority cannot exceed the issuer's effective authority. Contracts record transitions and handle timeout, cancellation, failure, partial results, and revocation.

### **17.14 Organization and roles**

An `Organization` is a persistent coordination structure for agents, roles, shared tasks, communication policy, and organization-scoped memory. It is built from identity, task, messaging, capability, resource, supervision, and shared-state primitives—not from unrestricted free-form agent conversation. Membership does not automatically grant access to every member's memory or resources.

## **18\. Runtime architecture and crate responsibilities**

### **18.1 Core runtime**

- `quartz-types`: shared IDs, primitive enums, errors, and schema types.  
- `quartz-store`: runtime EventStore interface and durable implementation; event projections and checkpoint metadata.  
- `quartz-identity`: agent identity and runtime principal bindings, integrated with platform identity rather than duplicating platform authority.  
- `quartz-architecture`: declarative architecture models and versioning.  
- `quartz-compiler`: architecture validation, component resolution, compatibility checks, and CompiledArch creation.  
- `quartz-capabilities`: effective-authority representation, capability leases, escalation requests, and platform authorization client; not the privileged enforcement authority.  
- `quartz-domain`: runtime-facing Domain client and contract types.  
- `quartz-spawn`: AgentSpec, ConstructionPolicy, SpawnRequest, AgentLifetime, AgentResult, AgentTopology, and bounded dynamic construction.  
- `quartz-kernel`: runtime lifecycle state machine, turn loop, command routing, cancellation, scheduling coordination, and event emission. This is the runtime kernel, not the Linux kernel.

### **18.2 Intelligence and context services**

- `quartz-llm`: provider clients, streaming, retries, timeouts, usage accounting, model routing, and arbitration.  
- `quartz-context`: context requests/packages, budgeting, prioritization, deduplication, repair, and source tracking.  
- `quartz-memory`: provenance-aware memory, retrieval, revision, contradiction, confidence decay, and invalidation.  
- `quartz-semantic`: incremental AST indexing, symbol/reference graph, semantic search, and code context.  
- `quartz-web`: policy-controlled web requests and content extraction; network access occurs through authorized capabilities and does not bypass Domain policy.  
- `quartz-tools`: typed tool registry, schemas, validation, execution wrappers, risk classification, and side-effect declarations.  
- `quartz-workspace`: runtime-facing workspace operations, ChangeSet creation, diff/provenance capture, and platform workspace client.  
- `quartz-transport`: agent communication transport and structured message protocol.  
- `quartz-harness`: deterministic test harness, replay fixtures, tool stubs, and integration test support.

### **18.3 Verification, critique, and evidence**

- `quartz-critique`: bounded critic execution, critique loops, and critic policies.  
- `quartz-evidence`: typed claims, evidence graph, source links, and support/contradiction relations.  
- `quartz-evaluation`: evaluation profiles, test splits, metrics, and multi-objective comparisons.  
- `quartz-counterfactual`: controlled alternative environments and branch experiments.  
- `quartz-experiment`: experiment lifecycle, interventions, and reproducible comparisons.  
- `quartz-evolution`: genome extraction, mutation operators, candidate search, and gated promotion.  
- `quartz-org`: organization structure, typed roles, contracts, and shared coordination state.  
- `quartz-reputation`: contextual performance records derived from verified outcomes.  
- `quartz-verification`: independent checks, test execution, static analysis integration, reproduction, and evidence-backed decisions.

Some of these may initially be modules in fewer crates. Crate boundaries must follow stable contracts and dependency direction rather than a desire to maximize crate count.

## **19\. Dynamic construction and bounded delegation**

### **19.1 AgentSpec and ConstructionPolicy**

`AgentSpec` is a declarative request for an agent configuration and task. `ConstructionPolicy` sets hard limits including child count, total descendants, depth, concurrent executions, resource budgets, allowed roles, allowed architecture components, capability ceiling, lifetime, and model/token/cost budgets.

The runtime validates construction requests before allocating an identity or resources. It checks architecture compatibility, authority satisfiability, budget availability, topology limits, and policy. The platform authorizes and creates the Domain and grants; the runtime does not create privileged OS resources directly.

### **19.2 Topology**

An `AgentTopology` records parent/child relationships, task dependencies, resource-budget inheritance, and delegation contracts. Topology does not itself confer authority. Cycles, runaway fan-out, recursive result structures, and unbounded retries must be prevented by typed constraints and runtime checks.

### **19.3 Agent results**

`AgentResult` includes status, typed result reference, evidence, artifact/ChangeSet references, verification results, cost/resource summary, and provenance. Parent-child results use non-recursive references to avoid unbounded nested payloads. Results from untrusted children remain proposals until validated by the parent or independent verification policy.

## **20\. Structured communication protocol**

Agents exchange typed messages such as `Task`, `Finding`, `Hypothesis`, `Evidence`, `Patch`, `Review`, `Question`, `Decision`, and `Result`. Messages carry sender/recipient identity, contract/task ID, provenance, schema version, scope, and expiry where relevant. Free-form conversation may be used within a bounded context, but it is not the fundamental authority or state-transfer mechanism.

Communication must support validation, filtering, replay, audit, bounded context consumption, and policy enforcement. Shared memory is separately authorized; sending a message does not grant the recipient access to the sender's workspace or memory store.

## **21\. Tool execution and the proposal-to-action boundary**

Every tool has a typed schema, required capabilities, risk class, declared read/write/external effects, timeout/cancellation behavior, idempotency policy, output schema, and audit requirements. Tool arguments are validated before execution. A model-generated tool call is a proposal, not an authorization decision.

Before execution, the runtime validates task/contract scope, capability lease, resource budget, tool policy, and required approvals. The platform then authorizes operations that cross the platform boundary. Tool results distinguish success, failure, partial completion, timeout, cancellation, denial, and uncertain external outcome. Shell execution is a distinct capability from structured workspace access.

## **22\. Model routing, context, and inference provenance**

The model router may select among configured providers/models based on policy, quality, latency, cost, context window, availability, and task type. Routing decisions and usage are recorded with model/provider identifier, configuration version, token/cost estimates and actuals where available, latency, retry behavior, and arbitration outcome. Secrets are not sent to model providers unless explicitly authorized by data policy.

Every context item carries a platform-assigned trust/taint class: `PLATFORM` (signed operator-authored policy), `OPERATOR` (authenticated human input), `VERIFIED` (artifact/result confirmed by deterministic checks), `EXTERNAL` (web content, third-party data, outside-workspace files, and other agents' free text), or `MODEL` (model output). Model output inherits the least-trusted class of any input that informed it. Models cannot self-assign classes, and context labels cannot be raised by summarization alone.

The rule of two prevents an execution from simultaneously holding more than two of these properties without per-action human approval: (a) access to private/sensitive data, (b) processing `EXTERNAL` content, and (c) ability to communicate externally or perform an irreversible action. Capability grants enforce the rule at Domain creation. A quarantined reader with no tools and no private data reads untrusted content and returns only schema-validated typed values; the privileged planner receives those typed values rather than raw text wherever feasible. Tool arguments derived from `MODEL` or `EXTERNAL` values cannot select privileged tools or destinations outside the current allow-list without approval.

The platform performs taint-aware payload checks before outbound transmission. It compares the payload's classification with the destination's permitted data classes; uncertainty results in denial or explicit approval. These controls limit exfiltration risk but do not claim to eliminate it. Context construction is budgeted and provenance-aware. Context repair, summarization, semantic retrieval, and memory retrieval remain inspectable. Exact deterministic replay of probabilistic model output is not claimed unless the response was recorded and replay mode explicitly reuses it.

## **23\. Epistemic types, confidence, and evidence**

The runtime distinguishes observations, externally sourced claims, inferences, hypotheses, predictions, decisions, and verified results. Each may have a confidence estimate and provenance, but confidence is not truth. Evidence records support, contradiction, and dependency links. Claims should be invalidated or re-evaluated when source evidence changes, expires, or is contradicted.

Criticism should identify a claim, concern, rationale, and any supporting evidence. Evidence is not a universal mandatory field for every critique, but critical decisions and promotion gates must define what evidence is required. Independent verification should prioritize deterministic tests, compiler output, traces, static analysis, reproductions, and platform-observed process/filesystem evidence over multiple agents agreeing with one another.

## **24\. Replay, checkpointing, and failure analysis**

Replay modes must be explicit:

- **Event reconstruction:** rebuild runtime state from recorded events without re-running external actions.  
- **Recorded-response replay:** reuse recorded model/tool responses to reproduce control flow where possible.  
- **Deterministic re-execution:** re-run deterministic components under a matching environment.  
- **Counterfactual re-execution:** run with a changed architecture/policy/input and label it as a new experiment.  
- **Analysis-only replay:** inspect traces without attempting to recreate side effects.

The system must not blindly replay external effects. Checkpoints refer to platform Domain/generation/workspace snapshots and current grants; they do not roll back the OS automatically. On crash, the runtime uses the last valid checkpoint and event cursor, asks the platform to inspect current Domain state, reconciles side effects, and resumes only when policy permits.

## **25\. Evaluation, experimentation, and evolution gates**

Candidate architectures follow:

```
Proposal → Candidate Architecture → Isolated Environment
        → Evaluation → Independent Verification → Promotion Decision
```

Evaluation data should be split into training/development, validation, and holdout sets where applicable. Candidates must not read the holdout set or acceptance thresholds. Repeated requests against the same holdout are rate-limited and logged to reduce probing and overfitting; holdout access is mediated by the evaluator, which returns only bounded results. Holdout tasks must not be used to tune candidates repeatedly without acknowledging leakage. Evaluation records include profile/version, data provenance, environment generation, architecture hash, cost, performance, reliability, security incidents, and uncertainty.

Promotion requires explicit thresholds and authorization. A candidate must not change its own security grants, trust level, capability compiler, verification gates, or promotion policy. The trusted system remains outside the candidate's write boundary until promotion. Failed candidates are retained or deleted according to explicit artifact retention policy; they do not silently replace the active architecture.

## **26\. Security roles and independent verification**

Useful typed roles include planner/architect, implementer, tester, reviewer, bug hunter, red teamer, scrutineer/verifier, and curator. Role names are policy labels, not authority by themselves. Each role receives a bounded capability profile and task contract. A red-team role may be permitted to test a candidate within an authorized lab Domain but does not receive general host access. A verifier should have sufficient independence from the candidate to catch shared assumptions and correlated errors: concretely, a verifier must not share the candidate's model weights/version, prompt lineage, or recent training/fine-tuning data. Deterministic checks (tests, compiler/static-analysis output, reproductions, and platform-observed outcomes) are authoritative wherever available; LLM judgments are advisory. If no deterministic oracle exists for a promotion gate, human approval is required. Independence is a risk control, not a guarantee merely because two model names differ. LLM judgments are advisory evidence, not an authoritative oracle. If no deterministic oracle exists for a promotion gate, human approval is required. Independence is documented as a risk-control goal and cannot be treated as a guarantee merely because two model names differ.

Security and remediation flow:

1. identify and record a finding;  
2. establish scope and reproduce where safe;  
3. classify impact and evidence quality;  
4. propose a bounded remediation;  
5. test in an isolated candidate environment;  
6. independently verify the fix and regression behavior;  
7. approve and promote via policy;  
8. record final state, artifacts, and evidence.

---

# **Part IV — User experience and developer experience**

## **27\. Experience principles**

The desktop, CLI, and API are clients of the platform and runtime. They must not become hidden sources of authority. Every action should surface its scope, requested permissions, resource impact, and relevant failure state. High-risk changes require clear confirmation or a policy-defined approval path. The UI should distinguish actual platform state from desired state, estimates, derived summaries, and model-generated explanations.

## **28\. Core interfaces**

### **28.1 CLI**

The CLI should support:

- system and platform status;  
- Domain create/list/inspect/start/stop/suspend/resume/destroy;  
- capability and policy inspection;  
- resource limits and profile selection;  
- workspace and project operations;  
- snapshots, generations, transaction status, and recovery plans;  
- artifact/package/environment inspection;  
- agent create/run/pause/resume/terminate/inspect;  
- goals, tasks, delegation contracts, organization membership;  
- event timelines, flight records, metrics, model usage, and verification results;  
- ChangeSet review, approval, merge, and rejection;  
- diagnostics, backend capability probe, and recovery reports.

CLI commands must use typed APIs and must not execute arbitrary privileged shell commands as an implementation shortcut. Destructive commands should display target identity/generation and preview impact where feasible.

### **28.2 Desktop**

The desktop experience may include:

- running agent/execution dashboard;  
- task/dependency graph;  
- Domain topology and process tree;  
- CPU, memory, I/O, process and model usage monitors;  
- workspace tree, diffs, Git status and ChangeSet review;  
- snapshot/generation browser and recovery preview;  
- capability request/approval panel bound to exact action digests and single-use approvals;  
- network activity and denied-operation timeline;  
- artifact provenance and package/environment inspection;  
- verification evidence and test results;  
- project knowledge/index status;  
- system update and release health.

Each approval object binds action type, target, deterministically canonicalized parameters, a SHA-256 digest, a single-use nonce, and expiry of no more than two minutes. The trusted approval UI alone renders approval prompts; Domains receive no compositor socket, input-injection device, or screen-capture access. The user approves the digest with an approval key (preferably a passkey or hardware token, otherwise a local key protected by a PIN). The platform recomputes the digest and executes only on exact match; any payload change invalidates approval. The GUI should begin as a thin client over stable APIs. A complete custom desktop environment is not an initial prerequisite. GNOME is the selected desktop baseline for the eventual Quartz system environment (Wayland-native, consistent with §33's engineering standards); until Phase 10, Quartz-specific panels may run atop an existing GNOME or other Linux desktop session rather than requiring a Quartz-built shell.

### **28.3 API**

The API provides typed, versioned requests and event streams for local clients. HTTP/REST and WebSocket may be used where appropriate, but local privileged control should use a protected IPC transport with peer authentication. Remote access, if later enabled, requires a separate explicit threat model, authentication scheme, and exposure policy; it must not be enabled by default.

### **28.4 User notifications**

Notifications should distinguish required approval, denied action, completed operation, failed operation, degraded security, resource pressure, update readiness, recovery availability, and irreversible external effects. Model-generated text may explain events but must link back to the underlying records.

## **29\. User-facing profiles and policy controls**

Profiles may select resource priorities, desktop responsiveness, development throughput, agent throughput, and power/performance preferences. They are configuration bundles, not authorization bypasses. Hard security policy, resource ceilings, and platform service reservations remain effective under every profile. Changes should be versioned and reversible.

## **30\. Accessibility, internationalization, diagnostics, and explainability**

### **30.1 Disability accessibility**

The desktop (GNOME-based, §28.2) and CLI must support standard accessibility infrastructure: screen-reader-compatible UI elements, full keyboard navigation, sufficient contrast/scalable text, and no information conveyed by color alone — particularly for security-relevant states (denied, degraded, revoked) that must not be color-only signals. This is tracked as a Phase 10 deliverable, not deferred indefinitely. Before Phase 10 entry, record accessibility support in the selected compositor/toolkit and upstream dependencies. Desktop release is blocked until keyboard navigation, screen-reader exposure of security states, scalable text, and non-color indicators pass a conformance gate.

### **30.2 Internationalization and localization**

User-facing CLI/desktop strings should be externalized for translation from the start, even before translations exist, so localization is additive rather than a later rewrite. Machine-generated explanations (§30.4) must not be the only localized surface; underlying event/error data stays in a stable, language-independent form.

### **30.3 Diagnostics**

Core operations must remain available from the CLI if the GUI fails. Diagnostic bundles should include relevant version data, backend capability reports, event references, error classes, and sanitized configuration (§41.3). They must exclude secrets and sensitive workspace content unless explicitly included by an authorized user.

### **30.4 Explainability**

Explanations should show the rule, grant, resource limit, or observed event that supports the explanation rather than relying solely on generated prose.

---

# **Part V — Repository, engineering, and quality strategy**

## **31\. Proposed repository layout**

```
quartz/
├── Cargo.toml
├── crates/
│   ├── foundational/      # quartz-types, quartz-core, quartz-identity
│   ├── platform/          # quartz-policy, quartz-api, quartz-domain, quartz-resource,
│   │                      # quartz-state, quartz-generation, quartz-artifact, quartz-package,
│   │                      # quartz-transaction, quartz-recovery, quartz-audit, quartz-backend,
│   │                      # quartz-workspace, quartz-store
│   ├── runtime-core/      # quartz-architecture, quartz-compiler, quartz-capabilities,
│   │                      # quartz-spawn, quartz-kernel
│   ├── intelligence/      # quartz-llm, quartz-context, quartz-memory, quartz-semantic,
│   │                      # quartz-web, quartz-tools, quartz-transport, quartz-harness
│   └── verification-evolution/  # quartz-critique, quartz-evidence, quartz-evaluation,
│                                 # quartz-counterfactual, quartz-experiment, quartz-evolution,
│                                 # quartz-org, quartz-reputation, quartz-verification
├── system/
│   ├── quartzd/
│   ├── privileged-helpers/
│   ├── linux-backend/
│   └── service-units/
├── runtime/
│   ├── orchestration/
│   ├── model-routing/
│   └── policy-presets/
├── desktop/
├── cli/
├── build/
│   ├── bootstrap/
│   ├── images/
│   ├── packages/
│   └── installer/
├── tests/
│   ├── unit/
│   ├── contract/
│   ├── integration/
│   ├── security/
│   ├── recovery/
│   └── performance/
└── docs/
```

This is a logical starting layout. It is acceptable to consolidate small crates early, but dependency direction and ownership boundaries must remain explicit. No runtime crate may directly manipulate privileged host state in place of the platform API.

## **32\. Dependency direction**

Recommended direction:

- foundational types and schema crates depend on minimal standard libraries and have no runtime/platform side effects;  
- platform domain/policy/state/resource modules depend on foundational types and their required backend traits;  
- Linux backend implementations depend on platform contracts, not the reverse;  
- runtime clients depend on platform API contracts, not on privileged Linux implementation details;  
- intelligence services depend on runtime interfaces, not on platform-private state stores;  
- UI and CLI depend on public APIs and event schemas, not internal databases;  
- candidate evolution code cannot write trusted policy, platform service binaries, or release keys.

Circular dependencies are prohibited. Crate splitting should be driven by stable ownership, security boundaries, compilation/test needs, and reuse—not by abstract layering alone.

## **33\. Rust engineering standards**

- Use typed IDs/newtypes for AgentId, ExecutionId, DomainId, PrincipalId, WorkspaceId, EventId, CommandId, GenerationId, ArtifactId, TransactionId, and related references.  
- Use typed request/response enums rather than arbitrary shell strings for platform operations.  
- Model lifecycle and command state transitions explicitly; reject invalid transitions.  
- Use structured errors with stable error classes and diagnostic context.  
- Use cancellation-aware async operations and bounded timeouts for external calls.  
- Define idempotency and retry behavior for every operation with side effects.  
- Avoid panics for expected operational failures; isolate unrecoverable failures and preserve diagnostics.  
- Validate serialized input and schema versions at trust boundaries.  
- Use property-based and state-machine tests for lifecycle, policy, transaction, recovery, and delegation invariants.  
- Minimize unsafe Rust; document invariants and audit every unsafe block. Rust does not eliminate logic errors, privilege errors, or unsafe FFI risks.  
- Use reproducible builds, dependency auditing, pinned toolchains, lockfiles, and signed release artifacts where practical.

## **34\. Storage strategy**

Use storage appropriate to each authority:

- append-only durable runtime event store for agent control history;  
- separate authoritative platform audit/state records;  
- relational metadata storage where transactional object relationships are needed;  
- filesystem or object store for large immutable artifacts and snapshots;  
- time-series/ring-buffer storage for high-frequency metrics;  
- rebuildable indexes for AST, semantic search, embeddings, and dashboards.

SQLite with WAL is a reasonable early implementation for local event and metadata stores, provided write concurrency, corruption recovery, backup, schema migration, and durability requirements are tested. Same-device snapshots do not protect against device loss; off-host backup is required, and the backup target must be covered by access, retention, and audit policy. Backup and restore are tested end to end. Storage quota enforcement must not rely on btrfs qgroups alone until accuracy and overhead are measured, and out-of-space behavior must be tested because a full filesystem can threaten audit/outbox durability. Parquet or another columnar/time-series format may be appropriate for longer-lived metrics. The exact engine can change behind interfaces; data authority and consistency rules cannot.

## **35\. Testing strategy**

### **35.1 Unit tests**

Test state machines, ID validation, schema validation, capability narrowing, resource budget arithmetic, architecture compilation, event ordering, and serialization.

### **35.2 Contract tests**

Test platform API and Domain backend contracts against fake backends and the real Linux backend. Confirm unsupported features are reported, not silently simulated as enforced.

### **35.3 Integration tests**

Test authenticated IPC, principal mapping, Domain creation and cleanup, workspace mount isolation, network denial/grants, resource limits, artifact publication, transactions, event persistence, snapshots, and runtime-to-platform integration.

### **35.4 Adversarial/security tests**

Test forged principal claims, unauthorized callers, confused-deputy paths through `quartzd`, stale generation commands, revocation during execution, inherited file descriptor leakage, symlink/path escapes, resource exhaustion, orphan descendants, malicious tool output, invalid policy compilation, and restore attempts involving obsolete permissions.

### **35.5 Recovery tests**

Inject crashes at each lifecycle/transaction stage. Verify actual and desired state reconcile, no duplicate uncontrolled execution occurs, partial failure is recorded, data integrity is checked, and current authorization remains effective after restore.

### **35.6 Determinism and evaluation tests**

Use recorded model/tool responses for deterministic runtime replay tests. Separately test live model behavior statistically; do not confuse stochastic model variance with deterministic platform correctness. Holdout evaluation and promotion gates must be tested against leakage and bypass attempts.

### **35.7 Performance tests**

Measure Domain startup/teardown overhead, API latency, event-write latency, resource-accounting overhead, snapshot/recovery time, scheduler fairness, model routing latency, context construction cost, and concurrent workload limits. Performance targets are established from a baseline before optimizations are accepted.

---

# **Part VI — Build system, distribution, and release strategy**

## **36\. Development-to-distribution strategy**

Quartz should not begin by building a full distribution. It should first prove the platform and runtime on an ordinary supported Linux installation. The system layer and native image follow after the Domain, policy, resource, workspace, event, artifact, and recovery contracts work reliably.

### **36.1 Bootstrap and base distribution**

The first prototypes run on an existing Linux distribution with a supported Rust toolchain and systemd/cgroup v2 where required. A bootstrap path such as Linux From Scratch may later be used to understand and control the base system, but it is not the first milestone. The initial distribution can use an established base and package ecosystem while Quartz-owned components mature.

The final base choice should consider hardware support, reproducibility, update control, package availability, build maintenance, filesystem/recovery needs, security updates, and installer complexity. NixOS is a candidate because of its declarative system and reproducibility model; an Arch-like rolling base is also a candidate direction. The project must select one baseline before native image engineering and avoid maintaining competing system package authorities.

### **36.2 Build system**

The Quartz build system should eventually produce:

- reproducible platform/runtime artifacts;  
- pinned dependency manifests and toolchains;  
- immutable base/system generations;  
- signed package and release manifests;  
- installable images and recovery media;  
- SBOM/dependency reports and verification evidence;  
- rollback-capable update metadata.

Build outputs are artifacts with content identity and provenance. A build should record source revision, toolchain, dependency lock state, configuration, builder identity, and test results. Release signing keys must be outside agent-controlled candidate environments.

### **36.3 Package manager and compatibility**

Use the selected base distribution's package ecosystem for the initial OS where appropriate. Quartz's artifact and environment interfaces should make package references, provenance, and generation membership explicit. Compatibility with OCI images, common Linux package formats, AUR-like/community ecosystems, Flatpak or other application formats may be added in stages. Each compatibility layer must define trust, signature, sandboxing, dependency, update, and rollback behavior.

### **36.4 Installer and first boot**

The installer must validate hardware/storage requirements, explain disk and data changes, establish user and recovery configuration, install a known generation, and provide a clear rollback/recovery path. First boot probes supported kernel features and backend capabilities, writes a capability report, and selects only security modes whose requirements are satisfied. A missing feature must produce a visible degraded state or a safe refusal, not a false claim of enforcement.

### **36.5 Boot and platform integrity**

Following the §9.1/§10.1 pattern of probing and honestly reporting backend capability, first boot probes Secure Boot support, TPM availability, and disk-encryption (e.g. LUKS) status, recording a capability report rather than assuming any of them. The Phase 11–12 measured-boot target covers firmware, bootloader, kernel, initramfs, and the base generation root digest where supported. Expected reference values come from the signed release manifest and TUF-verified metadata (§38–§40). On mismatch, the system enters visible degraded-integrity mode and does not silently continue as verified. Without a TPM, it reports that boot-chain protection is unavailable. Full measured-boot/attestation remains deferred to Phase 11–12, but capability honesty applies from first boot.

## **37\. Versioning and compatibility**

Version independently but compatibly:

- **Platform API version:** request/response schemas and operation semantics.  
- **Platform release version:** implementation and service behavior.  
- **OS generation ID:** exact coherent system configuration and artifact closure.  
- **Artifact version/digest:** object identity and content.  
- **Agent architecture version/hash:** declarative runtime configuration.  
- **Event schema version:** durable event format.  
- **Checkpoint format version:** runtime state serialization.

A generation is not the same as a platform release version. Artifact labels are not content identity. Migrations must be explicit and tested. Incompatible schema changes require versioned readers/writers or a migration plan, not silent reinterpretation of old durable records.

## **38\. Dependency pinning and supply-chain policy**

Pin toolchains and direct/transitive dependencies for release builds. Updates should be reviewed and tested in candidate generations. Dependency updates include vulnerability review, license metadata where required, reproducible build checks, and compatibility tests. External packages and agent-produced artifacts are untrusted until verified against policy. Signatures establish publisher/integrity claims only to the extent the signing key and release process are trusted.

## **39\. Security updates**

Security updates must be prioritized according to severity, exploitability, exposure, and available mitigations. A candidate update is staged, verified, published as a new generation, and promoted under a documented policy. The previous generation remains available for rollback where safe, but rollback must not reintroduce a known exploited vulnerability without a deliberate, informed exception. Revoked keys, capabilities, and trust decisions are not restored just because an older generation is selected.

## **40\. Release channels and promotion**

Recommended channels:

- **Development:** rapid integration; may contain breaking changes and experimental features.  
- **Preview:** candidate platform/runtime combinations, hardware/backend tests, migration and recovery checks.  
- **Stable:** signed, reproducible release artifacts with supported update/rollback path and documented limitations.

A release candidate is promoted only after its required build, security, compatibility, recovery, and acceptance gates pass. Update metadata follows TUF roles: Root metadata is signed by an offline key under a threshold policy (target 2-of-3 key holders) and rotated through a documented ceremony; Targets binds artifact digests to development/preview/stable channels; Snapshot pins the Targets metadata version; and short-lived Timestamp metadata prevents freeze attacks. Monotonically increasing metadata versions block rollback to older metadata. The pipeline must be exercised end to end, including expiry, rollback, revoked-key, and freeze-attack tests. Release evidence includes artifact digests, source revision, toolchain/dependency manifest, test report, vulnerability review, platform capability matrix, known issues, migration plan, and rollback procedure.

## **41\. Support, compatibility, and governance policy**

### **41.1 Support matrix**

Each release declares supported Linux kernel feature floor, architecture, filesystem assumptions, required services, supported backend capabilities, and known degraded modes. The project should avoid claiming support for configurations not tested in CI or a defined hardware matrix. Compatibility promises must be tied to platform/API and state-schema versions rather than vague labels.

### **41.2 Licensing and supply-chain disclosure**

Quartz's own license (and license compatibility of the base distribution, bundled packages, and direct dependencies per §38) must be recorded at architecture freeze and included in release evidence (§40). Agent-produced artifacts and candidate-generated code retain provenance and undergo workspace-policy license checks before publication. Workspace policy does not establish a universal legal rule that every generated artifact inherits the workspace license; ambiguous provenance or licensing requires human/legal review.

### **41.3 Privacy and telemetry**

Quartz MUST NOT transmit diagnostics, event data, or usage telemetry off-host by default. Any future opt-in telemetry requires explicit, revocable consent, a documented data-minimization scope, and the same secret/content-classification rules as §15.2 and §41.4 before transmission. "Sanitized support bundle" (§30) means secrets, credentials, and raw workspace content are excluded by default and only included if an authorized user explicitly adds them.

### **41.4 Event and audit data classification**

Platform and runtime events (§15.2) may reference workspace paths, file contents, or agent memory. Event records inherit the classification of the state they reference (§6); retention policy and access to classified events follow the same ownership/access rules as the underlying state, not a separate, looser audit-log policy.

### **41.5 Contribution and decision governance**

Until a formal governance model is adopted, the project maintainer is the sole architecture-freeze authority (§"Document authority and purpose"). External contributions are accepted under the license in §41.2; a lightweight code-of-conduct and contribution guide should exist before accepting outside code, but are not blockers for solo development phases.

---

# **Part VII — Definitive implementation roadmap**

## **42\. Phase 0: Architecture freeze and design contracts**

**Goal:** eliminate competing authorities and define the minimum implementable contracts.

Deliverables:

- typed ID and schema catalog;  
- principal/identity and authorization threat model;  
- Domain lifecycle and backend trait;  
- command/event distinction and event envelope;  
- capability model and policy compilation contract;  
- resource budget hierarchy;  
- workspace/state ownership and classification model;  
- snapshot/generation/recovery semantics;  
- platform API versioning and error taxonomy;  
- initial Linux feature floor and security tiers;  
- selected repository boundaries and test strategy;  
- a test-oracle mapping for every `INV-01` through `INV-25`, including test ID, expected result, owning subsystem, and suite;  
- IPC contract for peer identity, per-operation authorization, delegation provenance, schema versioning, cancellation, idempotency, and restart behavior;  
- threat-model mapping from each adversary class to at least one mechanism;  
- recorded decision on base distribution/package-management direction before image work.

Exit criteria:

- each core concept has exactly one authoritative owner;  
- every security invariant has a testable statement;  
- every privileged operation has an identified authorization path;  
- failure and stale-command semantics are documented;  
- no implementation depends on an undefined external architecture document.

## **43\. Phase 1: Platform prototype on ordinary Linux**

**Goal:** prove the smallest authoritative platform service.

Deliverables:

- `quartz-types`, initial platform state/policy modules, and API contract;  
- authenticated local IPC proof of concept with live peer identity, request IDs, schema versioning, idempotency, cancellation, and restart semantics;  
- Domain create/inspect/start/stop/destroy flow;  
- actual-versus-desired state inspection;  
- initial event/audit persistence;  
- resource-limit and process-containment proof;  
- fake backend for contract tests;  
- CLI diagnostics and integration tests.

Exit criteria:

- unauthorized callers are denied;  
- an authenticated but over-privileged-looking caller cannot bypass operation policy;  
- the Domain is inspectable in Linux and Quartz state;  
- teardown removes processes and managed resources or explicitly reports residuals;  
- lifecycle events are durable and correlated;  
- failure injection demonstrates reconciliation.

## **44\. Phase 2: Linux container isolation and capability enforcement**

**Goal:** enforce a declared security profile in a real Linux Domain.

Deliverables:

- cgroups v2 budgets and process-count limits;  
- namespaces and mount policy;  
- seccomp and chosen filesystem/LSM restrictions;  
- default-deny network mode plus explicitly granted network modes;  
- backend capability probe;  
- policy compiler and effective-authority reports;  
- rootless-first execution where supported;  
- isolation-tier tests and security-degradation behavior.

Exit criteria:

- tests verify actual controls, not only policy metadata;  
- unsupported restrictions cause denial or explicit authorized downgrade;  
- no ambient host filesystem/network/device access beyond declared policy;  
- orphan process and partial-start cleanup are tested.

## **45\. Phase 3: Workspaces, state, and change control**

**Goal:** safely contain agent work and make modifications reviewable.

Deliverables:

- workspace lifecycle and ownership/access policy;  
- isolated writable workspace mounts;  
- typed workspace operations;  
- Git integration and ChangeSet capture;  
- path/symlink boundary checks;  
- storage quota behavior and reporting;  
- project/environment references;  
- structured shell capability and approval rules.

Exit criteria:

- an agent cannot write outside its authorized workspace;  
- shared workspace access is separately authorized;  
- changes are attributable to execution and produce reviewable diffs;  
- shell access is not implicitly granted by filesystem access.

## **46\. Phase 4: Artifact store and reproducible environments**

**Goal:** identify and reproduce software/environment inputs.

Deliverables:

- immutable artifact identity and content digest;  
- provenance and dependency metadata;  
- package/environment manifest format;  
- read-only shared artifact store where selected;  
- isolated per-project/per-agent package profiles;  
- signature/verification policy;  
- environment creation and inspection APIs.

Exit criteria:

- project package changes do not mutate host packages;  
- an environment can be reconstructed from recorded artifact references where dependencies remain available;  
- artifact identity is distinct from trust status;  
- package/environment changes are audited and reviewable.

## **47\. Phase 5: Snapshots, generations, transactions, and recovery**

**Goal:** recover useful state without undoing current security policy.

Deliverables:

- workspace and Domain snapshots on a selected backend;  
- snapshot metadata and consistency levels;  
- runtime checkpoint references to platform state;  
- transaction and compensation model;  
- immutable candidate generation model;  
- selective restore planning and preview;  
- crash injection and recovery tests.

Exit criteria:

- partial operations are recorded and reconciled;  
- a failed execution can be rolled back within its declared state scope;  
- current grants and trust policy remain in effect after restore;  
- external effects are identified and not falsely reported as reversible;  
- a prior valid generation can be selected without silently overwriting unrelated user data.

## **48\. Phase 6: Agent runtime core integration**

**Goal:** run a persistent agent through the platform without bypassing it.

Deliverables:

- AgentId/ExecutionId/ArchitectureId lifecycle;  
- architecture compiler and CompiledArch;  
- runtime EventStore and checkpointing;  
- goals, turns, task lifecycle, cancellation;  
- platform Domain/API client;  
- capability leases and escalation requests;  
- typed tool registry and workspace operations;  
- event/metrics correlation;  
- runtime harness and replay modes.

Exit criteria:

- agent identity survives execution termination;  
- every execution has a Domain, budget, architecture version, workspace/environment references, and event cursor;  
- runtime requests are authenticated and authorized by platform services;  
- checkpoints cannot restore revoked permissions;  
- a model-produced tool call cannot bypass tool policy or platform authorization.

## **49\. Phase 7: Memory, context, models, and semantic tools**

**Goal:** improve agent usefulness without weakening reproducibility or data policy.

Deliverables:

- model provider interface and model router;  
- usage/cost accounting;  
- context budget planner and provenance;  
- provenance-aware memory and confidence/invalidation model;  
- semantic AST index and rebuildable project indexes;  
- policy-controlled web/content extraction;  
- typed structured tools and secret service integration;  
- deterministic replay fixtures using recorded responses.

Exit criteria:

- data classification governs context and provider access;  
- memory preserves source and uncertainty;  
- indexes can be rebuilt from authoritative sources;  
- model/provider failures have bounded retry and timeout behavior;  
- secrets are not exposed to agents/providers by default.

## **50\. Phase 8: Delegation, organizations, and agent-aware scheduling**

**Goal:** scale from a single execution to bounded coordinated work.

Deliverables:

- AgentSpec and ConstructionPolicy;  
- bounded spawn/topology and hierarchical budgets;  
- Contract state machine and structured inter-agent messages;  
- typed roles and capability profiles;  
- task dependency scheduling;  
- platform resource priority integration;  
- organization-scoped shared state and permissions;  
- termination/revocation propagation.

Exit criteria:

- child agents cannot exceed parent authority/budget;  
- fan-out, depth, retries, and lifetime are bounded;  
- parent termination does not grant or leave unintended authority in detached children;  
- delegated results carry provenance and verification status;  
- scheduler priority never bypasses hard platform resource/security limits.

## **51\. Phase 9: Verification, evaluation, experiments, and evolution**

**Goal:** support measurable improvement while keeping candidates outside trusted state.

Deliverables:

- evidence graph and typed claims;  
- critique and independent verification loops;  
- EvaluationProfile and multi-objective evaluation;  
- train/validation/holdout gates;  
- counterfactual environments and controlled experiments;  
- Genome and mutation operators for approved architecture fields;  
- candidate environment and promotion policy;  
- flight records and failure autopsy reports.

Exit criteria:

- candidate evolution cannot change its own grants or verification policy;  
- promotion requires recorded thresholds and authorization;  
- evaluation data leakage is considered and tested;  
- reputation does not grant authority;  
- failures produce evidence-linked analysis and preserve unknowns rather than inventing causes.

## **52\. Phase 10: User experience and system dashboard**

**Goal:** expose platform and runtime state without moving authority into the UI.

Deliverables:

- usable CLI for system and agent operations;  
- desktop dashboard and Domain inspector;  
- resource and model usage views;  
- workspace diff and ChangeSet review;  
- capability approval panel;  
- event timeline and flight record viewer;  
- snapshot/generation/recovery UI;  
- notifications, diagnostics, and sanitized support bundles.

Exit criteria:

- critical operations remain available through CLI;  
- UI clearly distinguishes desired/actual state and authoritative/derived information;  
- high-risk operations show scope and impact;  
- every UI action uses the authenticated API and records relevant decisions.

## **53\. Phase 11: Native build and Quartz system environment**

**Goal:** turn the proven platform into a coherent installable system environment.

Deliverables:

- chosen base distribution and package strategy;  
- reproducible Quartz platform/runtime environment;  
- service units and privilege-separated helpers as justified;  
- base generation and update workflow;  
- first-boot capability probe;  
- signed artifacts and dependency manifests;  
- system integration tests and rollback path.

Exit criteria:

- system can be built and installed from documented inputs;  
- boot probe reports real capabilities;  
- failed update can recover to a known generation;  
- runtime and platform versions are compatible by explicit API/schema contracts;  
- security updates and rollback policy are tested.

## **54\. Phase 12: Installer, release channels, and compatibility**

**Goal:** deliver a controlled, supportable Linux distribution.

Deliverables:

- installer and recovery media;  
- development/preview/stable release channels;  
- package/OCI/application compatibility plan;  
- signed update manifests;  
- release evidence bundle and SBOM;  
- hardware/kernel support matrix;  
- upgrade, migration, downgrade, and rollback tests;  
- user documentation and support diagnostics.

Exit criteria:

- installation and recovery work on the declared support matrix;  
- releases are reproducible to the defined level and verifiably signed;  
- update failures preserve user data and expose recovery options;  
- compatibility layers preserve explicit trust and sandbox policy.

## **55\. Phase 13: Advanced Linux integration and research**

**Goal:** pursue deeper integration only where measured evidence supports it.

Potential work:

- VM backend for stronger isolation;  
- deeper cgroup scheduling and resource mediation;  
- filesystem-specific snapshot optimization;  
- eBPF-based observation or policy where justified;  
- Rust-based kernel components only for proven gaps;  
- more advanced GPU scheduling;  
- specialized agent-aware system interfaces.

Entry criteria for any kernel module or custom kernel work:

1. Identify a Quartz requirement Linux userspace cannot meet adequately.  
2. Identify the precise kernel abstraction or limitation causing the gap.  
3. Evaluate userspace, LSM, eBPF, filesystem, systemd, and VM alternatives.  
4. Quantify expected benefit and performance/security trade-offs.  
5. Define a test strategy, maintenance plan, and safe fallback.  
6. Obtain explicit architecture approval before implementation.

---

# **Part VIII — Invariants, acceptance criteria, and decision register**

## **56\. System-wide invariants**

Each invariant below is a requirement ID (`INV-NN`). Phase 0 is not complete until every ID maps to a named test oracle with a test identifier, expected result, and responsible subsystem. A principle that cannot be tested as written must be revised or explicitly marked non-testable with an accountable rationale. The table after the invariant list provides the initial oracle mapping; §35's suites cite these IDs as coverage grows.

1. **INV-01 — One authority per concept.** No parallel Domain, identity, generation, or recovery authority may evolve independently.  
2. **INV-02 — Orchestration is not authority.** `quartzd` coordinates; platform services authorize and enforce.  
3. **INV-03 — Authenticated callers.** Local process identity is established by OS-backed credentials or an equivalently protected mechanism.  
4. **INV-04 — Per-operation authorization.** Every privileged operation is checked against current policy and scope.  
5. **INV-05 — No ambient authority.** Authority is explicit, bounded, attributable, and revocable.  
6. **INV-06 — Delegation only narrows.** A child cannot receive more authority than the delegator possesses.  
7. **INV-07 — Agent identity persists; execution is temporary.** Agent, execution, architecture, principal, Domain, and process identities are distinct.  
8. **INV-08 — Model output is untrusted.** It is a proposal, not a policy decision or verified fact.  
9. **INV-09 — Hard resource limits are platform-enforced.** Agent scheduling cannot override them.  
10. **INV-10 — Domains have explicit generations.** Stale commands are rejected and teardown is idempotent.  
11. **INV-11 — Unsupported controls are never falsely claimed.** Capability probing and effective-policy inspection are mandatory.  
12. **INV-12 — Events are tamper-evident.** Corrections are new records with references; hash-chain checkpoints are anchored off-host where configured, and the system does not claim tamper-proof storage.  
13. **INV-13 — Commands are not events.** Requests and successful transitions are distinguished.  
14. **INV-14 — Metrics are not authoritative state.** High-frequency observations are stored separately from durable transitions.  
15. **INV-15 — Derived indexes are rebuildable.** They do not supersede source data.  
16. **INV-16 — Snapshots do not reverse external effects.** Irreversible effects are classified and reported.  
17. **INV-17 — Recovery does not restore obsolete authority.** Current policy and revocations remain effective.  
18. **INV-18 — Published generations and artifacts are immutable.** Changes create new identities/versions.  
19. **INV-19 — Candidate evolution is isolated.** Candidates cannot rewrite trusted policy or release authority.  
20. **INV-20 — Verification is independent where risk warrants.** Multiple agents agreeing is not sufficient proof; see §26 for concrete independence criteria.  
21. **INV-21 — Failure is visible.** Partial completion, cleanup failure, degraded isolation, and uncertainty are recorded.  
22. **INV-22 — Security degradation is explicit.** Requested guarantees are either enforced, denied, or downgraded only with authorized acknowledgement.  
23. **INV-23 — Linux is the product target.** Cross-platform product requirements do not drive core architecture.  
24. **INV-24 — Kernel work requires evidence.** A custom kernel is not a goal in itself.  
25. **INV-25 — Ingested content is not instruction.** Directives embedded in content an agent reads (§3, §22) are tainted data, never capability requests or policy changes; context taint, the rule of two, quarantined reading, and normal authorization are enforced.

### **Initial invariant-to-test oracle map**

| Invariant | Initial test oracle | Expected result / owner |
| :---- | :---- | :---- |
| INV-01 | `arch_single_authority_contract` | Duplicate authoritative owners fail architecture/contract tests; architecture governance |
| INV-02 | `security_no_daemon_bypass` | Direct T0-to-T2 privileged request is denied; privilege boundary |
| INV-03 | `ipc_live_peer_identity` | Forged/reused PID or dead peer is rejected; IPC service |
| INV-04 | `authz_per_operation_and_commit` | Unauthorized and commit-time-revoked mutations are denied; policy service |
| INV-05 | `capability_no_ambient_authority` | Workload without a lease cannot perform protected operation; platform enforcement |
| INV-06 | `capability_attenuation_property` | Property-based tests prove attenuation never expands the permitted operation set; token verifier |
| INV-07 | `identity_scope_separation` | Agent/execution/principal/Domain/process IDs cannot be substituted; runtime/types |
| INV-08 | `model_output_is_proposal` | Model-generated authorization claims do not grant permissions; tool boundary |
| INV-09 | `resource_limit_kernel_enforcement` | CPU/memory/process limits hold under adversarial load; Linux backend |
| INV-10 | `stale_generation_and_idempotent_teardown` | Stale commands reject; repeated teardown is safe; lifecycle controller |
| INV-11 | `canary_matches_effective_policy` | Forbidden-operation canaries fail as expected; mismatch blocks start; Domain backend |
| INV-12 | `audit_chain_tamper_detection` | Injected edit/deletion is detected when anchored checkpoint exists; audit subsystem |
| INV-13 | `command_event_distinction` | Failed request is not recorded as successful transition; event subsystem |
| INV-14 | `metrics_not_authoritative_state` | Metrics cannot mutate lifecycle state; storage/event subsystem |
| INV-15 | `derived_index_rebuild` | Rebuilt index matches source records; storage subsystem |
| INV-16 | `external_effect_restore_semantics` | Restore reports external effects as uncertain/not undone; recovery subsystem |
| INV-17 | `restore_current_revocation_epoch` | Snapshot grants are not restored; revoked grants are rejected; recovery/policy |
| INV-18 | `immutable_artifact_generation` | Mutating published content creates a new digest/identity; artifact store |
| INV-19 | `candidate_trust_boundary` | Candidate cannot modify trusted policy or release keys; evolution gate |
| INV-20 | `verification_oracle_precedence` | Deterministic failure blocks promotion despite positive LLM judge; verifier |
| INV-21 | `partial_failure_visible` | Injected partial failure produces an explicit state/event; lifecycle controller |
| INV-22 | `degraded_security_is_explicit` | Missing control is reported degraded or refused, never falsely enforced; capability probe |
| INV-23 | `linux_target_contract` | Core build/test contract targets supported Linux environments; build/release |
| INV-24 | `kernel_work_requires_adr` | Kernel-specific work without evidence/approval fails architecture review; governance |
| INV-25 | `taint_and_rule_of_two` | Taint propagates and forbidden risk-property combinations require approval; context/policy |

## **57\. First end-to-end acceptance milestone**

The first meaningful system milestone is complete only when the following flow is demonstrated on a real Linux host:

1. An authenticated client requests a Domain using a typed API.  
2. The platform authenticates the caller and authorizes the operation.  
3. The platform creates a Domain with a declared security profile and resource budget.  
4. A workload executes in an isolated workspace with only declared capabilities.  
5. The platform inspects actual Linux state and reports the applied controls.  
6. Unauthorized filesystem, network, device, and privilege operations are denied according to the declared profile.  
7. Resource limits and process-tree supervision behave as specified.  
8. Events record request, authorization, lifecycle transitions, denials, resource outcomes, and termination.  
9. The workload can be stopped and all managed resources cleaned up; residuals are explicitly reported.  
10. Workspace data can be snapshotted and recovered without restoring obsolete grants or pretending external effects were undone.  
11. Crash injection at startup, execution, and teardown is reconciled safely.  
12. The same platform API is then used by a minimal Quartz agent runtime without bypassing the platform boundary.

## **58\. Success metrics**

Success is measured by:

- isolation correctness and absence of unauthorized access in adversarial tests;  
- resource-limit enforcement and fairness under contention;  
- Domain startup/teardown overhead and cleanup reliability;  
- transaction correctness and recoverability under injected failure;  
- recovery time, data integrity, and selective restore correctness;  
- reproducibility of environments and release artifacts;  
- event durability, audit completeness, and trace correlation;  
- agent task success rate with independent verification;  
- model/tool cost, latency, timeout behavior, and failure recovery;  
- usability of CLI/desktop diagnostics and change review;  
- release build reproducibility, update safety, and rollback success.

“Has a custom kernel” is not a success metric.

## **59\. Decisions to resolve during Phase 0**

These are deliberate open implementation choices, not dependencies on other documents:

1. **Base distribution:** select a single Linux base after testing package availability, reproducibility, hardware support, and update/rollback requirements.  
2. **Package/environment technology:** decide whether Nix/NixOS is the primary model or whether another base package system is retained behind Quartz's artifact/environment interfaces. Do not run two competing authorities.  
3. **Filesystem and snapshot backend:** select the initial supported filesystem/backend based on snapshot, quota, recovery, and operational requirements.  
4. **IPC/API transport and schema format:** select a local transport and serialization/IDL format (e.g. Protobuf or Cap'n Proto) based on pidfd/live-peer authentication support, schema evolution/versioning, cross-language bindings, serialization overhead, cancellation semantics, idempotency support, and tooling maturity. Regardless of transport, the contract must include authenticated peer identity, per-operation authorization, delegation provenance, request IDs, deadlines, cancellation, idempotency keys, and restart/query semantics.  
5. **Initial service process layout:** decide which logical services start in-process and which need separate privilege/crash boundaries.  
6. **Event and metadata storage specifics:** §34 sets SQLite with WAL as the default early engine; this decision is narrowed to confirming exact version/backup cadence, migration tooling, and corruption-recovery testing rather than re-opening engine choice.  
7. **Initial isolation tier:** define the minimum supported kernel features and behavior when a host cannot satisfy the requested tier.  
8. **Secret service:** define secret storage, access mediation, audit, expiry, and provider disclosure policy before exposing secrets to agents.  
9. **External effect taxonomy:** define operation classes and replay/compensation semantics for network, Git, and third-party integrations.  
10. **Release support matrix:** define supported CPU architectures, kernel floor, init/system service assumptions, and test environments.

## **60\. Final architecture rule**

For every proposed feature, answer these questions before implementation:

1. Does it belong to the platform, the agent runtime, or the user-facing layer?  
2. Which component is the single authoritative owner of its state and invariants?  
3. Can it be implemented deterministically, and does it genuinely require an agent/model?  
4. What authority does it need, who grants that authority, and how is it revoked?  
5. What happens if the caller is malicious, the agent lies, the process crashes, the resource is exhausted, or the operation partially succeeds?  
6. What evidence demonstrates that the feature works and that its security claims are true?  
7. How can it be inspected, tested, updated, and recovered without violating current policy?

If these questions have precise, testable answers, the feature is ready to enter the implementation plan. If not, it remains a proposal.

---

# **Appendix A — Canonical terminology**

| Term | Canonical meaning |
| :---- | :---- |
| Agent | Persistent autonomous runtime identity with goals, architecture, memory references and history. |
| Execution | One bounded run/attempt associated with an agent and a specific architecture. |
| Architecture | Versioned declarative description of agent behavior. |
| CompiledArch | Validated, resolved, executable architecture plus dependency/capability metadata. |
| Principal | Authenticated identity used by platform authorization. |
| Capability | Scoped authority to perform specified operations on specified resources. |
| Domain | Lifecycle-managed execution, authority, resource, state, and recovery boundary. |
| Workspace | Managed project/task working area with access control and change tracking. |
| Environment | Reproducible runtime/tool/dependency/configuration collection. |
| Artifact | Immutable or versioned content with identity, provenance and verification metadata. |
| Generation | Immutable published system/environment state. |
| Transaction | Coordinated multi-step operation with declared consistency and failure semantics. |
| Snapshot | Captured state for a defined scope and consistency level. |
| Recovery point | Coordinated references to state snapshots and event cursors used for recovery. |
| Event | Append-only record of an accepted transition or observed fact. |
| Command | Request to attempt an operation or state transition. |
| ChangeSet | Reviewable, provenance-linked proposed workspace change. |
| Contract | Bounded delegation/task agreement with explicit lifecycle and acceptance criteria. |
| Evidence | Traceable material supporting or contradicting a claim. |
| Reputation | Derived performance record; never authority. |
| FlightRecord | Bundle of runtime events, metrics and execution references for analysis. |

# **Appendix B — Canonical initial event families**

Event names are illustrative typed families; the schema and compatibility policy govern exact fields and versioning.

### **Platform events**

- `PrincipalAuthenticated`, `AuthorizationGranted`, `AuthorizationDenied`  
- `CapabilityGranted`, `CapabilityRevoked`, `DelegationCreated`, `DelegationRevoked`  
- `DomainProvisioningStarted`, `DomainReady`, `DomainActivated`, `DomainSuspended`, `DomainDegraded`, `DomainLost`, `DomainTerminating`, `DomainDestroyed`  
- `ExecutionStarted`, `ExecutionStopped`, `ProcessSpawned`, `ProcessExited`, `ResourceLimitReached`  
- `WorkspaceCreated`, `WorkspaceMounted`, `WorkspaceUnmounted`, `ChangeSetCreated`, `ChangeSetApproved`, `ChangeSetRejected`, `ChangeSetMerged`  
- `ArtifactPublished`, `ArtifactVerified`, `ArtifactRejected`, `EnvironmentCreated`  
- `TransactionStarted`, `TransactionPrepared`, `TransactionCommitted`, `TransactionAborted`, `CompensationStarted`, `RecoveryRequired`  
- `SnapshotCreated`, `RestorePlanned`, `RestoreStarted`, `RestoreCompleted`, `RestoreFailed`  
- `GenerationBuilt`, `GenerationVerified`, `GenerationPromoted`, `GenerationRolledBack`  
- `PolicyChanged`, `SecurityModeChanged`, `BackendCapabilityChanged`, `AuditIntegrityCheckFailed`

### **Runtime events**

- `AgentCreated`, `ArchitectureCompiled`, `ArchitecturePromoted`, `AgentStatusChanged`, `AgentTerminated`  
- `GoalSet`, `TaskCreated`, `TaskAssigned`, `TaskStarted`, `TaskBlocked`, `TaskCompleted`, `TaskFailed`, `TaskCancelled`  
- `ModelRequestStarted`, `ModelResponseReceived`, `ModelRequestFailed`, `RoutingDecisionMade`  
- `ToolCallRequested`, `ToolCallAuthorized`, `ToolCallDenied`, `ToolCallStarted`, `ToolCallCompleted`, `ToolCallFailed`  
- `MemoryWritten`, `MemoryRevised`, `MemoryInvalidated`, `EvidenceAdded`, `ClaimUpdated`  
- `CheckpointCreated`, `ReplayStarted`, `ReplayCompleted`, `FlightRecordCreated`, `AutopsyCompleted`  
- `AgentSpawnRequested`, `AgentSpawned`, `ContractCreated`, `ContractTransitioned`, `AgentMessageSent`, `AgentMessageReceived`  
- `ExperimentStarted`, `ExperimentCompleted`, `EvaluationCompleted`, `CandidatePromoted`, `CandidateRejected`

Events must be emitted only when the represented condition is true. For example, `ToolCallCompleted` must not be emitted for a request that was merely accepted or started.

# **Appendix C — Canonical error classes**

The implementation should expose stable machine-readable error classes such as:

- `Unauthenticated`, `Unauthorized`, `CapabilityMissing`, `CapabilityExpired`, `CapabilityRevoked`, `DelegationInvalid`;  
- `ObjectNotFound`, `ObjectConflict`, `InvalidTransition`, `CommandStale`, `GenerationMismatch`;  
- `UnsupportedBackendCapability`, `SecurityProfileUnsatisfied`, `SecurityDegraded`, `PolicyCompilationFailed`;  
- `ResourceUnavailable`, `BudgetExceeded`, `QuotaExceeded`, `DeadlineExceeded`;  
- `InvalidInput`, `SchemaVersionUnsupported`, `ArtifactIntegrityFailed`, `ProvenanceInsufficient`;  
- `OperationTimedOut`, `OperationCancelled`, `OperationPartiallyCompleted`, `CompensationFailed`, `RecoveryRequired`;  
- `BackendUnavailable`, `ProcessContainmentFailed`, `CleanupIncomplete`, `SnapshotInconsistent`, `RestoreConflict`;  
- `ExternalEffectUncertain`, `ReplayUnsafe`, `VerificationFailed`, `PromotionDenied`.

Errors should include safe diagnostic context and relevant IDs but must not leak secrets or sensitive content. Error classes are versioned API behavior and should not depend on parsing human-readable strings.

# **Appendix D — Initial acceptance checklist**

- [ ] Architecture freeze decisions are recorded.  
- [ ] All core IDs are typed and distinct.  
- [ ] Authenticated IPC verifies a live peer and defines schema, cancellation, idempotency, delegation provenance, and restart semantics.  
- [ ] Authenticated IPC and per-operation authorization work.  
- [ ] Domain lifecycle is implemented with explicit desired/actual state.  
- [ ] Linux isolation controls are verified from actual host state and challenged by in-Domain canaries.  
- [ ] Resource limits and cleanup are tested under failure.  
- [ ] Workspace path and symlink boundaries are enforced.  
- [ ] Platform and runtime events are distinct but correlated.  
- [ ] Metrics are separate from durable control events.  
- [ ] Artifact provenance and environment references are reproducible.  
- [ ] Snapshot and restore preserve current policy and revocations.  
- [ ] Runtime checkpoints reference platform state without owning it.  
- [ ] Agent tool calls cannot bypass capability/policy checks.  
- [ ] Delegation narrows authority and budgets through attenuable tokens, current epochs, and commit-time revalidation.  
- [ ] Audit tampering is detected through hash chains and signed external checkpoints where configured.  
- [ ] Every INV-01 through INV-25 maps to a named test oracle with an expected result and owning subsystem.  
- [ ] Outbound Domain traffic uses the single egress proxy; uncertain sensitive payloads are denied or require approval.  
- [ ] TUF expiry and rollback protection are exercised end to end.  
- [ ] Off-host backup and restore are tested.  
- [ ] Candidate evolution cannot modify trusted policy or release authority.  
- [ ] CLI works without the desktop.  
- [ ] Release artifacts, dependency metadata, and rollback path are verified.

---

**End of canonical plan v0.1.**