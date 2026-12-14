# Phase 0: Threat Model & IPC Contract (§3, §8.4, §42)

## 1. Adversary Classes -> Mitigations (§3)

| Adversary Class | Primary Mitigation Mechanism |
| :--- | :--- |
| Malicious or compromised tool / MCP server | Typed tool schemas, capability leases, Domain isolation, default-deny egress proxy |
| Indirect prompt injection (`EXTERNAL` content) | Context taint tags (`PLATFORM`/`OPERATOR`/`VERIFIED`/`EXTERNAL`/`MODEL`), Rule of Two, quarantined readers |
| Compromised dependency or build input | Pinned `Cargo.lock`, `rust-toolchain.toml`, content-addressed artifacts, TUF metadata verification |
| Local CLI/API misuse or confused deputy | Three-tier privilege separation (T0/T1/T2), OS-backed peer identity (`pidfd`/`SO_PEERCRED`), per-op + commit-time authz |
| Network-adjacent attacker (if remote enabled) | Remote access disabled by default (§28.3); explicit threat model required before enabling |
| Candidate architecture / delegated agent | Attenuation-only capability tokens, monotonically increasing revocation epochs, isolated candidate boundary |

## 2. Authenticated Local IPC Contract (§8.4)

Every local IPC request MUST carry:
- `schema_version`: Semantic protocol version (`ApiVersion { major, minor }`). Unknown versions fail closed.
- `request_id`: Unique `CommandId` for correlation and restart/query lookup.
- `idempotency_key`: Caller-supplied key for retryable mutations; duplicate keys return original result or `InProgress`.
- `peer_identity`: OS-derived peer credentials (`uid`, `gid`, `pid`, optional `pidfd` live-process check). Caller-supplied PIDs are never trusted alone.
- `principal_id` & `execution_id`: Authenticated principal and optional execution context.
- `operation`: Typed operation enum (no arbitrary shell strings).
- `target_generation`: Expected object generation for optimistic fencing (`CommandStale` on mismatch).
- `deadline`: Request expiry timestamp (`DeadlineExceeded` if expired).
- `delegation_chain`: Optional parent grant + attenuation caveats + revocation epoch.
