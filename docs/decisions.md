# Phase 0: Architecture Freeze Decisions (§59)

This document records the 10 mandatory Phase 0 decisions from **§59** of the Quartz Canonical Architecture and Implementation Plan v0.1.

| # | Decision Area | Selected Baseline | Rationale & Authority Rule |
| :--- | :--- | :--- | :--- |
| 1 | **Base distribution** | **Date-pinned x86-64 Arch Linux base** (`build/bootstrap/build-quartz-arch-root.sh`) with **systemd**, immutable `/usr` (boot-verified), and pinned **`7.3.7-quartz`** kernel | Matches the rootless hybrid ISO (`build/images/build-hybrid-iso.sh`) and `quartz system` Btrfs snapshot/rollback lifecycle; replaces the earlier LFS native-image proposal. |
| 2 | **Package/environment technology** | **`axon`** system package manager + project-scoped environments behind `quartz-package` / `quartz-artifact` interfaces | `axon` manages system packages; project-scoped artifact environments remain isolated per workspace (§13.2). |
| 3 | **Filesystem and snapshot backend** | **btrfs** (with copy-on-write subvolumes) + **OverlayFS** fallback; logical quota tracking verified independently | §34 forbids relying on btrfs qgroups alone until overhead/accuracy are measured. |
| 4 | **IPC/API transport & schema format** | **Unix domain sockets** (`SO_PEERCRED` + `pidfd` on Linux) with **versioned JSON/CBOR typed envelopes** (migrating to Cap'n Proto/Protobuf at API freeze) | Supports OS-backed live peer identity, request IDs, deadlines, cancellation, and idempotency keys (§8.4). |
| 5 | **Initial service process layout** | Three strict privilege tiers from Prototype 1: **T0** (`quartzd`, CLI, runtime), **T1** (`quartz-policy` signer), **T2** (`quartz-t2-helper` narrow privileged helper) | Enforces §7.2 and INV-02: no single process holds both request-handling and host-enforcement authority. |
| 6 | **Event and metadata storage** | **SQLite with WAL** (`rusqlite` bundled), synchronous=FULL for audit/outbox, transactional outbox pattern | Matches §15.3 & §34; single-transaction commit for state + outbox event. |
| 7 | **Initial isolation tier** | Rootless-first Linux namespaces (user, mount, pid, net, ipc, uts) + cgroups v2 + seccomp + Landlock; explicit `Enforced`/`Unsupported`/`Degraded` reporting | Matches §9.2 & INV-11/INV-22: missing controls block start or require explicit degraded acknowledgement. |
| 8 | **Secret service** | Dedicated `quartz-secret` mediation; no ambient env injection; purpose/destination checks; redacted from logs/support bundles | Matches §6 & §10.2. |
| 9 | **External effect taxonomy** | `LocalReversible`, `LocalCompensatable`, `ExternalIdempotent`, `ExternalIrreversible` | Matches §14.6 & INV-16: snapshots never claim to undo `ExternalIrreversible` effects. |
| 10 | **Release support matrix** | `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, Linux kernel >= 6.1 (cgroups v2, pidfd, Landlock ABI >= 3), systemd | Matches §41.1 & INV-23. |
