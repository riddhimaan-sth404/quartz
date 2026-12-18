# Quartz

**A Linux-native platform for running autonomous agents inside supervised, capability-enforced sandboxes.**

Quartz pairs an Arch-based immutable Linux distribution with a Rust platform that gives every agent workload a real security boundary: isolated Domains, typed privileged operations, attested isolation, snapshot rollback, and a tamper-evident audit trail.

Install the platform daemon on any systemd Linux host:

```sh
curl -fsSL https://riddhimaan-sth404.github.io/quartz/install.sh | bash
```

![Quartz Security Center](docs/screenshots/06-security-center-overview.png)

## Key features

### Agent isolation

Most AI agents today run in ordinary containers (often as root) or directly on a developer's machine. Quartz treats an agent as an untrusted workload:

- **Three privilege tiers.** T0 `quartzd` orchestrates with no host privilege; T1 `quartz-t1-policy` holds the signing key; T2 `quartz-t2-helper` performs narrow typed root operations. No single process holds both request handling and host enforcement.
- **Real kernel isolation per Domain.** User, mount, PID, IPC, UTS and network namespaces, seccomp-BPF, Landlock, cgroups v2, rlimits - plus a versioned in-Domain canary that attests what the kernel actually enforced.
- **Attestation, not configuration intent.** A Domain is reported ready only after the canary proves host paths, network, privilege changes and mounts are denied.
- **Recovery is part of the model.** A compromised Domain is frozen, killed, quarantined, rolled back to a clean Btrfs snapshot, re-attested, and only then thawed. A failed recovery keeps it frozen, and a bounded lease guarantees it is not left frozen with live processes forever.
- **Tamper-evident audit.** Admissions, denials and state transitions are hash-chained platform events.

### Operating system

- **Immutable base** - Arch-based root with a read-only, digest-verified `/usr`; `quartz-immutable-base.service` enforces it at boot.
- **Atomic generations and rollback** - every change publishes a new generation; Btrfs snapshots plus `quartz system rollback` return to the previous good state, with a rollback boot entry kept available.
- **Own package store** - content-addressed immutable blobs, layered profiles (host / platform / project / execution / user app), per-project installs that never mutate the host, and generation rollback via `axon` / `quartz pkg`.
- **Graphical installer** - GTK installer with LUKS2 disk encryption, Secure Boot shim, multi-boot detection, offline install from the medium, and optional snapshots.
- **One tree, many targets** - hybrid BIOS/UEFI ISO, VM image, WSL image and exportable rootfs built from the same sources.
- **Desktop** - GNOME session with the Quartz Security Center panel and shell extension, NVIDIA extras switcher, and CPU tuning helper.
- **Verified updates** - TUF-rooted metadata with pinned root keys, threshold signatures, and rollback protection (`quartz system update`).
- **Boot health** - boots are verified and marked healthy; an unhealthy boot can fall back to the last-good generation.

## Install

On a systemd Linux host (Arch, Debian/Ubuntu, Fedora, openSUSE, Alpine or Void):

```sh
curl -fsSL https://riddhimaan-sth404.github.io/quartz/install.sh | bash
```

The installer detects the distribution, installs missing dependencies, uses a prebuilt release when available (falling back to a source build), installs the `quartzd` / T1 / T2 systemd units, enables them, and runs `quartzd --check`. Options: `--from-source`, `--version <tag>`, `--prefix <dir>`, `--no-systemd`, `--uninstall`. The script itself lives at [`docs/install.sh`](docs/install.sh) and is served by GitHub Pages from the `docs/` folder.

## Benchmark: same program, four environments

One unprivileged test program performs 14 actions (read host files, write outside the workspace, create namespaces, change identity, trace processes, reach the network) in each environment. Full harness and data: [`benchmarks/README.md`](benchmarks/README.md).

| Environment | Blocked | Allowed | Time |
|---|---|---|---|
| Your normal desktop | 4 / 14 | 10 | ~70 ms |
| Normal app container (Podman) | 5 / 14 | 9 | ~190 ms |
| Hardened Kubernetes pod | 6 / 14 | 8 | ~1370 ms |
| **Quartz sandbox** | **13 / 14** | **1** (`/tmp`) | **65 ms startup** |

Quartz was the only environment that denied host file reads (`/etc/passwd`), home-directory writes, user-namespace creation, `setuid`, `ptrace`, `clone3`, `io_uring`, D-Bus and internet access. Over five separate runs: desktop 68-91 ms, container 181-196 ms, Kubernetes pod 1360-1380 ms.

![Benchmark bar graph](benchmarks/summary-graph.png)

## See it

### Installer

![Quartz installer welcome](docs/screenshots/01-installer-welcome.png)

### Domains, quarantine and recovery

![Domain overview](docs/screenshots/06-security-center-overview.png)
![Quarantined domain](docs/screenshots/07-security-center-quarantine.png)
![Snapshot and restore](docs/screenshots/08-live-domain-snapshot-restore.png)

### Recorded demos

![cgroup delegation](docs/media/00_cgroup_delegation.gif)
![hard denial of a file write](docs/media/01_hard_denial_write.gif)

![hard denial of egress](docs/media/02_hard_denial_egress.gif)
![rollback recovery](docs/media/03_rollback_recovery.gif)

Full clips are in [`demo-clips/`](demo-clips). Benchmark videos and reports are generated locally under `benchmarks/results/` (gitignored).

## Architecture

```
Clients / agents / desktop
        │
        ▼
T0  quartzd            orchestrates, authenticates peers, owns Domain lifecycle
        │  signed bundles
        ▼
T1  quartz-t1-policy   holds the signing key, validates and signs policy bundles
        │
        ▼
T2  quartz-t2-helper   narrow typed root ops: cgroups, netns, freeze/kill,
        │              snapshots, restore; verifies the T1 signature
        ▼
Linux kernel           namespaces · cgroups v2 · seccomp · Landlock · Btrfs
```

Every Domain is a separate execution boundary. A workload gets a single-UID user namespace, no new privileges, a seccomp filter that denies namespace/mount/ptrace/identity changes, a Landlock allow-list, cgroup limits, and a private PID namespace. T2 is the only component with host privilege, and it accepts only short-lived, single-use, signed bundles.

## Repository layout

| Path | Contents |
|---|---|
| `crates/foundational` | IDs, errors, canonical digests, peer identity |
| `crates/platform` | Policy and tokens, audit, SQLite store, API, workspace, package manager, secrets, recovery |
| `crates/runtime-core` | Architecture compiler, capability leases, agent kernel, spawn topology |
| `crates/intelligence` | Model router, context taint, memory, semantic index, tools, web, transport |
| `crates/verification-evolution` | Evidence, critique, reputation, verification, evaluation, evolution |
| `system/` | `quartzd`, T1/T2 helpers, Linux backend, systemd units |
| `cli/` | `quartz` / `axon` command line |
| `build/` | Image, ISO, installer and release tooling |
| `benchmarks/` | Isolation benchmark harness, graph and recorded results |
| `docs/` | Architecture, threat model, decisions, screenshots |

## Build and run

```sh
cargo build --workspace
cargo test --workspace
benchmarks/run-benchmark.sh
```

Requires Linux and Rust 1.98+ (`rust-toolchain.toml`).

## Documentation

- [Architecture](docs/architecture-v0.1.md)
- [Threat model](docs/threat-model.md)
- [Decisions](docs/decisions.md)
- [Invariant oracle map](docs/invariants-oracle-map.md)

## Status

Early (v0.1.0-beta.0). The three-tier separation, Domain lifecycle, attested sandbox, recovery and audit are implemented and tested. Per-Domain UID isolation, the authenticated egress proxy and off-host audit anchoring are roadmap items, and host root is never assumed to be containable.

License: Apache-2.0.
