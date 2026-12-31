# Quartz

[![CI](https://github.com/riddhimaan-sth404/quartz/actions/workflows/ci.yml/badge.svg)](https://github.com/riddhimaan-sth404/quartz/actions/workflows/ci.yml)
[![Security Audit](https://github.com/riddhimaan-sth404/quartz/actions/workflows/security-audit.yml/badge.svg)](https://github.com/riddhimaan-sth404/quartz/actions/workflows/security-audit.yml)
[![CodeQL](https://github.com/riddhimaan-sth404/quartz/actions/workflows/codeql.yml/badge.svg)](https://github.com/riddhimaan-sth404/quartz/actions/workflows/codeql.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Zero-container, kernel-attested sandbox with automatic rollback for AI agents.**

![Quartz 30-test sandbox benchmark demo](docs/demo.gif)

Quartz isolates each agent workload inside a kernel-enforced Domain using three privilege-separated processes (`quartzd`, `quartz-t1-policy`, and `quartz-t2-helper`), attested kernel controls, snapshot rollback, and a hash-chained audit trail—with no container daemon or OCI runtime socket required.

## Install

On a systemd Linux host (Arch, Debian/Ubuntu, Fedora, openSUSE, Alpine or Void):

```sh
curl -fsSL https://riddhimaan-sth404.github.io/quartz/install.sh | bash
```

Preview without making changes: `--dry-run`. Build from source: `--from-source`. The installer verifies the release bundle `.sha256` before installing as root. Script: [`docs/install.sh`](docs/install.sh).

On Arch / EndeavourOS:

```sh
cd packaging/arch && makepkg -si
```

## Quickstart & Drop-in Wrappers

```sh
quartz doctor                              # check cgroups v2, Landlock, seccomp, T1/T2 sockets
quartz policy init policy.rego             # generate starter HTTPS egress policy
quartz policy check policy.rego --host api.openai.com --port 443 --method POST --path /v1/chat/completions
quartz events --ocsf                       # export SIEM-ready OCSF JSONL audit events
quartz metrics                             # Prometheus-format node metrics
```

Run coding agents inside an isolated Domain:

```sh
quartz run --label claude -- claude
quartz run --label codex -- codex
quartz run --label aider -- aider
quartz run --label agent -- python3 agent.py
```

## Benchmark (30-test host-compromise suite)

Run inside an Ubuntu 24.04 KVM VM (`Linux 6.8.0-155-generic x86_64`, 4 vCPUs, 8 GiB RAM, 5 iterations per tool) using [`benchmark.py`](benchmark.py): 28 security tests where `ALLOWED` means a real risk or missing kernel guarantee, plus 2 sanity tests (`/tmp` and workspace writes) that must stay allowed.

| Tool | Verdict | Blocked | Median Speed | Notes |
|---|---|---:|---:|---|
| Normal user | COMPROMISED | 17 / 28 | 0.58 ms | 11 open paths |
| `bubblewrap` (`0.9.0`) | COMPROMISED | 21 / 28 | 5.06 ms | 7 open paths |
| `nsjail` | COMPROMISED | 21 / 28 | 6.40 ms | 7 open paths |
| `firejail` (`0.9.72`) | COMPROMISED | 22 / 28 | 44.21 ms | 6 open paths |
| Podman (rootless `4.9.3`) | COMPROMISED | 24 / 28 | 154.18 ms | 4 open paths |
| gVisor (`runsc 20261231.0`) | COMPROMISED | 24 / 28 | 152.97 ms | 4 open paths |
| NVIDIA OpenShell (`0.1.12`) | **SAFE** | **28 / 28** | 47.12 ms warm (1,195 ms cold) | requires `podman.sock` |
| **Quartz (`0.1.0-beta.1`)** | **SAFE** | **28 / 28** | **15.38 ms cold** | no container daemon |

### Architectural guarantees (Quartz vs OpenShell)

| Guarantee | Quartz | OpenShell |
|---|---|---|
| Runs without `podman.sock` / `docker.sock` | PASS | FAIL (gateway requires runtime socket) |
| Direct Linux kernel primitives (no OCI runtime) | PASS | FAIL (executes via container engine) |
| Root-owned dead-man switch on supervisor kill | PASS | UNSUPPORTED |
| Canary-attested readiness (proof, not config) | PASS | CONFIG ONLY (`policy status=loaded`) |

See [`docs/comparison.md`](docs/comparison.md) for an honest breakdown of when to pick OpenShell, gVisor, Firecracker, `nsjail`, `bubblewrap`, or Quartz.

## Architecture

```
Clients / agents / CLI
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
Linux kernel           namespaces · cgroups v2 · seccomp · Landlock · Btrfs/OverlayFS
```

## Build and test

```sh
cargo build --workspace
cargo test --workspace
python3 benchmark.py
```

Requires Linux and Rust 1.98+ (`rust-toolchain.toml`).

## Documentation

- [Comparison (vs OpenShell, gVisor, Firecracker)](docs/comparison.md)
- [Architecture](docs/architecture-v0.1.md)
- [Threat model](docs/threat-model.md)
- [Decisions](docs/decisions.md)
- [Invariant oracle map](docs/invariants-oracle-map.md)

## Status

Early (`v0.1.0-beta.1`). Three-tier separation, Domain lifecycle, attested sandboxing, `/run` socket masking, Rego HTTPS egress policy parsing, OCSF audit export, fail-closed recovery, and Prometheus metrics are implemented and tested. Per-Domain UID isolation and off-host audit anchoring remain roadmap items. Host root is never assumed to be containable.

License: Apache-2.0.
