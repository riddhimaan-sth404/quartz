# Why Quartz (vs OpenShell, gVisor, Firecracker, nsjail, bubblewrap)

No single sandbox wins every workload. This page states plainly where each tool is stronger and where Quartz fits best.

## Quick Matrix

| Tool | Best for | Trade-off |
|---|---|---|
| **Quartz** | Single-host Linux helper for untrusted AI agents needing fast startup (~15 ms), privilege separation (T0/T1/T2), live canary attestation, and snapshot rollback | Linux-only; per-Domain UID isolation is still on the roadmap; not a hardware VM boundary |
| **NVIDIA OpenShell / NemoClaw** | Teams wanting declarative YAML + OPA/Rego gateway + privacy-routed LLM inference + observation mode | Requires container runtime socket (`podman.sock`/`docker.sock`), ~1.2 s cold start in our VM test, single gateway process |
| **gVisor (`runsc`)** | Strong userspace-kernel syscall interception inside container/Kubernetes stacks | Higher syscall overhead; needs container runtime; no built-in agent recovery/rollback loop |
| **Firecracker** | Multi-tenant cloud sandboxes needing hardware virtualization (KVM) | Requires `/dev/kvm`; higher memory per microVM; complex GPU passthrough |
| **`nsjail` / `bubblewrap`** | Minimal, zero-daemon process isolation for trusted CLI wrappers | Caller must assemble seccomp, Landlock, `/run` masking, cgroups, and recovery manually |
| **`firejail`** | Legacy desktop app profiles | Large SUID binary; weaker default isolation against host-compromise probes in our test |

## When to pick something else

- **Pick Firecracker** if you run hostile multi-tenant code from strangers on shared cloud hardware and need a hardware VM boundary.
- **Pick OpenShell + NemoClaw** if you already standardize on Podman/Docker, want built-in inference routing and observation mode, and do not mind a ~1.2 s cold start.
- **Pick `bubblewrap` or `nsjail`** if you only want a tiny CLI wrapper and already manage your own seccomp/Landlock/cgroup rules.
- **Pick Quartz** if you want a **single Linux helper daemon** with **28/28 host-compromise probes blocked in ~15 ms cold**, **T0/T1/T2 privilege separation**, a **dead-man switch on supervisor kill**, **canary-attested readiness**, and **fail-closed snapshot rollback**.
