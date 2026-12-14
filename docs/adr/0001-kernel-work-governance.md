# ADR-0001: Kernel Work Governance (Phase 13 / INV-24)

- **Status:** Accepted
- **Invariant:** `INV-24` (`kernel_work_requires_adr`)

## Mandatory Entry Criteria (§55)

Any kernel module, eBPF subsystem, custom scheduler integration, or custom kernel patch MUST NOT be implemented unless all six criteria are documented and approved here:

1. Identify a concrete Quartz requirement that Linux userspace cannot meet adequately.
2. Identify the exact kernel abstraction or limitation causing the gap.
3. Evaluate userspace, LSM (Landlock/AppArmor), eBPF, filesystem (btrfs), systemd, and VM alternatives.
4. Quantify expected benefit and performance/security trade-offs.
5. Define a test strategy, maintenance plan, and safe fallback.
6. Obtain explicit architecture-freeze approval before implementation.

"Has a custom kernel" is explicitly a non-goal (§"Non-goals", §58).
