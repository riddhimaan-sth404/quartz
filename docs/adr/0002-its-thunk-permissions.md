# ADR 0002 · ITS thunk permissions on the installer kernel

This proposal is pending the release review in [ADR 0001](0001-kernel-work-governance.md).

The module-free x86-64 installer kernel should finish boot without writable and executable kernel mappings while retaining its Indirect Target Selection mitigation. The stock configuration reported 15 such pages. The first report appears before PID 1, so no userspace service or filesystem policy can change the mapping transition.

With modules disabled, the ROX cache is unavailable and `execmem_restore_rox` resolves to a no-op. The diagnostic patch in `build/bootstrap/its-thunk-permissions.patch` calls the x86 permissions helper directly in that configuration. In QEMU it retained the aligned-thunk mitigation and reduced the final W+X scan from 15 pages to zero. It still emitted one warning during the early construction of the thunks. No performance comparison has been recorded.

Landlock, AppArmor, systemd and filesystem controls all operate independently of these early kernel mappings. A VM makes the warning reproducible and can constrain test effects. It leaves the guest mappings intact. An upstream kernel with the correct permissions transition would remove the need to carry the patch. A module-enabled kernel changes the installer build contract and requires separate boot and module policy verification. Disabling the CPU mitigation would trade away security and leaves the acceptance requirement unmet.

Release verification requires a clean early and final W+X scan with the mitigation active, installer and installed-system boots on the supported VM and hardware matrix, and a check of any boot-time regression against the pinned kernel. A validated upstream patch or a reviewed equivalent should replace this diagnostic change. The current ISO keeps the pinned base kernel as the fallback.
