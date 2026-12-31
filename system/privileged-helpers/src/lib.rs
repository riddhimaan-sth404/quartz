//! T2 Privileged Helper: narrow typed Linux operations accepting signed
//! policy bundles from T1 only (§7.2, INV-02).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use quartz_core::ContentDigest;
use quartz_policy::SignedPolicyBundle;
use quartz_types::{
    ApiVersion, DomainId, ErrorClass, ObjectGeneration, PrivilegeTier, QuartzError, QuartzResult,
};
use serde::{Deserialize, Serialize};

/// Canonical wire operations for `quartz-t2-helper` over `/run/quartz-t2/t2-helper.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireT2Operation {
    SetupCgroup {
        cpu_quota_us: u64,
        memory_max_bytes: u64,
        pids_max: u32,
    },
    SetupNamespaces,
    ApplyNetworkPolicy {
        allow_egress: bool,
        allowed_hosts: Vec<String>,
    },
    FreezeDomain {
        freeze: bool,
    },
    KillDomain,
    KillProcess {
        pid: u32,
        starttime_ticks: u64,
    },
    RollbackDomain {
        label: String,
    },
    SnapshotDomain {
        label: String,
    },
    RestoreDomain {
        label: String,
    },
    TeardownDomain,
    Probe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireT2PolicyBundle {
    pub api_version: ApiVersion,
    pub domain_id: DomainId,
    pub generation: ObjectGeneration,
    pub operation: WireT2Operation,
    /// Single-use request nonce; T2 rejects a repeated nonce while it is unexpired.
    #[serde(default)]
    pub nonce: String,
    /// Unix expiry time. T2 accepts only a short window around the current time.
    #[serde(default)]
    pub expires_unix_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireT1SignedBundleRequest {
    pub bundle: WireT2PolicyBundle,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireT2Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Fixed set of narrow typed operations exposed by T2 (§7.2).
/// Generic shell strings and arbitrary command execution are prohibited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum T2Operation {
    SetupNamespaces {
        domain_id: DomainId,
    },
    ConfigureCgroup {
        domain_id: DomainId,
    },
    ApplyNetworkPolicy {
        domain_id: DomainId,
    },
    FreezeDomain {
        domain_id: DomainId,
        freeze: bool,
    },
    KillDomain {
        domain_id: DomainId,
    },
    KillProcess {
        domain_id: DomainId,
        pid: u32,
        starttime_ticks: u64,
    },
    RollbackDomain {
        domain_id: DomainId,
        label: String,
    },
    TeardownDomain {
        domain_id: DomainId,
    },
}

/// T2 Privileged Helper boundary (§7.2, INV-02).
pub struct T2PrivilegedHelper {
    t1_verifying_key: VerifyingKey,
    runtime_root: std::path::PathBuf,
    cgroup_root: std::path::PathBuf,
}

impl T2PrivilegedHelper {
    pub fn new(t1_verifying_key: VerifyingKey) -> Self {
        let runtime_root = std::env::var_os("QUARTZ_RUNTIME_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                let sys = std::path::PathBuf::from("/run/quartz");
                let probe = sys.join("domains/.probe");
                if std::fs::create_dir_all(sys.join("domains")).is_ok()
                    && std::fs::write(&probe, b"").is_ok()
                {
                    let _ = std::fs::remove_file(&probe);
                    sys
                } else if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
                    std::path::PathBuf::from(xdg).join("quartz")
                } else {
                    // nosemgrep: rust.lang.security.temp-dir.temp-dir
                    std::env::temp_dir().join(format!("quartz-run-{}", std::process::id()))
                }
            });
        Self {
            t1_verifying_key,
            runtime_root,
            cgroup_root: std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice"),
        }
    }

    pub fn with_runtime_root(
        t1_verifying_key: VerifyingKey,
        runtime_root: impl Into<std::path::PathBuf>,
    ) -> Self {
        let runtime_root = runtime_root.into();
        let cgroup_root = runtime_root.join("cgroup");
        Self {
            t1_verifying_key,
            runtime_root,
            cgroup_root,
        }
    }

    /// Execute a narrow typed operation.
    /// Rejects any caller outside T1 (e.g., T0 `quartzd`, a Domain, or an agent) and
    /// rejects unsigned or tampered policy bundles (INV-02).
    pub fn execute_typed_op(
        &self,
        caller_tier: PrivilegeTier,
        bundle: &SignedPolicyBundle,
        op: T2Operation,
    ) -> QuartzResult<()> {
        if caller_tier != PrivilegeTier::T1 {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "T2 privileged helper rejects direct caller from tier {caller_tier:?}; only T1 signed bundles are accepted"
                ),
            ));
        }

        // Verify signed policy bundle from T1
        let preimage = (
            bundle.domain_id,
            bundle.domain_generation,
            bundle.policy_generation,
            bundle.global_epoch,
            bundle.domain_epoch,
            bundle.requested_tier,
            &bundle.budget,
            bundle.allow_network_egress,
            bundle.key_protection,
            &bundle.control_expectations,
        );
        let recomputed_digest = ContentDigest::of_canonical(&preimage)?;
        if recomputed_digest != bundle.bundle_digest {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                "T2 rejected policy bundle: digest mismatch",
            ));
        }

        let sig_bytes = hex::decode(&bundle.signature_hex).map_err(|_| {
            QuartzError::new(ErrorClass::Unauthorized, "invalid bundle signature hex")
        })?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| {
            QuartzError::new(ErrorClass::Unauthorized, "malformed bundle signature")
        })?;
        self.t1_verifying_key
            .verify(bundle.bundle_digest.as_hex().as_bytes(), &sig)
            .map_err(|_| {
                QuartzError::new(
                    ErrorClass::Unauthorized,
                    "T2 rejected policy bundle: invalid T1 signature",
                )
            })?;

        let op_domain = match op {
            T2Operation::SetupNamespaces { domain_id }
            | T2Operation::ConfigureCgroup { domain_id }
            | T2Operation::ApplyNetworkPolicy { domain_id }
            | T2Operation::FreezeDomain { domain_id, .. }
            | T2Operation::KillDomain { domain_id }
            | T2Operation::KillProcess { domain_id, .. }
            | T2Operation::RollbackDomain { domain_id, .. }
            | T2Operation::TeardownDomain { domain_id } => domain_id,
        };
        if op_domain != bundle.domain_id {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "T2 operation domain does not match signed policy bundle",
            ));
        }

        #[cfg(target_os = "linux")]
        execute_linux_t2_op(&self.runtime_root, &self.cgroup_root, bundle, &op)?;

        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn execute_linux_t2_op(
    runtime_root: &std::path::Path,
    cgroup_root: &std::path::Path,
    bundle: &SignedPolicyBundle,
    op: &T2Operation,
) -> QuartzResult<()> {
    let cgroup_dir = cgroup_root.join(format!("domain-{}", bundle.domain_id));
    let net_dir = runtime_root.join(format!("netns/{}", bundle.domain_id));
    let runtime_dir = runtime_root.join(format!("domains/{}", bundle.domain_id));
    match op {
        T2Operation::ConfigureCgroup { .. } => {
            if std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
                std::fs::create_dir_all(&cgroup_dir).map_err(|e| {
                    QuartzError::new(
                        ErrorClass::ResourceUnavailable,
                        format!("cgroup mkdir: {e}"),
                    )
                })?;
                if let Some(parent) = cgroup_dir.parent()
                    && let Ok(meta) = std::fs::metadata(parent)
                {
                    use std::os::unix::fs::MetadataExt;
                    let uid = meta.uid();
                    let gid = meta.gid();
                    let _ = std::process::Command::new("chown")
                        .args([
                            "-R",
                            &format!("{uid}:{gid}"),
                            cgroup_dir.to_string_lossy().as_ref(),
                        ])
                        .status();
                }
                let _ = std::fs::write(
                    cgroup_root.join("cgroup.subtree_control"),
                    "+cpu +memory +pids",
                );
                if bundle.budget.memory_bytes > 0 {
                    let _ = std::fs::write(
                        cgroup_dir.join("memory.max"),
                        bundle.budget.memory_bytes.to_string(),
                    );
                }
                if bundle.budget.max_pids > 0 {
                    let _ = std::fs::write(
                        cgroup_dir.join("pids.max"),
                        bundle.budget.max_pids.to_string(),
                    );
                }
                if bundle.budget.cpu_millicores > 0 {
                    let quota_us = u64::from(bundle.budget.cpu_millicores) * 100;
                    let _ =
                        std::fs::write(cgroup_dir.join("cpu.max"), format!("{quota_us} 100000"));
                }
            }
        }
        T2Operation::SetupNamespaces { .. } => {
            std::fs::create_dir_all(&runtime_dir).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("runtime_dir mkdir: {e}"),
                )
            })?;
        }
        T2Operation::ApplyNetworkPolicy { .. } => {
            std::fs::create_dir_all(&net_dir).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("netns dir mkdir: {e}"),
                )
            })?;
            let policy = if bundle.allow_network_egress {
                "# egress allowed via proxy\n"
            } else {
                "table inet quartz_domain { chain output { type filter hook output priority 0; policy drop; } }\n"
            };
            let _ = std::fs::write(net_dir.join("policy.nft"), policy);
        }
        T2Operation::FreezeDomain { freeze, .. } => {
            let freeze_file = cgroup_dir.join("cgroup.freeze");
            std::fs::write(&freeze_file, if *freeze { "1" } else { "0" }).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("cgroup.freeze failed: {e}"),
                )
            })?;
        }
        T2Operation::KillDomain { .. } => {
            #[cfg(target_os = "linux")]
            kill_cgroup_processes(&cgroup_dir).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("cgroup kill failed: {e}"),
                )
            })?;
        }
        T2Operation::KillProcess {
            pid,
            starttime_ticks,
            ..
        } => {
            #[cfg(target_os = "linux")]
            match kill_verified_process_tree(*pid, *starttime_ticks) {
                Ok(()) => {}
                // The exact identity already exited (or the PID was reused by a different
                // process): containment is satisfied and the reused PID is left untouched.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(QuartzError::new(
                        ErrorClass::ResourceUnavailable,
                        format!("verified process kill failed: {e}"),
                    ));
                }
            }
        }
        T2Operation::RollbackDomain { label, .. } => {
            if label.is_empty() || label.contains('/') || label.contains("..") {
                return Err(QuartzError::new(
                    ErrorClass::InvalidInput,
                    "unsafe snapshot label",
                ));
            }
            return Err(QuartzError::new(
                ErrorClass::ResourceUnavailable,
                "RollbackDomain requires the root quartz-t2-helper daemon",
            ));
        }
        T2Operation::TeardownDomain { .. } => {
            if cgroup_dir.join("cgroup.freeze").exists() {
                let _ = std::fs::write(cgroup_dir.join("cgroup.freeze"), "1");
            }
            if cgroup_dir.exists() {
                let _ = std::fs::remove_dir(&cgroup_dir);
            }
            if net_dir.exists() {
                let _ = std::fs::remove_dir_all(&net_dir);
            }
            if runtime_dir.exists() {
                let _ = std::fs::remove_dir_all(&runtime_dir);
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn read_proc_starttime(pid: u32) -> std::io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let rparen = stat
        .rfind(')')
        .ok_or_else(|| std::io::Error::other("malformed /proc stat"))?;
    let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
    fields
        .get(19)
        .ok_or_else(|| std::io::Error::other("missing starttime field"))?
        .parse::<u64>()
        .map_err(|_| std::io::Error::other("invalid starttime field"))
}

#[cfg(target_os = "linux")]
fn pidfd_open_checked(pid: u32, expected_starttime: u64) -> std::io::Result<libc::c_int> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0u32) };
    if pidfd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "target process already exited",
            ));
        }
        return Err(err);
    }
    let fd = pidfd as libc::c_int;
    match read_proc_starttime(pid) {
        Ok(actual) if actual == expected_starttime => Ok(fd),
        Ok(_) => {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(fd) };
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "process identity changed before kill (PID reuse)",
            ))
        }
        Err(err) => {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(fd) };
            if matches!(err.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT)) {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "target process already exited",
                ))
            } else {
                Err(err)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn pidfd_send_signal_checked(fd: libc::c_int, signal: libc::c_int) -> std::io::Result<()> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "target process already exited",
            ))
        } else {
            Err(err)
        }
    }
}

#[cfg(target_os = "linux")]
fn proc_state_char(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    stat.get(rparen + 1..)?
        .split_whitespace()
        .next()?
        .chars()
        .next()
}

#[cfg(target_os = "linux")]
fn proc_cgroup_frozen(pid: u32) -> bool {
    let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return false;
    };
    for line in content.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if hierarchy != "0" || !controllers.is_empty() {
            continue;
        }
        let mut cg = std::path::PathBuf::from("/sys/fs/cgroup");
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cg.push(part);
        }
        loop {
            if let Ok(v) = std::fs::read_to_string(cg.join("cgroup.freeze"))
                && v.trim() == "1"
            {
                return true;
            }
            if cg == std::path::Path::new("/sys/fs/cgroup") || !cg.pop() {
                break;
            }
        }
    }
    false
}

/// A task in a frozen cgroup cannot run or fork, but its `/proc/<pid>/stat`
/// state can still read as `S` rather than `T`. Treat a frozen cgroup as stopped
/// so the verified tree kill does not spin through its full SIGSTOP timeout
/// after the domain cgroup has already been frozen.
#[cfg(target_os = "linux")]
fn proc_is_stopped_or_gone(pid: u32) -> bool {
    match proc_state_char(pid) {
        None => true,
        Some(state) => matches!(state, 'T' | 't' | 'Z' | 'X' | 'x') || proc_cgroup_frozen(pid),
    }
}

#[cfg(target_os = "linux")]
fn proc_children_map() -> std::collections::HashMap<u32, Vec<u32>> {
    let mut children: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return children;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(rparen) = stat.rfind(')') else {
            continue;
        };
        let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
        let Some(ppid) = fields.get(1).and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        children.entry(ppid).or_default().push(pid);
    }
    children
}

/// Stop and kill an exact process identity and every descendant tree member.
///
/// The root is stopped first so it cannot fork further; descendants are then
/// recursively discovered and stopped until the tree stabilizes before all
/// tracked pidfds receive `SIGKILL`. This closes the fork race between monitor
/// detection and containment of a host-root-escalated agent.
#[cfg(target_os = "linux")]
pub fn kill_verified_process_tree(pid: u32, starttime_ticks: u64) -> std::io::Result<()> {
    if pid <= 1 || pid == std::process::id() || starttime_ticks == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to kill protected process identity",
        ));
    }
    let root_fd = pidfd_open_checked(pid, starttime_ticks)?;
    let mut tracked: std::collections::HashMap<u32, (libc::c_int, u64)> =
        std::collections::HashMap::new();
    tracked.insert(pid, (root_fd, starttime_ticks));
    if let Err(err) = pidfd_send_signal_checked(root_fd, libc::SIGSTOP) {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(root_fd) };
        return Err(err);
    }

    let wait_stopped = |tracked: &std::collections::HashMap<u32, (libc::c_int, u64)>,
                        timeout_ms: u64| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        while std::time::Instant::now() < deadline {
            if tracked.keys().all(|p| proc_is_stopped_or_gone(*p)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    };
    wait_stopped(&tracked, 100);

    let mut stable = false;
    let mut stop_error: Option<std::io::Error> = None;
    for _ in 0..128 {
        let children = proc_children_map();
        let parents: Vec<u32> = tracked.keys().copied().collect();
        let mut new_pids: Vec<u32> = Vec::new();
        for parent in parents {
            if let Some(kids) = children.get(&parent) {
                for &kid in kids {
                    if kid > 1
                        && kid != std::process::id()
                        && !tracked.contains_key(&kid)
                        && !new_pids.contains(&kid)
                    {
                        new_pids.push(kid);
                    }
                }
            }
        }
        if new_pids.is_empty() {
            stable = true;
            break;
        }
        for kid in new_pids {
            let Ok(start) = read_proc_starttime(kid) else {
                continue;
            };
            let Ok(fd) = pidfd_open_checked(kid, start) else {
                continue;
            };
            if let Err(err) = pidfd_send_signal_checked(fd, libc::SIGSTOP) {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { libc::close(fd) };
                if err.kind() != std::io::ErrorKind::NotFound && stop_error.is_none() {
                    stop_error = Some(err);
                }
                continue;
            }
            tracked.insert(kid, (fd, start));
        }
        wait_stopped(&tracked, 50);
    }

    let mut kill_error: Option<std::io::Error> = None;
    for (_pid, (fd, _start)) in tracked {
        if let Err(err) = pidfd_send_signal_checked(fd, libc::SIGKILL)
            && err.kind() != std::io::ErrorKind::NotFound
            && kill_error.is_none()
        {
            kill_error = Some(err);
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
    }
    if let Some(err) = kill_error {
        return Err(err);
    }
    if let Some(err) = stop_error {
        return Err(err);
    }
    if !stable {
        return Err(std::io::Error::other(
            "process tree did not stabilize before kill",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn kill_cgroup_processes(cgroup_dir: &std::path::Path) -> std::io::Result<()> {
    if !cgroup_dir.exists() {
        return Ok(());
    }
    let freeze_path = cgroup_dir.join("cgroup.freeze");
    let had_freeze = freeze_path.exists();
    let refreeze = || {
        if had_freeze {
            let _ = std::fs::write(&freeze_path, "1");
        }
    };
    if had_freeze && let Err(e) = std::fs::write(&freeze_path, "1") {
        return Err(e);
    }
    let kill_path = cgroup_dir.join("cgroup.kill");
    if kill_path.exists() {
        if let Err(e) = std::fs::write(&kill_path, "1") {
            refreeze();
            return Err(e);
        }
        let mut emptied = false;
        // SIGKILL delivery can require thawing a frozen cgroup before it drains.
        for attempt in 0..2 {
            if attempt == 1 && had_freeze {
                let _ = std::fs::write(&freeze_path, "0");
            }
            let rounds = if attempt == 0 { 20 } else { 200 };
            for _ in 0..rounds {
                let procs =
                    std::fs::read_to_string(cgroup_dir.join("cgroup.procs")).unwrap_or_default();
                if procs.trim().is_empty() {
                    emptied = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if emptied {
                break;
            }
        }
        refreeze();
        if emptied {
            return Ok(());
        }
        let procs = std::fs::read_to_string(cgroup_dir.join("cgroup.procs")).unwrap_or_default();
        return Err(std::io::Error::other(format!(
            "cgroup still has live processes after kill: {}",
            procs.trim()
        )));
    }
    // Fallback for kernels without cgroup.kill: stop+kill each process with identity
    // verification, re-enumerating after each pass so forked children cannot escape.
    if had_freeze {
        let _ = std::fs::write(&freeze_path, "0");
    }
    let mut emptied = false;
    for _round in 0..200 {
        let procs = match std::fs::read_to_string(cgroup_dir.join("cgroup.procs")) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                refreeze();
                return Err(e);
            }
        };
        if procs.trim().is_empty() {
            emptied = true;
            break;
        }
        for line in procs.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                if pid <= 1 || pid == std::process::id() {
                    continue;
                }
                if let Ok(start) = read_proc_starttime(pid)
                    && let Err(e) = kill_verified_process_tree(pid, start)
                    && e.kind() != std::io::ErrorKind::NotFound
                    && e.kind() == std::io::ErrorKind::PermissionDenied
                {
                    refreeze();
                    return Err(e);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    refreeze();
    if emptied {
        Ok(())
    } else {
        let procs = std::fs::read_to_string(cgroup_dir.join("cgroup.procs")).unwrap_or_default();
        Err(std::io::Error::other(format!(
            "cgroup still has live processes after fallback kill: {}",
            procs.trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn verified_kill_checks_starttime_and_kills_live_child() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = super::read_proc_starttime(pid).unwrap();
        let err = super::kill_verified_process_tree(pid, start.wrapping_add(1)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        // Mismatched identity must leave the process untouched.
        assert!(child.try_wait().unwrap().is_none());
        super::kill_verified_process_tree(pid, start).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_tree_kill_reaps_descendants_without_harming_unrelated() {
        use std::io::{BufRead, BufReader};
        let mut unrelated = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut parent = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(parent.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let child_pid: u32 = line.trim().parse().unwrap();
        let parent_pid = parent.id();
        let start = super::read_proc_starttime(parent_pid).unwrap();
        super::kill_verified_process_tree(parent_pid, start).unwrap();
        let _ = parent.wait();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let child_gone = unsafe { libc::kill(child_pid as libc::pid_t, 0) } != 0;
            if child_gone {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "descendant pid {child_pid} survived tree kill"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // An unrelated sibling process must remain untouched.
        assert!(unsafe { libc::kill(unrelated.id() as libc::pid_t, 0) } == 0);
        let _ = unrelated.kill();
        let _ = unrelated.wait();
    }
}
