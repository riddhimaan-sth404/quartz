//! `quartz-t2-helper`: T2 privileged helper daemon (§7.2, §8.4, INV-02).
//!
//! Enforces the T1->T2 privilege boundary: accepts only Ed25519-signed policy
//! bundles issued by the T1 policy authority, validates API schema compatibility,
//! and executes narrow Linux cgroups v2 / Domain teardown operations.

use std::error::Error;

use ed25519_dalek::{Signature, VerifyingKey};
use quartz_privileged_helpers::{
    WireT1SignedBundleRequest as T1SignedBundleRequest, WireT2Operation as T2Operation,
    WireT2PolicyBundle as T2PolicyBundle, WireT2Response as T2Response,
};
use quartz_types::ApiVersion;

trait T2ResponseExt {
    fn ok(detail: impl Into<String>) -> Self;
    fn err(error: impl Into<String>, detail: impl Into<String>) -> Self;
}

impl T2ResponseExt for T2Response {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn ok(detail: impl Into<String>) -> Self {
        Self {
            ok: true,
            error: None,
            detail: Some(detail.into()),
        }
    }

    fn err(error: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
            detail: Some(detail.into()),
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn load_t1_verifying_key() -> Option<VerifyingKey> {
    let hex_key = std::env::var("QUARTZ_T1_VERIFYING_KEY_HEX")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/quartz/t1-verifying.key").ok())?;
    let bytes = hex::decode(hex_key.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

pub fn verify_and_dispatch(raw: &[u8], verifying_key: Option<&VerifyingKey>) -> T2Response {
    let cgroup_root = std::env::var_os("QUARTZ_CGROUP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice"));
    let domains_root = std::env::var_os("QUARTZ_DOMAINS_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/quartz/domains"));
    verify_and_dispatch_with_roots(raw, verifying_key, &cgroup_root, &domains_root)
}

#[cfg(target_os = "linux")]
fn verify_and_dispatch_with_roots(
    raw: &[u8],
    verifying_key: Option<&VerifyingKey>,
    cgroup_root: &std::path::Path,
    domains_root: &std::path::Path,
) -> T2Response {
    let Some(key) = verifying_key else {
        return T2Response::err("unauthorized", "T1-signed policy bundle required");
    };
    let Ok(req) = serde_json::from_slice::<T1SignedBundleRequest>(raw) else {
        return T2Response::err("unauthorized", "T1-signed policy bundle required");
    };
    if !req.bundle.api_version.is_compatible_with(&ApiVersion::CURRENT) {
        return T2Response::err(
            "unsupported_version",
            format!("incompatible api_version {}", req.bundle.api_version),
        );
    }
    let Ok(sig_bytes) = hex::decode(req.signature_hex.trim()) else {
        return T2Response::err("unauthorized", "invalid T1 signature encoding");
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return T2Response::err("unauthorized", "invalid T1 signature length");
    };
    let signature = Signature::from_bytes(&sig_arr);
    let Ok(canonical) = serde_json::to_vec(&req.bundle) else {
        return T2Response::err("internal", "failed to canonicalize policy bundle");
    };
    if key.verify_strict(&canonical, &signature).is_err() {
        return T2Response::err("unauthorized", "T1 signature verification failed");
    }
    if let Err(reason) = validate_bundle_freshness(&req.bundle) {
        return T2Response::err("unauthorized", reason);
    }
    execute_t2_operation_with_roots(&req.bundle, cgroup_root, domains_root)
}

/// Reject replayed or stale signed bundles. T1 signatures are otherwise valid
/// forever, so freshness must be checked here in addition to the signature.
#[cfg(target_os = "linux")]
fn validate_bundle_freshness(bundle: &T2PolicyBundle) -> Result<(), String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    const MAX_LIFETIME_SECS: i64 = 120;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the unix epoch".to_string())?
        .as_secs() as i64;
    if bundle.nonce.is_empty() || bundle.nonce.len() > 128 {
        return Err("signed bundle is missing a valid nonce".into());
    }
    if bundle.expires_unix_secs <= now {
        return Err("signed bundle has expired".into());
    }
    if bundle.expires_unix_secs > now + MAX_LIFETIME_SECS {
        return Err("signed bundle lifetime exceeds the permitted window".into());
    }

    static SEEN: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let mut seen = SEEN
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| "replay cache lock poisoned".to_string())?;
    seen.retain(|_, expiry| *expiry > now);
    if seen.insert(bundle.nonce.clone(), bundle.expires_unix_secs).is_some() {
        return Err("signed bundle nonce has already been used (replay)".into());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_and_dispatch_with_roots(
    raw: &[u8],
    verifying_key: Option<&VerifyingKey>,
    _cgroup_root: &std::path::Path,
    _domains_root: &std::path::Path,
) -> T2Response {
    let Some(key) = verifying_key else {
        return T2Response::err("unauthorized", "T1-signed policy bundle required");
    };
    let Ok(req) = serde_json::from_slice::<T1SignedBundleRequest>(raw) else {
        return T2Response::err("unauthorized", "T1-signed policy bundle required");
    };
    let Ok(canonical) = serde_json::to_vec(&req.bundle) else {
        return T2Response::err("internal", "failed to canonicalize policy bundle");
    };
    let Ok(sig_bytes) = hex::decode(req.signature_hex.trim()) else {
        return T2Response::err("unauthorized", "invalid T1 signature encoding");
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return T2Response::err("unauthorized", "invalid T1 signature length");
    };
    if key.verify_strict(&canonical, &Signature::from_bytes(&sig_arr)).is_err() {
        return T2Response::err("unauthorized", "T1 signature verification failed");
    }
    T2Response::err("unsupported", "T2 privileged helper requires Linux")
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TreeEntryKind {
    File { size: u64, mode: u32, sha256: [u8; 32] },
    Dir { mode: u32 },
    Symlink { target: std::path::PathBuf },
}

#[cfg(target_os = "linux")]
fn hash_file_sha256(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

#[cfg(target_os = "linux")]
fn collect_tree_manifest(
    root: &std::path::Path,
) -> std::io::Result<Vec<(std::path::PathBuf, TreeEntryKind)>> {
    use std::os::unix::fs::PermissionsExt;

    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut Vec<(std::path::PathBuf, TreeEntryKind)>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .map_err(std::io::Error::other)?
                .to_path_buf();
            let meta = std::fs::symlink_metadata(&path)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                out.push((
                    rel,
                    TreeEntryKind::Dir {
                        mode: meta.permissions().mode() & 0o7777,
                    },
                ));
                walk(base, &path, out)?;
            } else if ft.is_symlink() {
                out.push((
                    rel,
                    TreeEntryKind::Symlink {
                        target: std::fs::read_link(&path)?,
                    },
                ));
            } else {
                out.push((
                    rel,
                    TreeEntryKind::File {
                        size: meta.len(),
                        mode: meta.permissions().mode() & 0o7777,
                        sha256: hash_file_sha256(&path)?,
                    },
                ));
            }
        }
        Ok(())
    }

    let mut entries = Vec::new();
    walk(root, root, &mut entries)?;
    entries.sort();
    Ok(entries)
}

/// Restores a domain's `state` tree from `snap_dir` and verifies the result fail-closed.
///
/// Recovery verification contract: guarantees and verifies relative paths, file types
/// (`File` / `Dir` / `Symlink`), byte sizes, POSIX permission bits (`0o7777`), SHA-256
/// file contents, and symlink targets. UID/GID ownership, POSIX ACLs, and extended
/// attributes (xattrs) are preserved by Btrfs snapshots when available, but are not
/// independently verified by `collect_tree_manifest`.
#[cfg(all(target_os = "linux", test))]
fn restore_domain_state(
    snap_dir: &std::path::Path,
    state_dir: &std::path::Path,
    freeze_file: Option<&std::path::Path>,
    btrfs_bin: &std::path::Path,
) -> Result<(), (&'static str, String)> {
    restore_domain_state_with_freeze(snap_dir, state_dir, freeze_file, btrfs_bin, true)
}

/// Like `restore_domain_state`, but allows callers to keep the domain cgroup
/// frozen even after a verified restore (used by fail-closed rollback, which
/// only unfreezes after the daemon re-attests the restored Domain).
#[cfg(target_os = "linux")]
fn is_overlay_domain(dom_root: &std::path::Path) -> bool {
    dom_root.join(".overlayfs").is_file()
}

fn mount_overlayfs(
    lower: &std::path::Path,
    upper: &std::path::Path,
    work: &std::path::Path,
    merged: &std::path::Path,
) -> Result<(), String> {
    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    );
    let status = std::process::Command::new("mount")
        .args(["-t", "overlay", "overlay", "-o", &opts])
        .arg(merged)
        .status()
        .map_err(|e| format!("mount overlay spawn failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("mount overlay exited with {status}"))
    }
}

fn unmount_overlayfs(merged: &std::path::Path) {
    let ok = std::process::Command::new("umount")
        .arg(merged)
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let _ = std::process::Command::new("umount")
            .args(["-l"])
            .arg(merged)
            .status();
    }
}

fn restore_domain_state_with_freeze(
    snap_dir: &std::path::Path,
    state_dir: &std::path::Path,
    freeze_file: Option<&std::path::Path>,
    btrfs_bin: &std::path::Path,
    unfreeze_on_success: bool,
) -> Result<(), (&'static str, String)> {
    // Freeze before validating the snapshot so every failure path (including a
    // missing/corrupt snapshot) leaves the Domain cgroup frozen and non-runnable.
    let mut froze = false;
    if let Some(ff) = freeze_file
        && (ff.exists() || ff.parent().is_some_and(|p| p.is_dir()))
    {
        std::fs::write(ff, "1").map_err(|e| {
            (
                "partial_failure",
                format!("failed to freeze domain cgroup before restore: {e}"),
            )
        })?;
        froze = true;
    }
    if !snap_dir.is_dir() {
        return Err((
            "not_found",
            format!("snapshot {} missing or not a directory", snap_dir.display()),
        ));
    }

    let unfreeze = |froze: bool| -> Result<(), (&'static str, String)> {
        if froze && let Some(ff) = freeze_file {
            std::fs::write(ff, "0").map_err(|e| {
                (
                    "partial_failure",
                    format!("restored state but failed to unfreeze domain cgroup: {e}"),
                )
            })?;
        }
        Ok(())
    };

    let overlay_dom = state_dir.parent().filter(|p| is_overlay_domain(p));
    if let Some(dom_root) = overlay_dom {
        unmount_overlayfs(state_dir);
        let upper = dom_root.join("overlay/upper");
        let work = dom_root.join("overlay/work");
        for dir in [&upper, &work] {
            if dir.exists() {
                std::fs::remove_dir_all(dir).map_err(|e| {
                    (
                        "partial_failure",
                        format!("failed to clear overlay dir {}: {e}", dir.display()),
                    )
                })?;
            }
            std::fs::create_dir_all(dir).map_err(|e| {
                (
                    "partial_failure",
                    format!("failed to recreate overlay dir {}: {e}", dir.display()),
                )
            })?;
        }
        std::fs::create_dir_all(state_dir).map_err(|e| {
            (
                "partial_failure",
                format!("failed to ensure overlay mountpoint {}: {e}", state_dir.display()),
            )
        })?;
        mount_overlayfs(snap_dir, &upper, &work, state_dir)
            .map_err(|e| ("degraded", format!("overlayfs restore mount failed: {e}")))?;
    } else {
        if state_dir.exists() {
            let _ = std::process::Command::new(btrfs_bin)
                .args(["subvolume", "delete"])
                .arg(state_dir)
                .status();
            if state_dir.exists()
                && let Err(e) = std::fs::remove_dir_all(state_dir)
            {
                return Err((
                    "partial_failure",
                    format!(
                        "failed to remove previous domain state {}: {e}",
                        state_dir.display()
                    ),
                ));
            }
            if state_dir.exists() {
                return Err((
                    "partial_failure",
                    format!(
                        "previous domain state {} still exists after cleanup",
                        state_dir.display()
                    ),
                ));
            }
        }

        let btrfs_ok = std::process::Command::new(btrfs_bin)
            .args(["subvolume", "snapshot"])
            .arg(snap_dir)
            .arg(state_dir)
            .status()
            .is_ok_and(|s| s.success());
        if !btrfs_ok {
            let cp_status = std::process::Command::new("cp")
                .args(["-a", "--reflink=auto"])
                .arg(snap_dir)
                .arg(state_dir)
                .status();
            match cp_status {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    return Err((
                        "degraded",
                        format!("snapshot restore failed (btrfs and cp -a exited with {s})"),
                    ));
                }
                Err(e) => {
                    return Err((
                        "degraded",
                        format!("snapshot restore failed (btrfs failed; cp -a spawn error: {e})"),
                    ));
                }
            }
        }
    }

    let snap_manifest = collect_tree_manifest(snap_dir).map_err(|e| {
        (
            "verification_failed",
            format!("failed to read snapshot manifest {}: {e}", snap_dir.display()),
        )
    })?;
    let state_manifest = collect_tree_manifest(state_dir).map_err(|e| {
        (
            "verification_failed",
            format!("failed to read restored state {}: {e}", state_dir.display()),
        )
    })?;
    if snap_manifest != state_manifest {
        return Err((
            "verification_failed",
            format!(
                "restored state {} does not match snapshot {} ({} vs {} entries)",
                state_dir.display(),
                snap_dir.display(),
                state_manifest.len(),
                snap_manifest.len()
            ),
        ));
    }

    if unfreeze_on_success {
        unfreeze(froze)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_process_starttime(pid: u32) -> std::io::Result<u64> {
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

/// Kill an exact process identity, verifying `(pid, starttime_ticks)` and using
/// `pidfd_open` + `pidfd_send_signal` to eliminate the PID-reuse race.
#[cfg(target_os = "linux")]
fn kill_verified_pid(pid: u32, starttime_ticks: u64) -> std::io::Result<()> {
    quartz_privileged_helpers::kill_verified_process_tree(pid, starttime_ticks)
}

#[cfg(target_os = "linux")]
fn kill_cgroup_processes(
    cgroup_dir: &std::path::Path,
) -> Result<(), (&'static str, String)> {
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
    if had_freeze
        && let Err(e) = std::fs::write(&freeze_path, "1")
    {
        return Err((
            "partial_failure",
            format!("failed to freeze cgroup before kill: {e}"),
        ));
    }
    let kill_path = cgroup_dir.join("cgroup.kill");
    if kill_path.exists() {
        if let Err(e) = std::fs::write(&kill_path, "1") {
            refreeze();
            return Err((
                "partial_failure",
                format!("cgroup.kill write failed: {e}"),
            ));
        }
        let mut emptied = false;
        // First give the kernel a brief chance to kill tasks while frozen. If any
        // remain, unfreeze so SIGKILL delivery can complete, then refreeze.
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
        let procs =
            std::fs::read_to_string(cgroup_dir.join("cgroup.procs")).unwrap_or_default();
        return Err((
            "partial_failure",
            format!("cgroup still populated after kill: {}", procs.trim()),
        ));
    }
    // Fallback for kernels without cgroup.kill: re-enumerate/kill until drained so
    // a process cannot fork a child after the initial cgroup.procs snapshot.
    if had_freeze {
        let _ = std::fs::write(&freeze_path, "0");
    }
    let mut emptied = false;
    for _ in 0..200 {
        let procs = match std::fs::read_to_string(cgroup_dir.join("cgroup.procs")) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                refreeze();
                return Err((
                    "partial_failure",
                    format!("failed to read cgroup.procs during kill: {e}"),
                ));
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
                if let Ok(start) = read_process_starttime(pid)
                    && let Err(e) = kill_verified_pid(pid, start)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    refreeze();
                    return Err((
                        "partial_failure",
                        format!("failed to kill cgroup pid {pid}: {e}"),
                    ));
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    refreeze();
    if emptied {
        Ok(())
    } else {
        let procs =
            std::fs::read_to_string(cgroup_dir.join("cgroup.procs")).unwrap_or_default();
        Err((
            "partial_failure",
            format!("cgroup still populated after fallback kill: {}", procs.trim()),
        ))
    }
}

#[cfg(target_os = "linux")]
pub fn resolve_btrfs_bin() -> std::path::PathBuf {
    for candidate in ["/usr/bin/btrfs", "/sbin/btrfs", "/bin/btrfs"] {
        let p = std::path::Path::new(candidate);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join("btrfs");
            if p.exists() {
                return p;
            }
        }
    }
    std::path::PathBuf::from("btrfs")
}

fn nft_error_is_unsupported_nf_tables(stderr: &str, policy_path: &str) -> bool {
    let mut saw_rule_error = false;
    let mut saw_policy_ref = false;
    let mut saw_error_line = false;
    for raw in stderr.lines() {
        let line = raw.trim();
        if line.contains(": Error: ") || line.starts_with("Error: ") {
            saw_error_line = true;
            if line.contains("Could not process rule: Operation not supported")
                || line.contains("Could not process rule: No such file or directory")
            {
                saw_rule_error = true;
            } else {
                return false;
            }
        }
        if line.contains(policy_path) {
            saw_policy_ref = true;
        }
    }
    saw_error_line && saw_rule_error && saw_policy_ref
}

#[cfg(target_os = "linux")]
fn execute_t2_operation_with_roots(
    bundle: &T2PolicyBundle,
    cgroup_root: &std::path::Path,
    domains_root: &std::path::Path,
) -> T2Response {
    use std::path::PathBuf;
    let cgroup_dir = cgroup_root.join(format!("domain-{}", bundle.domain_id));
    match &bundle.operation {
        T2Operation::Probe => {
            let cgroups_v2 = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
            T2Response::ok(format!("t2_ready cgroups_v2={cgroups_v2}"))
        }
        T2Operation::SetupCgroup {
            cpu_quota_us,
            memory_max_bytes,
            pids_max,
        } => {
            if let Err(e) = std::fs::create_dir_all(&cgroup_dir) {
                return T2Response::err("degraded", format!("cgroup mkdir failed: {e}"));
            }
            // The cgroup and every control file stay root-owned: the unprivileged
            // daemon must never be able to freeze/thaw a Domain or change limits
            // behind T2's back. Only task migration is delegated to it.
            // (Unprivileged test/dev runs cannot chown to root, so this only
            // applies in the real, root-owned helper.)
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::geteuid() } == 0 {
                use std::os::unix::fs::{PermissionsExt, chown};
                if let Err(e) = chown(&cgroup_dir, Some(0), Some(0)).and_then(|()| {
                    std::fs::set_permissions(&cgroup_dir, std::fs::Permissions::from_mode(0o755))
                }) {
                    return T2Response::err(
                        "degraded",
                        format!("cgroup ownership setup failed: {e}"),
                    );
                }
                if let Some(parent) = cgroup_dir.parent()
                    && let Ok(meta) = std::fs::metadata(parent)
                {
                    use std::os::unix::fs::MetadataExt;
                    let (uid, gid) = (meta.uid(), meta.gid());
                    for name in ["cgroup.procs", "cgroup.threads"] {
                        let path = cgroup_dir.join(name);
                        if !path.exists() {
                            continue;
                        }
                        if let Err(e) = chown(&path, Some(uid), Some(gid)).and_then(|()| {
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                        }) {
                            return T2Response::err(
                                "degraded",
                                format!("cgroup task-migration delegation for {name} failed: {e}"),
                            );
                        }
                    }
                }
            }
            // Enable controllers on the delegated service cgroup itself so
            // Domain children get memory.max/pids.max/cpu.max. With
            // DelegateSubgroup=main the service process lives in a leaf child
            // and this parent cgroup has no tasks of its own.
            let _ = std::fs::write(
                cgroup_root.join("cgroup.subtree_control"),
                "+cpu +memory +pids",
            );
            let _ = std::fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+cpu +memory +pids");
            let _ = std::fs::write(
                "/sys/fs/cgroup/quartz.slice/cgroup.subtree_control",
                "+cpu +memory +pids",
            );
            if *memory_max_bytes > 0 {
                let p = cgroup_dir.join("memory.max");
                if !p.exists() {
                    return T2Response::err("degraded", "cgroup memory.max controller unavailable");
                }
                if let Err(e) = std::fs::write(&p, memory_max_bytes.to_string()) {
                    return T2Response::err("degraded", format!("cgroup memory.max write failed: {e}"));
                }
                let swap_max = cgroup_dir.join("memory.swap.max");
                if swap_max.exists()
                    && let Err(e) = std::fs::write(&swap_max, "0")
                {
                    return T2Response::err("degraded", format!("cgroup swap limit write failed: {e}"));
                }
            }
            if *pids_max > 0 {
                let p = cgroup_dir.join("pids.max");
                if !p.exists() {
                    return T2Response::err("degraded", "cgroup pids.max controller unavailable");
                }
                if let Err(e) = std::fs::write(&p, pids_max.to_string()) {
                    return T2Response::err("degraded", format!("cgroup pids.max write failed: {e}"));
                }
            }
            if *cpu_quota_us > 0 {
                let p = cgroup_dir.join("cpu.max");
                // CPU quota is optional: kernels built without CONFIG_CFS_BANDWIDTH
                // do not expose cpu.max, and domain provisioning must still proceed.
                if p.exists()
                    && let Err(e) = std::fs::write(&p, format!("{cpu_quota_us} 100000"))
                {
                    return T2Response::err("degraded", format!("cgroup cpu.max write failed: {e}"));
                }
            }
            T2Response::ok(format!("cgroup configured at {}", cgroup_dir.display()))
        }
        T2Operation::SetupNamespaces => {
            let dir = format!("/run/quartz/domains/{}", bundle.domain_id);
            if let Err(e) = std::fs::create_dir_all(&dir) {
                return T2Response::err("degraded", format!("runtime dir failed: {e}"));
            }
            let dom_root = domains_root.join(bundle.domain_id.to_string());
            let state_dir = dom_root.join("state");
            let snaps_dir = dom_root.join("snapshots");
            if let Err(e) = std::fs::create_dir_all(&snaps_dir) {
                return T2Response::err("degraded", format!("snapshots dir failed: {e}"));
            }
            let btrfs_bin = resolve_btrfs_bin();
            let mut is_btrfs_subvol = false;
            if !state_dir.exists() {
                is_btrfs_subvol = std::process::Command::new(&btrfs_bin)
                    .args(["subvolume", "create"])
                    .arg(&state_dir)
                    .status()
                    .is_ok_and(|s| s.success());
                if !is_btrfs_subvol && let Err(e) = std::fs::create_dir_all(&state_dir) {
                    return T2Response::err("degraded", format!("state dir failed: {e}"));
                }
            }
            let clean_snap = snaps_dir.join("clean");
            if !clean_snap.exists() && state_dir.exists() {
                let snap_ok = std::process::Command::new(&btrfs_bin)
                    .args(["subvolume", "snapshot", "-r"])
                    .arg(&state_dir)
                    .arg(&clean_snap)
                    .status()
                    .is_ok_and(|s| s.success());
                if !snap_ok {
                    if is_btrfs_subvol {
                        return T2Response::err("degraded", "btrfs clean snapshot failed");
                    }
                    if let Err(e) = std::fs::create_dir_all(&clean_snap) {
                        return T2Response::err("degraded", format!("clean snapshot dir failed: {e}"));
                    }
                    let upper_dir = dom_root.join("overlay/upper");
                    let work_dir = dom_root.join("overlay/work");
                    if std::fs::create_dir_all(&upper_dir).is_ok()
                        && std::fs::create_dir_all(&work_dir).is_ok()
                        && mount_overlayfs(&clean_snap, &upper_dir, &work_dir, &state_dir).is_ok()
                    {
                        let _ = std::fs::write(dom_root.join(".overlayfs"), b"1");
                    }
                }
            }
            T2Response::ok(format!("namespaces & state ready at {dir}"))
        }
        T2Operation::ApplyNetworkPolicy {
            allow_egress,
            allowed_hosts,
        } => {
            let net_dir = PathBuf::from(format!("/run/quartz/netns/{}", bundle.domain_id));
            if let Err(e) = std::fs::create_dir_all(&net_dir) {
                return T2Response::err("degraded", format!("netns dir failed: {e}"));
            }
            let nft_path = net_dir.join("policy.nft");
            let rules = if *allow_egress {
                format!("# allow_egress=true hosts={}\n", allowed_hosts.join(","))
            } else {
                "table inet quartz_domain {\n  chain output { type filter hook output priority 0; policy drop; }\n}\n".to_string()
            };
            if let Err(e) = std::fs::write(&nft_path, rules) {
                return T2Response::err("degraded", format!("nft policy write failed: {e}"));
            }
            let ns_name = format!("quartz-{}", bundle.domain_id);
            let ns_path = PathBuf::from(format!("/var/run/netns/{ns_name}"));
            if !ns_path.exists() {
                match std::process::Command::new("ip")
                    .args(["netns", "add", &ns_name])
                    .status()
                {
                    Ok(st) if st.success() => {}
                    Ok(st) => {
                        return T2Response::err(
                            "degraded",
                            format!("ip netns add {ns_name} exited with {st}"),
                        );
                    }
                    Err(e) => {
                        return T2Response::err("degraded", format!("ip netns add failed: {e}"));
                    }
                }
            }
            if !*allow_egress {
                match std::process::Command::new("ip")
                    .args(["netns", "exec", &ns_name, "nft", "-f"])
                    .arg(&nft_path)
                    .output()
                {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        let err = String::from_utf8_lossy(&out.stderr);
                        // Kernels without nf_tables reject the ruleset. The new netns
                        // still has no external interfaces, so continue without nft.
                        let unsupported =
                            nft_error_is_unsupported_nf_tables(&err, &nft_path.to_string_lossy());
                        if !unsupported {
                            return T2Response::err(
                                "degraded",
                                format!(
                                    "nft apply in {ns_name} exited with {}: {}",
                                    out.status,
                                    err.trim()
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        return T2Response::err("degraded", format!("nft apply failed: {e}"));
                    }
                }
            }
            T2Response::ok(format!("network policy applied at {}", nft_path.display()))
        }
        T2Operation::FreezeDomain { freeze } => {
            let expected = if *freeze { "1" } else { "0" };
            let freeze_file = cgroup_dir.join("cgroup.freeze");
            if let Err(e) = std::fs::write(&freeze_file, expected) {
                return T2Response::err("degraded", format!("cgroup.freeze failed: {e}"));
            }
            match std::fs::read_to_string(&freeze_file) {
                Ok(actual) if actual.trim() == expected => {
                    // A frozen Domain gets a bounded lease: if recovery never
                    // completes, T2 terminates its tasks instead of leaving it
                    // frozen with live processes forever.
                    arm_freeze_lease(bundle.domain_id, *freeze);
                    if !*freeze {
                        clear_recovery_marker(&recovery_marker_dir(), bundle.domain_id);
                    }
                    T2Response::ok(format!("domain freeze={freeze}"))
                }
                Ok(actual) => T2Response::err(
                    "degraded",
                    format!(
                        "cgroup.freeze did not apply: expected {expected}, got {:?}",
                        actual.trim()
                    ),
                ),
                Err(e) => T2Response::err(
                    "degraded",
                    format!("failed to verify cgroup.freeze state: {e}"),
                ),
            }
        }
        T2Operation::KillDomain => match kill_cgroup_processes(&cgroup_dir) {
            Ok(()) => T2Response::ok(format!("domain {} processes killed", bundle.domain_id)),
            Err((code, msg)) => T2Response::err(code, msg),
        },
        T2Operation::KillProcess {
            pid,
            starttime_ticks,
        } => match kill_verified_pid(*pid, *starttime_ticks) {
            Ok(()) => T2Response::ok(format!("killed pid={pid} starttime={starttime_ticks}")),
            // The exact identity already exited (or the PID was reused by a different
            // process): the targeted process is contained, and a reused PID is untouched.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => T2Response::ok(format!(
                "pid={pid} starttime={starttime_ticks} already absent ({e})"
            )),
            Err(e) => T2Response::err("partial_failure", format!("verified kill failed: {e}")),
        },
        T2Operation::RollbackDomain { label } => {
            if label.is_empty() || label.contains('/') || label.contains("..") {
                return T2Response::err("invalid_input", "unsafe snapshot label");
            }
            let dom_root = domains_root.join(bundle.domain_id.to_string());
            let state_dir = dom_root.join("state");
            let snap_dir = dom_root.join("snapshots").join(label);
            let freeze_file = cgroup_dir.join("cgroup.freeze");
            if let Err((code, msg)) = kill_cgroup_processes(&cgroup_dir) {
                if cgroup_dir.exists() {
                    let _ = std::fs::write(&freeze_file, "1");
                }
                return T2Response::err(code, msg);
            }
            let btrfs_bin = resolve_btrfs_bin();
            match restore_domain_state_with_freeze(
                &snap_dir,
                &state_dir,
                if cgroup_dir.exists() {
                    Some(freeze_file.as_path())
                } else {
                    None
                },
                &btrfs_bin,
                false,
            ) {
                Ok(()) => {
                    arm_freeze_lease(bundle.domain_id, true);
                    T2Response::ok(format!(
                        "rolled back and verified domain {} to snapshot {label}",
                        bundle.domain_id
                    ))
                }
                Err((code, msg)) => {
                    // Fail closed: never leave a compromised domain runnable after failed restore.
                    if cgroup_dir.exists() {
                        let _ = std::fs::write(&freeze_file, "1");
                    }
                    T2Response::err(code, msg)
                }
            }
        }
        T2Operation::SnapshotDomain { label } => {
            if label.is_empty() || label.contains('/') || label.contains("..") {
                return T2Response::err("invalid_input", "unsafe snapshot label");
            }
            let dom_root = domains_root.join(bundle.domain_id.to_string());
            let state_dir = dom_root.join("state");
            let snap_dir = dom_root.join("snapshots").join(label);
            if let Err(e) = std::fs::create_dir_all(dom_root.join("snapshots")) {
                return T2Response::err("degraded", format!("snapshots dir failed: {e}"));
            }
            let btrfs_bin = resolve_btrfs_bin();
            let btrfs_ok = std::process::Command::new(&btrfs_bin)
                .args(["subvolume", "snapshot", "-r"])
                .arg(&state_dir)
                .arg(&snap_dir)
                .status()
                .is_ok_and(|s| s.success());
            if !btrfs_ok {
                let cp_ok = std::process::Command::new("cp")
                    .args(["-a", "--reflink=auto"])
                    .arg(&state_dir)
                    .arg(&snap_dir)
                    .status()
                    .is_ok_and(|s| s.success());
                if !cp_ok {
                    return T2Response::err("degraded", "snapshot creation failed (btrfs and cp)");
                }
            }
            T2Response::ok(format!("snapshot created at {}", snap_dir.display()))
        }
        T2Operation::RestoreDomain { label } => {
            if label.is_empty() || label.contains('/') || label.contains("..") {
                return T2Response::err("invalid_input", "unsafe snapshot label");
            }
            let dom_root = domains_root.join(bundle.domain_id.to_string());
            let state_dir = dom_root.join("state");
            let snap_dir = dom_root.join("snapshots").join(label);
            let freeze_file = cgroup_dir.join("cgroup.freeze");
            let btrfs_bin = resolve_btrfs_bin();
            // Keep the cgroup frozen after a verified restore; the unprivileged
            // daemon must re-attest the restored Domain before T2 thaws it.
            match restore_domain_state_with_freeze(
                &snap_dir,
                &state_dir,
                if cgroup_dir.exists() {
                    Some(freeze_file.as_path())
                } else {
                    None
                },
                &btrfs_bin,
                false,
            ) {
                Ok(()) => {
                    arm_freeze_lease(bundle.domain_id, true);
                    T2Response::ok(format!(
                        "restored and verified domain {} from snapshot {label}",
                        bundle.domain_id
                    ))
                }
                Err((code, msg)) => {
                    if cgroup_dir.exists() {
                        let _ = std::fs::write(&freeze_file, "1");
                    }
                    T2Response::err(code, msg)
                }
            }
        }
        T2Operation::TeardownDomain => {
            arm_freeze_lease(bundle.domain_id, false);
            clear_recovery_marker(&recovery_marker_dir(), bundle.domain_id);
            let ns_name = format!("quartz-{}", bundle.domain_id);
            let _ = std::process::Command::new("ip")
                .args(["netns", "delete", &ns_name])
                .status();
            if cgroup_dir.exists()
                && let Err(e) = std::fs::remove_dir(&cgroup_dir)
            {
                return T2Response::err("partial_failure", format!("cgroup cleanup failed: {e}"));
            }
            T2Response::ok("domain cgroup and netns cleaned up")
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn execute_t2_operation(bundle: &T2PolicyBundle) -> T2Response {
    T2Response::err(
        "unsupported",
        format!(
            "T2 Linux enforcement unavailable on {} for domain {}",
            std::env::consts::OS,
            bundle.domain_id
        ),
    )
}

fn main() -> Result<(), Box<dyn Error>> {
    // nosemgrep: rust.lang.security.args.args
    if std::env::args().any(|a| a == "--check") {
        println!("quartz-t2-helper check ok: T1-signed-bundle-only boundary active");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return serve();
    #[cfg(not(target_os = "linux"))]
    {
        println!("quartz-t2-helper ready (accepts T1-signed policy bundles only)");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn allowed_signer_exe() -> std::path::PathBuf {
    std::env::var_os("QUARTZ_T2_ALLOWED_SIGNER_EXE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/usr/bin/quartzd"))
}

/// Restrict privileged T2 socket callers to the installed T0 `quartzd` binary.
/// The signed-bundle check remains mandatory; this additionally prevents any
/// other local process (including a host-root-escalated agent) from submitting
/// replayed or self-crafted requests.
#[cfg(target_os = "linux")]
fn cgroup_has_service_unit(cgroup_text: &str, unit: &str) -> bool {
    cgroup_text.lines().any(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        // A Domain workload (or anything nested below one) is never the daemon,
        // even though Domain cgroups are children of the service cgroup.
        if segments.iter().any(|s| s.starts_with("domain-")) {
            return false;
        }
        let Some(pos) = segments.iter().rposition(|s| *s == unit) else {
            return false;
        };
        // Only the unit cgroup itself (or its systemd `main` delegation subgroup)
        // may sign; nested scopes/agents under it may not.
        let tail = &segments[pos + 1..];
        tail.is_empty() || tail == ["main"]
    })
}

/// The default `/usr/bin/quartzd` binary is also executable by sandboxed agents,
/// so exe equality alone could be spoofed by exec'ing it. Require the peer to be
/// the systemd-managed daemon cgroup unless an explicit test/dev override is set.
/// Returns the peer's pidfd on success so the watchdog can detect its exit.
#[cfg(target_os = "linux")]
fn peer_signer_pidfd(stream: &std::os::unix::net::UnixStream) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::unix::io::AsRawFd;
    let mut ucred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: fd is a valid UnixStream socket; ucred/len are valid writable buffers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 || ucred.pid <= 1 {
        return None;
    }
    let pid = ucred.pid as u32;
    // Ask the socket for its original peer process; holding this pidfd pins the
    // PID so `/proc/<pid>` cannot be recycled mid-verification.
    let mut handle: libc::c_int = -1;
    let mut size = std::mem::size_of_val(&handle) as libc::socklen_t;
    // SAFETY: fd is a valid UnixStream socket; handle/size are writable buffers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut handle as *mut libc::c_int).cast::<libc::c_void>(),
            &mut size,
        )
    };
    if rc != 0 || handle < 0 {
        return None;
    }
    // SAFETY: successful SO_PEERPIDFD transferred ownership of the fd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(handle) };
    let mut pollfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pollfd points to one initialized descriptor with a zero timeout.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let alive = unsafe { libc::poll(&mut pollfd, 1, 0) } == 0;
    let allowed = allowed_signer_exe();
    let exe_ok = match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(exe) => exe == allowed,
        Err(_) => false,
    };
    let trusted = if !exe_ok || !alive {
        false
    } else if std::env::var_os("QUARTZ_T2_ALLOWED_SIGNER_EXE").is_some() {
        true
    } else {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .is_ok_and(|text| cgroup_has_service_unit(&text, "quartzd.service"))
    };
    if trusted {
        Some(pidfd)
    } else {
        None
    }
}

/// Boolean form used by tests and callers that do not need the pidfd.
#[cfg(all(target_os = "linux", test))]
fn peer_is_allowed_signer(stream: &std::os::unix::net::UnixStream) -> bool {
    peer_signer_pidfd(stream).is_some()
}

#[cfg(target_os = "linux")]
fn serve() -> Result<(), Box<dyn Error>> {
    use std::fs::{remove_file, symlink_metadata};
    use std::io::Write;
    use std::os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixListener,
    };
    use std::path::Path;
    use std::time::Duration;

    let sock_dir = Path::new("/run/quartz-t2");
    let directory = symlink_metadata(sock_dir)?;
    if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
        return Err("T2 requires a root-owned non-world-writable runtime directory".into());
    }
    let sock_path = sock_dir.join("t2-helper.sock");
    if let Ok(metadata) = symlink_metadata(&sock_path) {
        if !metadata.file_type().is_socket() {
            return Err("unexpected file at the T2 socket path".into());
        }
        // systemd serializes service restarts and owns the runtime directory.
        remove_file(&sock_path)?;
    }

    let listener = UnixListener::bind(&sock_path)?;
    // Only the daemon service account may connect. The peer check below remains
    // mandatory; this is defense in depth for the socket inode itself.
    restrict_socket_to_service_owner(&sock_path);
    let cgroup_root = std::env::var_os("QUARTZ_CGROUP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice"));
    // Root-owned supervision that does not depend on quartzd staying alive.
    spawn_watchdog_thread(cgroup_root)?;
    println!("quartz-t2-helper listening on {}", sock_path.display());

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let Some(peer_pidfd) = peer_signer_pidfd(&stream) else {
            continue;
        };
        // The watchdog freezes all Domains if this process exits.
        note_daemon_peer(peer_pidfd);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        // Reload per request so a rotated T1 key takes effect without a restart.
        let verifying_key = load_t1_verifying_key();
        let mut buf = Vec::new();
        if read_bounded_request(&stream, 65536, &mut buf).is_ok() {
            t2_busy().store(true, std::sync::atomic::Ordering::Relaxed);
            let response = verify_and_dispatch(&buf, verifying_key.as_ref());
            t2_busy().store(false, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut json) = serde_json::to_vec(&response) {
                json.push(b'\n');
                let _ = stream.write_all(&json);
            }
        }
    }
    Ok(())
}

/// Best-effort restriction of the T2 socket to the `quartzd` service account.
/// The service cgroup is owned by that account, so its uid/gid is authoritative.
#[cfg(target_os = "linux")]
fn restrict_socket_to_service_owner(sock_path: &std::path::Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let cgroup_root = std::env::var_os("QUARTZ_CGROUP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice"));
    let Ok(meta) = std::fs::metadata(&cgroup_root) else {
        return;
    };
    if std::os::unix::fs::chown(sock_path, Some(meta.uid()), Some(meta.gid())).is_ok() {
        let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o660));
    }
}

/// Read one bounded request with a whole-request deadline, so a slow peer
/// cannot hold the single-threaded helper open indefinitely.
#[cfg(target_os = "linux")]
fn read_bounded_request(
    mut stream: &std::os::unix::net::UnixStream,
    max: usize,
    out: &mut Vec<u8>,
) -> std::io::Result<()> {
    use std::io::Read;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "T2 request read deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(remaining.min(Duration::from_secs(1))))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        if out.len() + n > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "T2 request exceeds size limit",
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

// ---------------------------------------------------------------------------
// T2 watchdog: dead-man switch and freeze leases
// ---------------------------------------------------------------------------

/// How long a Domain may stay frozen for recovery before T2 terminates the
/// remaining tasks. This guarantees a failed restore cannot leave live
/// processes frozen forever; the now-empty cgroup remains recoverable.
#[cfg(target_os = "linux")]
const FREEZE_LEASE: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(target_os = "linux")]
#[derive(Default)]
struct T2Watchdog {
    /// pidfd of the currently authorized daemon peer; becomes readable on exit.
    daemon_pidfd: Option<std::os::fd::OwnedFd>,
    /// Domains frozen for recovery and the instant their lease expires.
    leases: std::collections::HashMap<quartz_types::DomainId, std::time::Instant>,
}

#[cfg(target_os = "linux")]
fn watchdog() -> &'static std::sync::Mutex<T2Watchdog> {
    static WATCHDOG: std::sync::OnceLock<std::sync::Mutex<T2Watchdog>> = std::sync::OnceLock::new();
    WATCHDOG.get_or_init(|| std::sync::Mutex::new(T2Watchdog::default()))
}

#[cfg(target_os = "linux")]
fn t2_busy() -> &'static std::sync::atomic::AtomicBool {
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    &BUSY
}

/// Directory where T2 records Domains that need a recovery pass by the daemon.
#[cfg(target_os = "linux")]
fn recovery_marker_dir() -> std::path::PathBuf {
    std::path::PathBuf::from("/run/quartz-t2/recovery-required")
}

#[cfg(target_os = "linux")]
fn write_recovery_marker(dir: &std::path::Path, domain_id: quartz_types::DomainId) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join(domain_id.to_string()), b"recovery-required\n");
}

#[cfg(target_os = "linux")]
fn clear_recovery_marker(dir: &std::path::Path, domain_id: quartz_types::DomainId) {
    let _ = std::fs::remove_file(dir.join(domain_id.to_string()));
}

/// Remember the daemon process allowed to drive T2. When it exits, T2 freezes
/// every managed Domain: killing the supervisor must not free the agents.
#[cfg(target_os = "linux")]
fn note_daemon_peer(pidfd: std::os::fd::OwnedFd) {
    if let Ok(mut state) = watchdog().lock() {
        state.daemon_pidfd = Some(pidfd);
    }
}

/// Arm (or release) the bounded recovery lease for a frozen Domain.
#[cfg(target_os = "linux")]
fn arm_freeze_lease(domain_id: quartz_types::DomainId, armed: bool) {
    if let Ok(mut state) = watchdog().lock() {
        if armed {
            state
                .leases
                .insert(domain_id, std::time::Instant::now() + FREEZE_LEASE);
        } else {
            state.leases.remove(&domain_id);
        }
    }
}

/// Freeze every `domain-*` cgroup and mark each for daemon recovery.
#[cfg(target_os = "linux")]
fn freeze_managed_domains(
    cgroup_root: &std::path::Path,
    marker_dir: &std::path::Path,
) -> usize {
    let mut frozen = 0;
    let Ok(entries) = std::fs::read_dir(cgroup_root) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("domain-")) else {
            continue;
        };
        let Ok(domain_id) = quartz_types::DomainId::parse(rest) else {
            continue;
        };
        if std::fs::write(entry.path().join("cgroup.freeze"), "1").is_ok() {
            frozen += 1;
        }
        write_recovery_marker(marker_dir, domain_id);
    }
    frozen
}

/// Expire recovery leases: keep the cgroup frozen but terminate its tasks so a
/// failed restore cannot leave a compromised Domain frozen with live processes.
#[cfg(target_os = "linux")]
fn expire_freeze_leases(
    cgroup_root: &std::path::Path,
    marker_dir: &std::path::Path,
    now: std::time::Instant,
) -> Vec<quartz_types::DomainId> {
    let expired: Vec<quartz_types::DomainId> = {
        let Ok(mut state) = watchdog().lock() else {
            return Vec::new();
        };
        let expired: Vec<quartz_types::DomainId> = state
            .leases
            .iter()
            .filter(|(_, deadline)| **deadline <= now)
            .map(|(domain, _)| *domain)
            .collect();
        for domain in &expired {
            state.leases.remove(domain);
        }
        expired
    };
    for domain in &expired {
        let dir = cgroup_root.join(format!("domain-{domain}"));
        let _ = std::fs::write(dir.join("cgroup.freeze"), "1");
        let _ = std::fs::write(dir.join("cgroup.kill"), "1");
        write_recovery_marker(marker_dir, *domain);
    }
    expired
}

/// Background supervision for T2. Runs in the root helper independently of
/// quartzd, so a killed daemon or a stuck recovery cannot disable containment.
#[cfg(target_os = "linux")]
fn spawn_watchdog_thread(cgroup_root: std::path::PathBuf) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("quartz-t2-watchdog".into())
        .spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if t2_busy().load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                let daemon_died = {
                    let Ok(mut state) = watchdog().lock() else {
                        continue;
                    };
                    match state.daemon_pidfd.take() {
                        Some(pidfd) => {
                            use std::os::fd::AsRawFd;
                            let mut pollfd = libc::pollfd {
                                fd: pidfd.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            // SAFETY: pollfd points to one valid descriptor.
                            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                            let ready = unsafe { libc::poll(&mut pollfd, 1, 0) };
                            if ready > 0 {
                                true
                            } else {
                                state.daemon_pidfd = Some(pidfd);
                                false
                            }
                        }
                        None => false,
                    }
                };
                if daemon_died {
                    freeze_managed_domains(&cgroup_root, &recovery_marker_dir());
                }
                expire_freeze_leases(
                    &cgroup_root,
                    &recovery_marker_dir(),
                    std::time::Instant::now(),
                );
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use quartz_types::{DomainId, ObjectGeneration};

    fn fresh_bundle(operation: T2Operation) -> T2PolicyBundle {
        T2PolicyBundle {
            api_version: ApiVersion::CURRENT,
            domain_id: DomainId::new(),
            generation: ObjectGeneration::INITIAL,
            operation,
            nonce: DomainId::new().to_string(),
            expires_unix_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                + 60,
        }
    }

    #[test]
    fn rejects_unsigned_and_forged_bundles() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let verifying = signing.verifying_key();

        let resp_no_key = verify_and_dispatch(b"{}", None);
        assert!(!resp_no_key.ok);
        assert_eq!(resp_no_key.error.as_deref(), Some("unauthorized"));

        let resp_bad_json = verify_and_dispatch(b"not-json", Some(&verifying));
        assert!(!resp_bad_json.ok);
        assert_eq!(resp_bad_json.error.as_deref(), Some("unauthorized"));

        let req = T1SignedBundleRequest {
            bundle: fresh_bundle(T2Operation::Probe),
            signature_hex: hex::encode([0u8; 64]),
        };
        let raw = serde_json::to_vec(&req).unwrap();
        let resp_forged = verify_and_dispatch(&raw, Some(&verifying));
        assert!(!resp_forged.ok);
        assert_eq!(resp_forged.error.as_deref(), Some("unauthorized"));
    }

    #[test]
    fn accepts_valid_t1_signed_bundle_and_rejects_tampered_generation() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let verifying = signing.verifying_key();

        let bundle = fresh_bundle(T2Operation::Probe);
        let canonical = serde_json::to_vec(&bundle).unwrap();
        let sig = signing.sign(&canonical);

        let mut req = T1SignedBundleRequest {
            bundle,
            signature_hex: hex::encode(sig.to_bytes()),
        };
        let raw_valid = serde_json::to_vec(&req).unwrap();
        let resp_valid = verify_and_dispatch(&raw_valid, Some(&verifying));
        #[cfg(target_os = "linux")]
        {
            assert!(resp_valid.ok, "{resp_valid:?}");
            // Replaying the exact same signed bundle must be rejected.
            let resp_replay = verify_and_dispatch(&raw_valid, Some(&verifying));
            assert!(!resp_replay.ok);
            assert!(
                resp_replay
                    .detail
                    .as_deref()
                    .unwrap_or_default()
                    .contains("replay"),
                "{resp_replay:?}"
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(resp_valid.error.as_deref(), Some("unsupported"));

        // Tamper with generation after signing -> must fail closed.
        req.bundle.generation = req.bundle.generation.next();
        let raw_tampered = serde_json::to_vec(&req).unwrap();
        let resp_tampered = verify_and_dispatch(&raw_tampered, Some(&verifying));
        assert!(!resp_tampered.ok);
        assert_eq!(resp_tampered.error.as_deref(), Some("unauthorized"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restore_domain_state_verifies_tree_and_fails_closed() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "quartz-t2-restore-test-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        let snap_dir = base.join("snapshots/snap-1");
        let state_dir = base.join("state");
        std::fs::create_dir_all(snap_dir.join("nested")).unwrap();
        std::fs::write(snap_dir.join("nested/data.txt"), b"clean-snapshot").unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(state_dir.join("corrupted.txt"), b"bad-state").unwrap();

        restore_domain_state(
            &snap_dir,
            &state_dir,
            None,
            std::path::Path::new("/bin/false"),
        )
        .expect("valid snapshot restore should succeed and verify");

        assert!(!state_dir.join("corrupted.txt").exists());
        assert_eq!(
            std::fs::read(state_dir.join("nested/data.txt")).unwrap(),
            b"clean-snapshot"
        );

        // Same path and identical byte length (14 bytes) but different contents must be detected.
        std::fs::write(state_dir.join("nested/data.txt"), b"TAMPERED-BYTES").unwrap();
        assert_ne!(
            collect_tree_manifest(&snap_dir).unwrap(),
            collect_tree_manifest(&state_dir).unwrap()
        );

        let missing = restore_domain_state(
            &base.join("snapshots/missing"),
            &state_dir,
            None,
            std::path::Path::new("/bin/false"),
        )
        .unwrap_err();
        assert_eq!(missing.0, "not_found");

        // Make state_dir parent read-only so cleanup cannot remove state_dir -> must fail closed.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o555)).unwrap();
        let blocked = restore_domain_state(
            &snap_dir,
            &state_dir,
            None,
            std::path::Path::new("/bin/false"),
        )
        .unwrap_err();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(blocked.0, "partial_failure");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t1_signed_restore_domain_end_to_end() {
        let signing = SigningKey::from_bytes(&[11u8; 32]);
        let verifying = signing.verifying_key();
        let domain_id = DomainId::new();

        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "quartz-t2-e2e-restore-{}-{}",
            std::process::id(),
            domain_id
        ));
        let dom_dir = base.join(domain_id.to_string());
        let snap_dir = dom_dir.join("snapshots/snap-ok");
        let state_dir = dom_dir.join("state");
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(snap_dir.join("config.toml"), b"mode = \"strict\"\n").unwrap();
        std::fs::write(state_dir.join("config.toml"), b"mode = \"PWNED!\"\n").unwrap();

        let bundle = T2PolicyBundle {
            api_version: ApiVersion::CURRENT,
            domain_id,
            generation: ObjectGeneration::INITIAL,
            operation: T2Operation::RestoreDomain {
                label: "snap-ok".into(),
            },
            ..fresh_bundle(T2Operation::Probe)
        };
        let canonical = serde_json::to_vec(&bundle).unwrap();
        let sig = signing.sign(&canonical);
        let req = T1SignedBundleRequest {
            bundle: bundle.clone(),
            signature_hex: hex::encode(sig.to_bytes()),
        };
        let raw = serde_json::to_vec(&req).unwrap();

        let dummy_cg = base.join("cgroup");
        let resp = verify_and_dispatch_with_roots(&raw, Some(&verifying), &dummy_cg, &base);
        assert!(resp.ok, "expected T1-signed RestoreDomain to succeed: {resp:?}");
        assert_eq!(
            std::fs::read(state_dir.join("config.toml")).unwrap(),
            b"mode = \"strict\"\n"
        );

        // Missing snapshot must fail closed regardless of UID.
        let missing_bundle = T2PolicyBundle {
            api_version: ApiVersion::CURRENT,
            domain_id,
            generation: ObjectGeneration::INITIAL,
            operation: T2Operation::RestoreDomain {
                label: "missing-snap".into(),
            },
            ..fresh_bundle(T2Operation::Probe)
        };
        let missing_sig = signing.sign(&serde_json::to_vec(&missing_bundle).unwrap());
        let missing_raw = serde_json::to_vec(&T1SignedBundleRequest {
            bundle: missing_bundle,
            signature_hex: hex::encode(missing_sig.to_bytes()),
        })
        .unwrap();
        let missing_resp =
            verify_and_dispatch_with_roots(&missing_raw, Some(&verifying), &dummy_cg, &base);
        assert!(!missing_resp.ok);
        assert_eq!(missing_resp.error.as_deref(), Some("not_found"));

        // When running unprivileged, verify blocked state cleanup also fails closed.
        let is_root = std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|s| s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(1) == Some("0")));
        if !is_root {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dom_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            // A signed bundle is single-use, so retry with a fresh nonce.
            let retry = T2PolicyBundle {
                nonce: DomainId::new().to_string(),
                ..bundle.clone()
            };
            let retry_sig = signing.sign(&serde_json::to_vec(&retry).unwrap());
            let retry_raw = serde_json::to_vec(&T1SignedBundleRequest {
                bundle: retry,
                signature_hex: hex::encode(retry_sig.to_bytes()),
            })
            .unwrap();
            let fail_resp =
                verify_and_dispatch_with_roots(&retry_raw, Some(&verifying), &dummy_cg, &base);
            std::fs::set_permissions(&dom_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(!fail_resp.ok, "expected RestoreDomain to fail closed on blocked cleanup");
            assert_eq!(fail_resp.error.as_deref(), Some("partial_failure"));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rollback_domain_keeps_cgroup_frozen_on_success_and_failure() {
        let signing = SigningKey::from_bytes(&[13u8; 32]);
        let verifying = signing.verifying_key();
        let domain_id = DomainId::new();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "quartz-t2-rollback-freeze-{}-{}",
            std::process::id(),
            domain_id
        ));
        let dom_dir = base.join(domain_id.to_string());
        let snap_dir = dom_dir.join("snapshots/clean");
        let state_dir = dom_dir.join("state");
        let cg_dir = base.join("cgroup").join(format!("domain-{domain_id}"));
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&cg_dir).unwrap();
        std::fs::write(snap_dir.join("config.toml"), b"clean\n").unwrap();
        std::fs::write(state_dir.join("config.toml"), b"PWNED\n").unwrap();
        std::fs::write(cg_dir.join("cgroup.freeze"), "1").unwrap();
        std::fs::write(cg_dir.join("cgroup.procs"), "").unwrap();

        let sign_op = |op: T2Operation| {
            let bundle = T2PolicyBundle {
                api_version: ApiVersion::CURRENT,
                domain_id,
                generation: ObjectGeneration::INITIAL,
                operation: op,
                ..fresh_bundle(T2Operation::Probe)
            };
            let canonical = serde_json::to_vec(&bundle).unwrap();
            let sig = signing.sign(&canonical);
            serde_json::to_vec(&T1SignedBundleRequest {
                bundle,
                signature_hex: hex::encode(sig.to_bytes()),
            })
            .unwrap()
        };

        let ok = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::RollbackDomain {
                label: "clean".into(),
            }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(ok.ok, "rollback failed: {ok:?}");
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap().trim(),
            "1",
            "rollback must stay frozen until daemon re-attestation"
        );
        assert_eq!(std::fs::read(state_dir.join("config.toml")).unwrap(), b"clean\n");

        let missing = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::RollbackDomain {
                label: "missing".into(),
            }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(!missing.ok);
        assert_eq!(missing.error.as_deref(), Some("not_found"));
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap().trim(),
            "1",
            "failed rollback must leave cgroup frozen"
        );

        let restore_missing = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::RestoreDomain {
                label: "missing".into(),
            }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(!restore_missing.ok);
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap().trim(),
            "1",
            "failed RestoreDomain must leave cgroup frozen"
        );

        let restore_ok = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::RestoreDomain {
                label: "clean".into(),
            }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(restore_ok.ok, "expected RestoreDomain to succeed: {restore_ok:?}");
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap().trim(),
            "1",
            "successful RestoreDomain must stay frozen until daemon re-attestation"
        );
        assert_eq!(std::fs::read(state_dir.join("config.toml")).unwrap(), b"clean\n");

        let freeze_ok = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::FreezeDomain { freeze: false }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(freeze_ok.ok);
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap().trim(),
            "0"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn signed_kill_process_kills_exact_identity_and_ignores_reused_pid() {
        let signing = SigningKey::from_bytes(&[17u8; 32]);
        let verifying = signing.verifying_key();
        let domain_id = DomainId::new();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "quartz-t2-kill-{}-{}",
            std::process::id(),
            domain_id
        ));
        std::fs::create_dir_all(&base).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = read_process_starttime(pid).unwrap();
        let sign_op = |op: T2Operation| {
            let bundle = T2PolicyBundle {
                api_version: ApiVersion::CURRENT,
                domain_id,
                generation: ObjectGeneration::INITIAL,
                operation: op,
                ..fresh_bundle(T2Operation::Probe)
            };
            let canonical = serde_json::to_vec(&bundle).unwrap();
            let sig = signing.sign(&canonical);
            serde_json::to_vec(&T1SignedBundleRequest {
                bundle,
                signature_hex: hex::encode(sig.to_bytes()),
            })
            .unwrap()
        };
        // A mismatched starttime describes an identity that no longer exists: the
        // live reused PID must be left untouched and the operation is idempotent OK.
        let mismatch = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::KillProcess {
                pid,
                starttime_ticks: start.wrapping_add(1),
            }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(mismatch.ok, "mismatch should be idempotent: {mismatch:?}");
        assert!(child.try_wait().unwrap().is_none(), "reused PID must not be killed");

        let exact = verify_and_dispatch_with_roots(
            &sign_op(T2Operation::KillProcess {
                pid,
                starttime_ticks: start,
            }),
            Some(&verifying),
            &base.join("cgroup"),
            &base,
        );
        assert!(exact.ok, "exact kill failed: {exact:?}");
        let status = child.wait().unwrap();
        assert!(!status.success());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t2_service_cgroup_check_requires_exact_quartzd_unit() {
        assert!(cgroup_has_service_unit(
            "0::/system.slice/quartzd.service\n",
            "quartzd.service"
        ));
        assert!(cgroup_has_service_unit(
            "0::/system.slice/quartzd.service/main\n",
            "quartzd.service"
        ));
        // A nested scope or Domain cgroup under the service is NOT the daemon.
        assert!(!cgroup_has_service_unit(
            "0::/system.slice/quartzd.service/agent.scope\n",
            "quartzd.service"
        ));
        assert!(!cgroup_has_service_unit(
            "0::/quartz.slice/quartzd.service/domain-1234\n",
            "quartzd.service"
        ));
        assert!(!cgroup_has_service_unit(
            "0::/quartz.slice/domain-1234\n",
            "quartzd.service"
        ));
        assert!(!cgroup_has_service_unit(
            "0::/system.slice/evil-quartzd.service\n",
            "quartzd.service"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dead_man_switch_freezes_domains_and_freeze_lease_terminates_tasks() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "quartz-t2-watchdog-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        let cgroup_root = base.join("cgroup");
        let markers = base.join("markers");
        let domain_id = DomainId::new();
        let domain_dir = cgroup_root.join(format!("domain-{domain_id}"));
        std::fs::create_dir_all(&domain_dir).unwrap();
        std::fs::write(domain_dir.join("cgroup.freeze"), "0").unwrap();
        std::fs::write(domain_dir.join("cgroup.kill"), "0").unwrap();

        // Daemon death: every Domain is frozen and marked for recovery.
        assert_eq!(freeze_managed_domains(&cgroup_root, &markers), 1);
        assert_eq!(
            std::fs::read_to_string(domain_dir.join("cgroup.freeze")).unwrap(),
            "1"
        );
        assert!(markers.join(domain_id.to_string()).exists());

        // Lease expiry: remaining tasks are killed, never left frozen forever.
        arm_freeze_lease(domain_id, true);
        let expired = expire_freeze_leases(
            &cgroup_root,
            &markers,
            std::time::Instant::now() + FREEZE_LEASE + std::time::Duration::from_secs(1),
        );
        assert_eq!(expired, vec![domain_id]);
        assert_eq!(
            std::fs::read_to_string(domain_dir.join("cgroup.kill")).unwrap(),
            "1"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t2_socket_rejects_peers_that_are_not_authorized_daemon_binary() {
        let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
        // This test process is not the installed /usr/bin/quartzd daemon.
        assert!(!peer_is_allowed_signer(&server));
    }

    #[test]
    fn nft_fallback_accepts_only_unsupported_nf_tables_rule_errors() {
        let policy = "/run/quartz/netns/dom_test/policy.nft";
        let observed = format!(
            "{policy}:1:1-2: Error: Could not process rule: Operation not supported\n\
             table inet quartz_domain {{\n\
             ^\n\
             {policy}:1:12-24: Error: Could not process rule: No such file or directory\n\
             table inet quartz_domain {{\n\
             ^^^^^^^^^^^^\n"
        );
        assert!(nft_error_is_unsupported_nf_tables(&observed, policy));

        let permission = format!(
            "{policy}:1:1-2: Error: Could not process rule: Operation not permitted\n"
        );
        assert!(!nft_error_is_unsupported_nf_tables(&permission, policy));

        let busy = "nft: Error: Could not process rule: Device or resource busy\n";
        let with_path = format!("{policy}:1:1-2: {busy}");
        assert!(!nft_error_is_unsupported_nf_tables(&with_path, policy));

        let missing_binary = format!("{policy}: nft: command not found\n");
        assert!(!nft_error_is_unsupported_nf_tables(&missing_binary, policy));

        let no_policy_ref = "Error: Could not process rule: Operation not supported\n";
        assert!(!nft_error_is_unsupported_nf_tables(no_policy_ref, policy));

        let mixed = format!(
            "{policy}:1:1-2: Error: Could not process rule: Operation not supported\n\
             {policy}:2:1-2: Error: Permission denied\n"
        );
        assert!(!nft_error_is_unsupported_nf_tables(&mixed, policy));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn setup_cgroup_tolerates_missing_cpu_max_controller() {
        let signing = SigningKey::from_bytes(&[23u8; 32]);
        let verifying = signing.verifying_key();
        let domain_id = DomainId::new();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "quartz-t2-cgroup-{}-{}",
            std::process::id(),
            domain_id
        ));
        let cgroup_root = base.join("cgroup");
        std::fs::create_dir_all(&cgroup_root).unwrap();
        let bundle = T2PolicyBundle {
            api_version: ApiVersion::CURRENT,
            domain_id,
            generation: ObjectGeneration::INITIAL,
            operation: T2Operation::SetupCgroup {
                cpu_quota_us: 100_000,
                memory_max_bytes: 0,
                pids_max: 0,
            },
            ..fresh_bundle(T2Operation::Probe)
        };
        let canonical = serde_json::to_vec(&bundle).unwrap();
        let sig = signing.sign(&canonical);
        let req = serde_json::to_vec(&T1SignedBundleRequest {
            bundle,
            signature_hex: hex::encode(sig.to_bytes()),
        })
        .unwrap();
        let resp = verify_and_dispatch_with_roots(
            &req,
            Some(&verifying),
            &cgroup_root,
            &base,
        );
        assert!(resp.ok, "missing cpu.max must not fail setup: {resp:?}");
        assert!(cgroup_root.join(format!("domain-{domain_id}")).is_dir());
        let _ = std::fs::remove_dir_all(&base);
    }
}
