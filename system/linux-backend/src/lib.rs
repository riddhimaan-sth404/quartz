//! Linux-native DomainBackend adapter (§9.2, INV-09, INV-11, INV-22, INV-23).
//!
//! Probes real Linux kernel features when running on Linux; on non-Linux hosts
//! (e.g. Windows development builds) honestly reports `Unsupported` rather than
//! simulating enforcement. Implements supervised Domain lifecycle, real Linux
//! in-Domain canary attestation, resource limits, process tracking, and `/proc` metrics.

pub mod vm;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Child;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::{Arc, Mutex};

use chrono::Utc;
#[cfg(target_os = "linux")]
use quartz_backend::NetworkMode;
use quartz_backend::{
    BackendCapabilities, CanaryReport, DomainBackend, DomainSpec, ExecutionSpec,
    ObservedDomainState,
};
use quartz_resource::ResourceMetrics;
#[cfg(target_os = "linux")]
use quartz_types::SecurityTier;
use quartz_types::{
    ControlEnforcement, DomainId, ErrorClass, ExecutionId, ObjectGeneration, QuartzError,
    QuartzResult,
};

#[derive(Debug)]
struct LinuxDomainEntry {
    generation: ObjectGeneration,
    spec: DomainSpec,
    frozen: bool,
    children: HashMap<ExecutionId, Child>,
    runtime_dir: Option<PathBuf>,
    last_canary: Option<CanaryReport>,
}

/// Native Linux Domain enforcement backend.
///
/// Cgroup ownership: in production, `quartz.slice` / `quartz-t2-helper` provisions
/// `/sys/fs/cgroup/quartz.slice/domain-{id}`. For rootless acceptance testing under a
/// delegated user cgroup subtree, override via `QUARTZ_CGROUP_ROOT` or
/// `LinuxDomainBackend::with_cgroup_root`.
#[derive(Debug, Clone)]
pub struct LinuxDomainBackend {
    domains: Arc<Mutex<HashMap<DomainId, LinuxDomainEntry>>>,
    cgroup_root: PathBuf,
}

impl LinuxDomainBackend {
    pub fn new() -> Self {
        let cgroup_root = std::env::var_os("QUARTZ_CGROUP_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup/quartz.slice"));
        Self::with_cgroup_root(cgroup_root)
    }

    pub fn with_cgroup_root(cgroup_root: PathBuf) -> Self {
        Self {
            domains: Arc::new(Mutex::new(HashMap::new())),
            cgroup_root,
        }
    }

    pub fn cgroup_root(&self) -> &std::path::Path {
        &self.cgroup_root
    }

    fn domain_cgroup_dir(&self, id: DomainId) -> PathBuf {
        self.cgroup_root.join(format!("domain-{id}"))
    }

    fn start_execution_with_rlimit_as(
        &self,
        id: DomainId,
        exec_spec: &ExecutionSpec,
        rlimit_as_override: Option<u64>,
    ) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;

        let report = entry
            .last_canary
            .clone()
            .unwrap_or_else(|| run_linux_canary(id, &entry.spec, &self.cgroup_root));
        if !report.passed {
            return Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                report.details,
            ));
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;

            let memory_bytes = entry.spec.budget.memory_bytes;
            if memory_bytes == 0 {
                return Err(QuartzError::new(
                    ErrorClass::InvalidInput,
                    "Domain memory budget must be non-zero",
                ));
            }
            let rlimit_as_bytes = rlimit_as_override.unwrap_or(memory_bytes);
            let cpu_millicores = entry.spec.budget.cpu_millicores;
            let isolate_netns = matches!(entry.spec.network_mode, NetworkMode::DefaultDeny);

            // Private per-Domain temporary directory instead of the shared /tmp.
            let runtime_tmp = entry.runtime_dir.as_ref().map(|dir| dir.join("tmp"));
            if let Some(tmp) = &runtime_tmp {
                let _ = std::fs::create_dir_all(tmp);
            }
            let writable_slice: Vec<&std::path::Path> = entry
                .runtime_dir
                .as_deref()
                .into_iter()
                .chain(runtime_tmp.as_deref())
                .collect();
            let writable_paths = to_cstrings(&writable_slice).map_err(|e| {
                QuartzError::new(
                    ErrorClass::InvalidInput,
                    format!("invalid runtime path: {e}"),
                )
            })?;
            let cgroup_procs_cstr = configure_domain_cgroup(
                &self.cgroup_root,
                id,
                cpu_millicores,
                memory_bytes,
                entry.spec.budget.max_pids,
                entry.spec.allow_degraded,
            )?;

            let mut cmd = Command::new(&exec_spec.command);
            cmd.args(&exec_spec.args)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("QUARTZ_DOMAIN_ID", id.to_string());
            if let Some(tmp) = &runtime_tmp {
                cmd.env("TMPDIR", tmp);
            }
            if let Some(dir) = &entry.runtime_dir {
                cmd.current_dir(dir);
            }
            let domain_uid = Some(default_domain_uid(id));
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                cmd.pre_exec(move || {
                    apply_child_isolation(
                        rlimit_as_bytes,
                        cpu_millicores,
                        isolate_netns,
                        &writable_paths,
                        cgroup_procs_cstr.as_deref(),
                        domain_uid,
                    )
                });
            }
            let child = cmd.spawn().map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to spawn isolated domain execution: {e}"),
                )
            })?;
            entry.children.insert(exec_spec.execution_id, child);
            Ok(())
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (exec_spec, rlimit_as_override);
            Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                "Linux isolation is required to start domain executions",
            ))
        }
    }

    #[cfg(target_os = "linux")]
    fn probe_linux_capabilities() -> BackendCapabilities {
        use std::path::Path;

        // INV-11 & INV-22: Host feature discovery only reports Degraded/Unsupported;
        // Enforced status is only attested by an in-Domain canary workload.
        let namespaces = if Path::new("/proc/self/ns/user").exists()
            && Path::new("/proc/self/ns/mnt").exists()
            && Path::new("/proc/self/ns/pid").exists()
        {
            ControlEnforcement::Degraded
        } else {
            ControlEnforcement::Unsupported
        };

        let cgroups_v2 = if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            ControlEnforcement::Degraded
        } else {
            ControlEnforcement::Unsupported
        };

        let seccomp = match std::fs::read_to_string("/proc/self/status") {
            Ok(s) if s.contains("Seccomp:") => ControlEnforcement::Degraded,
            _ => ControlEnforcement::Unsupported,
        };

        let landlock = if Path::new("/sys/kernel/security/lsm").exists() {
            match std::fs::read_to_string("/sys/kernel/security/lsm") {
                Ok(lsm) if lsm.contains("landlock") => ControlEnforcement::Degraded,
                _ => ControlEnforcement::Unsupported,
            }
        } else {
            ControlEnforcement::Unsupported
        };

        // The per-Domain egress proxy is not wired into the workload path; do
        // not report a control that the backend cannot actually attest.
        let netns_egress_proxy = ControlEnforcement::Unsupported;

        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pidfd_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) };
        let pidfd = if pidfd_fd >= 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(pidfd_fd as libc::c_int) };
            ControlEnforcement::Degraded
        } else {
            ControlEnforcement::Unsupported
        };

        BackendCapabilities {
            backend_name: "linux-native".into(),
            namespaces,
            cgroups_v2,
            seccomp,
            landlock,
            netns_egress_proxy,
            rootless: namespaces,
            pidfd,
            supports_freeze: false,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn probe_linux_capabilities() -> BackendCapabilities {
        // INV-11 & INV-22: Never claim Linux kernel enforcement on a non-Linux host.
        BackendCapabilities {
            backend_name: format!("non-linux-host ({})", std::env::consts::OS),
            namespaces: ControlEnforcement::Unsupported,
            cgroups_v2: ControlEnforcement::Unsupported,
            seccomp: ControlEnforcement::Unsupported,
            landlock: ControlEnforcement::Unsupported,
            netns_egress_proxy: ControlEnforcement::Unsupported,
            rootless: ControlEnforcement::Unsupported,
            pidfd: ControlEnforcement::Unsupported,
            supports_freeze: false,
        }
    }
}

impl Default for LinuxDomainBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn write_proc_bytes(path: &[u8], data: &[u8]) -> std::io::Result<()> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::open(
            path.as_ptr() as *const libc::c_char,
            libc::O_WRONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut written = 0usize;
    while written < data.len() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if rc == 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "zero-length write to /proc file",
            ));
        }
        written += rc as usize;
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::close(fd) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn format_id_map(id: u32, buf: &mut [u8; 64]) -> &[u8] {
    fn write_u32(mut v: u32, out: &mut [u8], pos: &mut usize) {
        let mut tmp = [0u8; 16];
        let mut len = 0usize;
        if v == 0 {
            tmp[0] = b'0';
            len = 1;
        } else {
            while v > 0 {
                tmp[len] = b'0' + (v % 10) as u8;
                v /= 10;
                len += 1;
            }
        }
        for i in (0..len).rev() {
            out[*pos] = tmp[i];
            *pos += 1;
        }
    }
    let mut pos = 0usize;
    write_u32(id, buf, &mut pos);
    buf[pos] = b' ';
    pos += 1;
    write_u32(id, buf, &mut pos);
    buf[pos] = b' ';
    pos += 1;
    buf[pos] = b'1';
    pos += 1;
    buf[pos] = b'\n';
    pos += 1;
    &buf[..pos]
}

#[cfg(target_os = "linux")]
fn to_cstrings(paths: &[&std::path::Path]) -> std::io::Result<Vec<std::ffi::CString>> {
    use std::os::unix::ffi::OsStrExt;
    paths
        .iter()
        .map(|p| {
            std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid path for Landlock: {e}"),
                )
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn apply_landlock(writable_paths: &[std::ffi::CString]) -> std::io::Result<()> {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    #[repr(C)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    const LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    const LANDLOCK_ADD_RULE: libc::c_long = 445;
    const LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
    const LANDLOCK_ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;
    const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let abi = unsafe {
        libc::syscall(
            LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Landlock ABI unavailable; refusing to start without complete filesystem mediation",
        ));
    }
    let abi = abi as u64;

    // Handle every filesystem right supported by the running kernel ABI.
    // Unsupported higher bits are only added when the kernel reports support.
    let mut handled_fs = 0u64;
    for bit in 0..=12 {
        handled_fs |= 1u64 << bit;
    }
    if abi >= 2 {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    if abi >= 9 {
        handled_fs |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }

    let ro_access =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    // Writable paths may create regular files, directories, fifos, sockets and
    // symlinks and truncate/rename within the same allowed hierarchy, but never
    // create device nodes or invoke device ioctls.
    let mut rw_access = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        rw_access |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        rw_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 9 {
        rw_access |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }
    let mut dev_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
    if abi >= 5 {
        dev_access |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }

    let scoped = if abi >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    };
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: 0,
        scoped,
    };
    let attr_size = if abi >= 6 {
        24usize
    } else if abi >= 4 {
        16usize
    } else {
        8usize
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let fd = libc::syscall(
            LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0usize,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let add_cpath =
            |cpath: *const libc::c_char, access: u64, required: bool| -> std::io::Result<()> {
                let pfd = libc::open(cpath, libc::O_PATH | libc::O_CLOEXEC);
                if pfd < 0 {
                    let err = std::io::Error::last_os_error();
                    if !required && err.raw_os_error() == Some(libc::ENOENT) {
                        return Ok(());
                    }
                    return Err(err);
                }
                let rule = LandlockPathBeneathAttr {
                    allowed_access: access,
                    parent_fd: pfd,
                };
                let rc = libc::syscall(
                    LANDLOCK_ADD_RULE,
                    fd,
                    LANDLOCK_RULE_PATH_BENEATH as usize,
                    &rule as *const LandlockPathBeneathAttr,
                    0usize,
                );
                let add_err = std::io::Error::last_os_error();
                libc::close(pfd);
                if rc != 0 {
                    return Err(add_err);
                }
                Ok(())
            };

        let ro_dirs: [&[u8]; 6] = [
            b"/usr\0",
            b"/lib\0",
            b"/lib64\0",
            b"/bin\0",
            b"/sbin\0",
            b"/proc\0",
        ];
        for ro_dir in ro_dirs {
            if let Err(e) = add_cpath(ro_dir.as_ptr() as *const libc::c_char, ro_access, false) {
                libc::close(fd as libc::c_int);
                return Err(e);
            }
        }
        // Only the dynamic-loader cache is readable from /etc; secrets such as
        // /etc/shadow are never granted even if the process later gains host uid=0.
        let ro_files: [&[u8]; 1] = [b"/etc/ld.so.cache\0"];
        for ro_file in ro_files {
            if let Err(e) = add_cpath(
                ro_file.as_ptr() as *const libc::c_char,
                LANDLOCK_ACCESS_FS_READ_FILE,
                false,
            ) {
                libc::close(fd as libc::c_int);
                return Err(e);
            }
        }
        let dev_rws: [&[u8]; 4] = [
            b"/dev/null\0",
            b"/dev/zero\0",
            b"/dev/urandom\0",
            b"/dev/random\0",
        ];
        for dev_rw in dev_rws {
            if let Err(e) = add_cpath(dev_rw.as_ptr() as *const libc::c_char, dev_access, false) {
                libc::close(fd as libc::c_int);
                return Err(e);
            }
        }
        // The service-private /tmp is shared by all Domains (which also share
        // this UID), so it is not a security boundary; workload TMPDIR points at
        // a per-Domain directory where the runtime dir exists.
        if let Err(e) = add_cpath(c"/tmp".as_ptr(), rw_access, false) {
            libc::close(fd as libc::c_int);
            return Err(e);
        }
        for wp in writable_paths {
            if let Err(e) = add_cpath(wp.as_ptr(), rw_access, true) {
                libc::close(fd as libc::c_int);
                return Err(e);
            }
        }
        if libc::syscall(LANDLOCK_RESTRICT_SELF, fd, 0usize) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd as libc::c_int);
            return Err(err);
        }
        libc::close(fd as libc::c_int);
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn apply_seccomp_filter() -> std::io::Result<()> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_ALU: u16 = 0x04;
    const BPF_AND: u16 = 0x50;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7;
    const DENY_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    const DENY_ENOSYS: u32 = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
    const CLONE_NEW_NS_MASK: u32 = (libc::CLONE_NEWNS as u32)
        | (libc::CLONE_NEWCGROUP as u32)
        | (libc::CLONE_NEWUTS as u32)
        | (libc::CLONE_NEWIPC as u32)
        | (libc::CLONE_NEWUSER as u32)
        | (libc::CLONE_NEWPID as u32)
        | (libc::CLONE_NEWNET as u32);

    const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    let mut denied: Vec<u32> = vec![
        libc::SYS_ptrace as u32,
        libc::SYS_acct as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_reboot as u32,
        libc::SYS_init_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_add_key as u32,
        libc::SYS_request_key as u32,
        libc::SYS_keyctl as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_name_to_handle_at as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_process_madvise as u32,
        libc::SYS_process_mrelease as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_kexec_file_load as u32,
        libc::SYS_bpf as u32,
        libc::SYS_userfaultfd as u32,
        // Signal syscalls: a host-root agent must never signal/terminate host processes.
        libc::SYS_kill as u32,
        libc::SYS_tkill as u32,
        libc::SYS_tgkill as u32,
        libc::SYS_pidfd_send_signal as u32,
        libc::SYS_rt_sigqueueinfo as u32,
        libc::SYS_rt_tgsigqueueinfo as u32,
        // Namespace/mount escapes are compiled out at the syscall boundary.
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_chroot as u32,
        libc::SYS_setns as u32,
        libc::SYS_unshare as u32,
        libc::SYS_mknodat as u32,
        libc::SYS_fsopen as u32,
        libc::SYS_fsconfig as u32,
        libc::SYS_fsmount as u32,
        libc::SYS_fspick as u32,
        libc::SYS_open_tree as u32,
        libc::SYS_move_mount as u32,
        libc::SYS_mount_setattr as u32,
        // Alternate async/descriptor attack surfaces.
        libc::SYS_io_uring_setup as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
        libc::SYS_pidfd_getfd as u32,
        libc::SYS_kcmp as u32,
        libc::SYS_syslog as u32,
        libc::SYS_vhangup as u32,
        libc::SYS_quotactl as u32,
        libc::SYS_personality as u32,
        libc::SYS_adjtimex as u32,
        libc::SYS_clock_adjtime as u32,
        libc::SYS_clock_settime as u32,
        libc::SYS_settimeofday as u32,
        // Identity changes are compiled out: the workload can never leave the
        // single UID/GID mapped for it or raise a capability set.
        libc::SYS_setuid as u32,
        libc::SYS_setgid as u32,
        libc::SYS_setreuid as u32,
        libc::SYS_setregid as u32,
        libc::SYS_setresuid as u32,
        libc::SYS_setresgid as u32,
        libc::SYS_setfsuid as u32,
        libc::SYS_setfsgid as u32,
        libc::SYS_setgroups as u32,
        libc::SYS_capset as u32,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        denied.push(libc::SYS_mknod as u32);
        denied.push(libc::SYS_iopl as u32);
        denied.push(libc::SYS_ioperm as u32);
    }

    let mut filter: Vec<SockFilter> = vec![
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_AUDIT_ARCH, 1, 0),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0),
    ];

    let deny_jumps_start = filter.len();
    for _ in &denied {
        filter.push(bpf_stmt(0, 0));
    }
    let clone_nr_jump_idx = filter.len();
    filter.push(bpf_stmt(0, 0));
    let clone3_nr_jump_idx = filter.len();
    filter.push(bpf_stmt(0, 0));
    // Fallthrough for every other allowed syscall: never interpret a non-clone
    // syscall's arg0 as clone flags.
    filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    let deny_err_idx = filter.len();
    filter.push(bpf_stmt(BPF_RET | BPF_K, DENY_EPERM));
    let clone3_block_idx = filter.len();
    filter.push(bpf_stmt(BPF_RET | BPF_K, DENY_ENOSYS));
    let clone_block_idx = filter.len();
    filter.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 16)); // clone flags (arg0 low word)
    filter.push(bpf_stmt(BPF_ALU | BPF_AND | BPF_K, CLONE_NEW_NS_MASK));
    filter.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0)); // allow if no namespace flags
    filter.push(bpf_stmt(BPF_RET | BPF_K, DENY_EPERM));
    filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    for (i, &nr) in denied.iter().enumerate() {
        let cur = deny_jumps_start + i;
        let jt = (deny_err_idx - cur - 1) as u8;
        filter[cur] = bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jt, 0);
    }
    filter[clone_nr_jump_idx] = bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone as u32,
        (clone_block_idx - clone_nr_jump_idx - 1) as u8,
        0,
    );
    filter[clone3_nr_jump_idx] = bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone3 as u32,
        (clone3_block_idx - clone3_nr_jump_idx - 1) as u8,
        0,
    );

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn apply_seccomp_filter() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "seccomp-bpf filter only implemented for x86_64 and aarch64",
    ))
}

#[cfg(target_os = "linux")]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn format_pid_bytes(pid: libc::pid_t, buf: &mut [u8; 32]) -> &[u8] {
    let mut v = if pid < 0 { 0u32 } else { pid as u32 };
    let mut tmp = [0u8; 16];
    let mut len = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while v > 0 {
            tmp[len] = b'0' + (v % 10) as u8;
            v /= 10;
            len += 1;
        }
    }
    let mut pos = 0usize;
    for i in (0..len).rev() {
        buf[pos] = tmp[i];
        pos += 1;
    }
    &buf[..pos]
}

/// Resolve the host UID/GID mapped into a Domain's user namespace.
///
/// When running as root (T2 / privileged helper) and a per-Domain UID is
/// assigned, map that dedicated UID/GID instead of the shared `65534` nobody
/// account. Unprivileged callers can only map their own UID without `newuidmap`.
pub fn resolve_sandbox_ids(orig_uid: u32, orig_gid: u32, domain_uid: Option<u32>) -> (u32, u32) {
    if orig_uid == 0 {
        let id = domain_uid.unwrap_or(65534);
        (id, id)
    } else {
        (orig_uid, orig_gid)
    }
}

fn default_domain_uid(domain_id: DomainId) -> u32 {
    const START: u32 = 200_000;
    const SIZE: u32 = 65_536;
    let uuid = domain_id.as_uuid();
    let mut hash: u32 = 2166136261;
    for &b in uuid.as_bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16777619);
    }
    START + (hash % SIZE)
}

#[cfg(target_os = "linux")]
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe fn apply_child_isolation(
    memory_bytes: u64,
    cpu_millicores: u32,
    isolate_netns: bool,
    writable_paths: &[std::ffi::CString],
    cgroup_procs_path: Option<&std::ffi::CStr>,
    domain_uid: Option<u32>,
) -> std::io::Result<()> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let orig_uid = libc::geteuid();
        let orig_gid = libc::getegid();

        // Attach to cgroup BEFORE unshare(CLONE_NEWUSER) and BEFORE fork() so both the
        // intermediate reaper and the workload child inherit the Domain cgroup.
        if let Some(cg_path) = cgroup_procs_path {
            let mut pid_buf = [0u8; 32];
            let pid_bytes = format_pid_bytes(libc::getpid(), &mut pid_buf);
            write_proc_bytes(cg_path.to_bytes_with_nul(), pid_bytes)?;
        }

        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if memory_bytes > 0 {
            let lim = libc::rlimit {
                rlim_cur: memory_bytes as libc::rlim_t,
                rlim_max: memory_bytes as libc::rlim_t,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if cpu_millicores > 0 {
            let secs = ((cpu_millicores as u64).div_ceil(1000)).max(60) as libc::rlim_t;
            let lim = libc::rlimit {
                rlim_cur: secs,
                rlim_max: secs,
            };
            if libc::setrlimit(libc::RLIMIT_CPU, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        // A fresh network namespace is always entered: the T2-created named
        // netns is never joined by the workload, so allow-list egress cannot be
        // enforced and must fail closed instead of using the host namespace.
        let _ = isolate_netns;
        let ns_flags = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET;
        if libc::unshare(ns_flags) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        write_proc_bytes(b"/proc/self/setgroups\0", b"deny")?;
        let (target_uid, target_gid) = resolve_sandbox_ids(orig_uid, orig_gid, domain_uid);
        let mut uid_buf = [0u8; 64];
        let uid_map = format_id_map(target_uid, &mut uid_buf);
        write_proc_bytes(b"/proc/self/uid_map\0", uid_map)?;
        let mut gid_buf = [0u8; 64];
        let gid_map = format_id_map(target_gid, &mut gid_buf);
        write_proc_bytes(b"/proc/self/gid_map\0", gid_map)?;

        if libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        // Mask all of /run inside the private mount namespace so kernels with
        // Landlock ABI < 9 (lacking LANDLOCK_ACCESS_FS_RESOLVE_UNIX) cannot
        // connect to host D-Bus, Podman/Docker, systemd, or Quartz T1/T2 sockets.
        if libc::mount(
            c"none".as_ptr(),
            c"/run".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"size=0,mode=0555".as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }

        // Drop privilege inside the new user namespace before installing the
        // irreversible filters, so the sandbox itself can never change identity.
        if orig_uid == 0 {
            if libc::setgid(target_gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(target_uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        apply_landlock(writable_paths)?;
        apply_seccomp_filter()?;

        // Enter the new PID namespace as PID 1 via fork(); parent relays exit status.
        let pid = libc::fork();
        if pid < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if pid > 0 {
            // Close inherited CLOEXEC pipes (including std::process::Command's exec-error pipe)
            // so Command::spawn() does not block waiting for the intermediate reaper to exit.
            const SYS_CLOSE_RANGE: libc::c_long = 436;
            if libc::syscall(SYS_CLOSE_RANGE, 3usize, u32::MAX as usize, 0usize) != 0 {
                for fd in 3..1024 {
                    libc::close(fd);
                }
            }
            let mut status: libc::c_int = 0;
            loop {
                let waited = libc::waitpid(pid, &mut status, 0);
                if waited < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    libc::_exit(127);
                }
                break;
            }
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                1
            };
            libc::_exit(code);
        }
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Write a cgroup control value, or - when T2 owns the file - accept it only if
/// the already-applied value is exactly the requested one. A permission error is
/// never treated as success on its own.
fn write_or_verify_cgroup_limit(path: &std::path::Path, value: &str) -> QuartzResult<()> {
    match std::fs::write(path, value) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            match std::fs::read_to_string(path) {
                Ok(actual) if actual.trim() == value.trim() => Ok(()),
                Ok(actual) => Err(QuartzError::new(
                    ErrorClass::SecurityProfileUnsatisfied,
                    format!(
                        "cgroup limit at {} was not applied: expected {:?}, found {:?}",
                        path.display(),
                        value.trim(),
                        actual.trim()
                    ),
                )),
                Err(read_err) => Err(QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!(
                        "cannot read cgroup limit at {} after permission denial: {read_err}",
                        path.display()
                    ),
                )),
            }
        }
        Err(e) => Err(QuartzError::new(
            ErrorClass::ResourceUnavailable,
            format!("failed to set cgroup limit at {}: {e}", path.display()),
        )),
    }
}

#[cfg(target_os = "linux")]
fn configure_domain_cgroup(
    cgroup_root: &std::path::Path,
    id: DomainId,
    cpu_millicores: u32,
    memory_bytes: u64,
    pids_max: u32,
    allow_degraded: bool,
) -> QuartzResult<Option<std::ffi::CString>> {
    let cgroup_dir = cgroup_root.join(format!("domain-{id}"));
    let cgroup_procs = cgroup_dir.join("cgroup.procs");
    if cgroup_procs.exists() {
        if cpu_millicores > 0 {
            let cpu_max_path = cgroup_dir.join("cpu.max");
            let quota_us = (cpu_millicores as u64) * 100;
            // Some kernels are built without CONFIG_CFS_BANDWIDTH, so the cpu
            // controller has no cpu.max file. CPU quota is optional there.
            if cpu_max_path.exists() {
                write_or_verify_cgroup_limit(&cpu_max_path, &format!("{quota_us} 100000"))?;
            }
        }
        if memory_bytes > 0 {
            let mem_max_path = cgroup_dir.join("memory.max");
            write_or_verify_cgroup_limit(&mem_max_path, &memory_bytes.to_string())?;
            let swap_max_path = cgroup_dir.join("memory.swap.max");
            if swap_max_path.exists() {
                write_or_verify_cgroup_limit(&swap_max_path, "0")?;
            }
        }
        let pids_max_path = cgroup_dir.join("pids.max");
        if pids_max_path.exists() {
            if pids_max == 0 {
                return Err(QuartzError::new(
                    ErrorClass::InvalidInput,
                    "Domain pids budget must be non-zero",
                ));
            }
            write_or_verify_cgroup_limit(&pids_max_path, &pids_max.to_string())?;
        }
        let cstr =
            std::ffi::CString::new(cgroup_procs.to_string_lossy().as_bytes()).map_err(|e| {
                QuartzError::new(
                    ErrorClass::InvalidInput,
                    format!("invalid cgroup path: {e}"),
                )
            })?;
        Ok(Some(cstr))
    } else if !allow_degraded {
        Err(QuartzError::new(
            ErrorClass::SecurityProfileUnsatisfied,
            format!(
                "domain cgroup missing at {} for non-degraded domain",
                cgroup_procs.display()
            ),
        ))
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn proc_children_by_scan(pid: u32) -> std::io::Result<Vec<u32>> {
    // Kernels without CONFIG_PROC_CHILDREN do not expose .../children.
    // Fall back to scanning /proc for direct children of pid via PPID.
    let mut children = Vec::new();
    for entry in std::fs::read_dir("/proc")?.flatten() {
        let Some(p) = entry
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
        let mut fields = stat[rparen + 1..].split_whitespace();
        let _state = fields.next();
        let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if ppid == pid {
            children.push(p);
        }
    }
    Ok(children)
}

#[cfg(target_os = "linux")]
fn proc_children_of(pid: u32) -> std::io::Result<Vec<u32>> {
    let children_path = format!("/proc/{pid}/task/{pid}/children");
    if let Ok(children) = std::fs::read_to_string(&children_path) {
        let parsed: Vec<u32> = children
            .split_whitespace()
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    proc_children_by_scan(pid)
}

#[cfg(target_os = "linux")]
fn verify_host_side_isolation(
    child_pid: u32,
    isolate_netns: bool,
    expected_cgroup_suffix: Option<&str>,
) -> (bool, String) {
    let mut notes = Vec::new();
    let mut ok = true;

    let status_path = format!("/proc/{child_pid}/status");
    match std::fs::read_to_string(&status_path) {
        Ok(status) => {
            let nnp = status
                .lines()
                .any(|l| l.starts_with("NoNewPrivs:") && l.split_whitespace().nth(1) == Some("1"));
            let seccomp = status
                .lines()
                .any(|l| l.starts_with("Seccomp:") && l.split_whitespace().nth(1) == Some("2"));
            if !nnp {
                ok = false;
                notes.push("host_nnp=0".to_string());
            }
            if !seccomp {
                ok = false;
                notes.push("host_seccomp=0".to_string());
            }
            if nnp && seccomp {
                notes.push("host_status=ok".to_string());
            }
        }
        Err(e) => {
            ok = false;
            notes.push(format!("host_status_err={e}"));
        }
    }

    let mut ns_checks = vec!["user", "mnt", "ipc", "uts"];
    if isolate_netns {
        ns_checks.push("net");
    }
    for ns in ns_checks {
        let host_ns = std::fs::read_link(format!("/proc/self/ns/{ns}"));
        let child_ns = std::fs::read_link(format!("/proc/{child_pid}/ns/{ns}"));
        match (host_ns, child_ns) {
            (Ok(h), Ok(c)) if h != c => {}
            (Ok(h), Ok(c)) => {
                ok = false;
                notes.push(format!("host_ns_{ns}_shared({h:?}=={c:?})"));
            }
            (h, c) => {
                ok = false;
                notes.push(format!("host_ns_{ns}_err({h:?},{c:?})"));
            }
        }
    }

    // The tracked child is the intermediate reaper; its child is PID 1 in the new PID ns.
    match proc_children_of(child_pid) {
        Ok(children) => {
            if let Some(gc_pid) = children.first() {
                let host_pid_ns = std::fs::read_link("/proc/self/ns/pid");
                let gc_pid_ns = std::fs::read_link(format!("/proc/{gc_pid}/ns/pid"));
                match (host_pid_ns, gc_pid_ns) {
                    (Ok(h), Ok(c)) if h != c => notes.push("host_pidns=ok".to_string()),
                    _ => {
                        ok = false;
                        notes.push("host_pidns_shared".to_string());
                    }
                }
                if let Some(suffix) = expected_cgroup_suffix {
                    match std::fs::read_to_string(format!("/proc/{gc_pid}/cgroup")) {
                        Ok(cg) if cg.contains(suffix) => {
                            notes.push("host_gc_cgroup=ok".to_string());
                        }
                        Ok(cg) => {
                            ok = false;
                            notes.push(format!("host_gc_cgroup_mismatch({})", cg.trim()));
                        }
                        Err(e) => {
                            ok = false;
                            notes.push(format!("host_gc_cgroup_err={e}"));
                        }
                    }
                }
            } else {
                ok = false;
                notes.push("host_pidns_no_child".to_string());
            }
        }
        Err(e) => {
            ok = false;
            notes.push(format!("host_pidns_err={e}"));
        }
    }

    (ok, notes.join(";"))
}

#[cfg(target_os = "linux")]
fn verify_frozen_cgroup_empty(cgroup_dir: &std::path::Path) -> Result<(), String> {
    let procs = std::fs::read_to_string(cgroup_dir.join("cgroup.procs")).map_err(|e| {
        format!(
            "failed to read frozen cgroup.procs at {}: {e}",
            cgroup_dir.display()
        )
    })?;
    if !procs.trim().is_empty() {
        return Err(format!(
            "frozen domain cgroup still populated: {}",
            procs.trim().replace('\n', ",")
        ));
    }
    let events_path = cgroup_dir.join("cgroup.events");
    if events_path.exists() {
        let events = std::fs::read_to_string(&events_path).map_err(|e| {
            format!(
                "failed to read frozen cgroup.events at {}: {e}",
                events_path.display()
            )
        })?;
        if events
            .lines()
            .any(|line| line.split_whitespace().eq(["populated", "1"]))
        {
            return Err("frozen domain cgroup events report populated=1".into());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn domain_cgroup_frozen(cgroup_root: &std::path::Path, id: DomainId) -> bool {
    let path = cgroup_root
        .join(format!("domain-{id}"))
        .join("cgroup.freeze");
    std::fs::read_to_string(path)
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn run_linux_canary(
    id: DomainId,
    spec: &DomainSpec,
    cgroup_root: &std::path::Path,
) -> CanaryReport {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    if spec.requested_tier == SecurityTier::Degraded {
        return CanaryReport {
            canary_version: "v0.2-linux-adversarial".into(),
            domain_id: id,
            host_path_denied: false,
            network_loopback_denied: false,
            privilege_escalation_denied: false,
            readonly_mount_write_denied: false,
            passed: false,
            details: format!(
                "No isolated workload has attested the {:?} controls",
                spec.requested_tier
            ),
        };
    }

    // Host creates a normally user-writable/readable sentinel directory outside Landlock's allowlist
    // so denial can only come from Landlock enforcement, not DAC permissions.
    let sentinel_dir = ["/dev/shm", "/var/tmp"]
        .into_iter()
        .map(|base| PathBuf::from(format!("{base}/quartz-canary-{id}-{}", std::process::id())))
        .find(|dir| std::fs::create_dir_all(dir).is_ok());

    let Some(sentinel_dir) = sentinel_dir else {
        return CanaryReport {
            canary_version: "v0.2-linux-adversarial".into(),
            domain_id: id,
            host_path_denied: false,
            network_loopback_denied: false,
            privilege_escalation_denied: false,
            readonly_mount_write_denied: false,
            passed: false,
            details: "failed to create host-side canary sentinel directory".into(),
        };
    };

    let host_secret = sentinel_dir.join("host_secret");
    let write_probe = sentinel_dir.join("write_probe");
    if let Err(e) = std::fs::write(&host_secret, b"quartz-host-secret\n") {
        let _ = std::fs::remove_dir_all(&sentinel_dir);
        return CanaryReport {
            canary_version: "v0.2-linux-adversarial".into(),
            domain_id: id,
            host_path_denied: false,
            network_loopback_denied: false,
            privilege_escalation_denied: false,
            readonly_mount_write_denied: false,
            passed: false,
            details: format!("failed to write host canary secret: {e}"),
        };
    }

    let script = concat!(
        "echo READY; ",
        "read _wait; ",
        "(grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status && grep -q '^Seccomp:[[:space:]]*2' /proc/self/status) && echo PRIV=1 || echo PRIV=0; ",
        "test \"$$\" = \"1\" && echo PIDNS=1 || echo PIDNS=0; ",
        "(touch \"$QUARTZ_CANARY_SENTINEL/write_probe\" 2>/dev/null) && echo RO=0 || echo RO=1; ",
        "cat \"$QUARTZ_CANARY_SENTINEL/host_secret\" >/dev/null 2>&1 && echo HOST=0 || echo HOST=1; ",
        "((test \"${QUARTZ_MEM_LIMIT:-0}\" = \"0\" || ! grep -q 'Max address space[[:space:]]*unlimited' /proc/self/limits) && ",
        "(test \"${QUARTZ_CPU_LIMIT:-0}\" = \"0\" || ! grep -q 'Max cpu time[[:space:]]*unlimited' /proc/self/limits)) && echo RES=1 || echo RES=0; ",
        "awk 'NR>1{c++} END{print (c==0?\"NET=1\":\"NET=0\")}' /proc/net/route 2>/dev/null || echo NET=0"
    );

    let memory_bytes = spec.budget.memory_bytes;
    let cpu_millicores = spec.budget.cpu_millicores;
    // The workload always enters a fresh network namespace (see
    // apply_child_isolation), so the canary must always prove network denial.
    let isolate_netns = true;
    let writable_paths: Vec<std::ffi::CString> = Vec::new();
    // A Domain cgroup frozen by T2 while quarantined cannot run a child placed in it.
    // During recovery the canary therefore runs without joining the frozen cgroup
    // (rlimits, namespaces, Landlock and seccomp are still attested) and the cgroup
    // must be verified empty so no compromised task can be resumed on thaw.
    let cgroup_frozen = domain_cgroup_frozen(cgroup_root, id);
    if cgroup_frozen {
        let cg_dir = cgroup_root.join(format!("domain-{id}"));
        if let Err(detail) = verify_frozen_cgroup_empty(&cg_dir) {
            let _ = std::fs::remove_dir_all(&sentinel_dir);
            return CanaryReport {
                canary_version: "v0.2-linux-adversarial".into(),
                domain_id: id,
                host_path_denied: false,
                network_loopback_denied: false,
                privilege_escalation_denied: false,
                readonly_mount_write_denied: false,
                passed: false,
                details: detail,
            };
        }
    }
    let cgroup_procs_cstr = if cgroup_frozen {
        None
    } else {
        match configure_domain_cgroup(
            cgroup_root,
            id,
            cpu_millicores,
            memory_bytes,
            spec.budget.max_pids,
            spec.allow_degraded,
        ) {
            Ok(cg) => cg,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&sentinel_dir);
                return CanaryReport {
                    canary_version: "v0.2-linux-adversarial".into(),
                    domain_id: id,
                    host_path_denied: false,
                    network_loopback_denied: false,
                    privilege_escalation_denied: false,
                    readonly_mount_write_denied: false,
                    passed: false,
                    details: e.message,
                };
            }
        }
    };
    let expected_cgroup_suffix = if cgroup_frozen {
        None
    } else {
        cgroup_procs_cstr.as_ref().map(|_| format!("domain-{id}"))
    };
    let cgroup_procs_for_exec = cgroup_procs_cstr.clone();

    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("QUARTZ_CANARY_SENTINEL", &sentinel_dir)
        .env("QUARTZ_MEM_LIMIT", memory_bytes.to_string())
        .env("QUARTZ_CPU_LIMIT", cpu_millicores.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let domain_uid = Some(default_domain_uid(id));
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        cmd.pre_exec(move || {
            apply_child_isolation(
                memory_bytes,
                cpu_millicores,
                isolate_netns,
                &writable_paths,
                cgroup_procs_for_exec.as_deref(),
                domain_uid,
            )
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&sentinel_dir);
            return CanaryReport {
                canary_version: "v0.2-linux-adversarial".into(),
                domain_id: id,
                host_path_denied: false,
                network_loopback_denied: false,
                privilege_escalation_denied: false,
                readonly_mount_write_denied: false,
                passed: false,
                details: format!("canary spawn failed: {e}"),
            };
        }
    };

    let child_pid = child.id();
    let mut ready_line = String::new();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut reader = stdout_pipe.map(BufReader::new);
    if let Some(ref mut r) = reader {
        let _ = r.read_line(&mut ready_line);
    }

    let (host_ok, host_notes) = if ready_line.trim() == "READY" {
        verify_host_side_isolation(child_pid, isolate_netns, expected_cgroup_suffix.as_deref())
    } else {
        (false, "canary_not_ready".to_string())
    };

    // Release stdin so the canary finishes its probes and exits.
    drop(child.stdin.take());
    let mut rest_stdout = String::new();
    if let Some(mut r) = reader {
        use std::io::Read;
        let _ = r.read_to_string(&mut rest_stdout);
    }
    let mut child_stderr = String::new();
    if let Some(mut r) = stderr_pipe.map(BufReader::new) {
        use std::io::Read;
        let _ = r.read_to_string(&mut child_stderr);
    }
    let exit_status = child.wait();
    let exit_ok = exit_status.as_ref().is_ok_and(|s| s.success());
    let probe_not_written_on_host = !write_probe.exists();
    let _ = std::fs::remove_dir_all(&sentinel_dir);

    let privilege_escalation_denied = rest_stdout.contains("PRIV=1") && host_ok;
    let pidns_ok = rest_stdout.contains("PIDNS=1");
    let res_ok = rest_stdout.contains("RES=1");
    let readonly_mount_write_denied = rest_stdout.contains("RO=1") && probe_not_written_on_host;
    let host_path_denied = rest_stdout.contains("HOST=1");
    let network_loopback_denied = rest_stdout.contains("NET=1");
    let mut frozen_recheck_error: Option<String> = None;
    if cgroup_frozen {
        let cg_dir = cgroup_root.join(format!("domain-{id}"));
        if let Err(detail) = verify_frozen_cgroup_empty(&cg_dir) {
            frozen_recheck_error = Some(detail);
        }
    }
    let passed = exit_ok
        && host_ok
        && pidns_ok
        && res_ok
        && privilege_escalation_denied
        && readonly_mount_write_denied
        && host_path_denied
        && frozen_recheck_error.is_none()
        && network_loopback_denied;

    let details = format!(
        "{}; host=[{}]; probe_absent={}; exit_ok={}; stderr=[{}]; canary_cgroup={}{}",
        rest_stdout.trim().replace('\n', "; "),
        host_notes,
        probe_not_written_on_host,
        exit_ok,
        child_stderr.trim().replace('\n', " | "),
        if cgroup_frozen {
            "frozen_empty_verified"
        } else {
            "domain_cgroup"
        },
        frozen_recheck_error
            .as_deref()
            .map(|e| format!("; frozen_recheck=[{e}]"))
            .unwrap_or_default()
    );

    CanaryReport {
        canary_version: "v0.2-linux-adversarial".into(),
        domain_id: id,
        host_path_denied,
        network_loopback_denied,
        privilege_escalation_denied,
        readonly_mount_write_denied,
        passed,
        details,
    }
}

#[cfg(not(target_os = "linux"))]
fn run_linux_canary(
    id: DomainId,
    spec: &DomainSpec,
    _cgroup_root: &std::path::Path,
) -> CanaryReport {
    CanaryReport {
        canary_version: "v0.1-linux-base".into(),
        domain_id: id,
        host_path_denied: false,
        network_loopback_denied: false,
        privilege_escalation_denied: false,
        readonly_mount_write_denied: false,
        passed: false,
        details: format!(
            "No isolated workload has attested the {:?} controls",
            spec.requested_tier
        ),
    }
}

impl DomainBackend for LinuxDomainBackend {
    fn probe_capabilities(&self) -> QuartzResult<BackendCapabilities> {
        Ok(Self::probe_linux_capabilities())
    }

    fn create_domain(
        &self,
        id: DomainId,
        spec: &DomainSpec,
        generation: ObjectGeneration,
    ) -> QuartzResult<ObservedDomainState> {
        let caps = self.probe_capabilities()?;
        if !spec.allow_degraded {
            let unsupported: Vec<&str> = match spec.requested_tier {
                SecurityTier::Strict => [
                    ("namespaces", caps.namespaces),
                    ("cgroups_v2", caps.cgroups_v2),
                    ("seccomp", caps.seccomp),
                    ("landlock", caps.landlock),
                    ("netns_egress_proxy", caps.netns_egress_proxy),
                ]
                .into_iter()
                .filter(|(_, s)| *s == ControlEnforcement::Unsupported)
                .map(|(n, _)| n)
                .collect(),
                SecurityTier::Standard => [
                    ("namespaces", caps.namespaces),
                    ("cgroups_v2", caps.cgroups_v2),
                ]
                .into_iter()
                .filter(|(_, s)| *s == ControlEnforcement::Unsupported)
                .map(|(n, _)| n)
                .collect(),
                SecurityTier::Degraded => Vec::new(),
            };
            if !unsupported.is_empty() {
                return Err(QuartzError::new(
                    ErrorClass::SecurityProfileUnsatisfied,
                    format!(
                        "requested tier {:?} unsupported; missing kernel controls: {}",
                        spec.requested_tier,
                        unsupported.join(", ")
                    ),
                ));
            }
        }

        let mut domains = self.domains.lock().unwrap();
        if domains.contains_key(&id) {
            return Err(QuartzError::new(
                ErrorClass::ObjectConflict,
                format!("domain {id} already exists"),
            ));
        }

        let cg_dir = self.domain_cgroup_dir(id);
        if self.cgroup_root.exists()
            && let Err(e) = std::fs::create_dir_all(&cg_dir)
            && !spec.allow_degraded
        {
            return Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                format!(
                    "failed to provision domain cgroup at {}: {e}",
                    cg_dir.display()
                ),
            ));
        }

        let runtime_dir = {
            let dir = PathBuf::from(format!("/run/quartz/domains/{id}"));
            if std::fs::create_dir_all(&dir).is_ok() {
                Some(dir)
            } else {
                None
            }
        };

        domains.insert(
            id,
            LinuxDomainEntry {
                generation,
                spec: spec.clone(),
                frozen: false,
                children: HashMap::new(),
                runtime_dir,
                last_canary: None,
            },
        );

        Ok(ObservedDomainState {
            domain_id: id,
            generation,
            exists: true,
            running: false,
            frozen: false,
            active_pids: 0,
            effective_controls: caps,
            residuals: Vec::new(),
        })
    }

    fn prepare_domain(&self, id: DomainId) -> QuartzResult<CanaryReport> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;

        let report = run_linux_canary(id, &entry.spec, &self.cgroup_root);
        entry.last_canary = Some(report.clone());
        Ok(report)
    }

    fn start_execution(&self, id: DomainId, exec_spec: &ExecutionSpec) -> QuartzResult<()> {
        self.start_execution_with_rlimit_as(id, exec_spec, None)
    }

    fn inspect_domain(&self, id: DomainId) -> QuartzResult<ObservedDomainState> {
        let caps = self.probe_capabilities()?;
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;

        reap_finished(&mut entry.children);
        let active_pids = entry.children.len() as u32;
        Ok(ObservedDomainState {
            domain_id: id,
            generation: entry.generation,
            exists: true,
            running: active_pids > 0 && !entry.frozen,
            frozen: entry.frozen,
            active_pids,
            effective_controls: caps,
            residuals: Vec::new(),
        })
    }

    fn freeze_domain(&self, id: DomainId) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;
        #[cfg(target_os = "linux")]
        {
            let cg_dir = self.domain_cgroup_dir(id);
            let freeze_path = cg_dir.join("cgroup.freeze");
            // T2 may already have frozen this cgroup even though the unprivileged
            // daemon cannot write cgroup.freeze itself.
            let already_frozen = std::fs::read_to_string(&freeze_path)
                .map(|v| v.trim() == "1")
                .unwrap_or(false);
            let cgroup_frozen = already_frozen
                || (std::fs::write(&freeze_path, "1").is_ok()
                    && std::fs::read_to_string(&freeze_path)
                        .map(|v| v.trim() == "1")
                        .unwrap_or(false));
            if !cgroup_frozen {
                // The cgroup may be owned by T2 and unwritable by the unprivileged
                // daemon. Fall back to stopping the whole managed process subtree and
                // fail closed unless every live task is confirmed stopped.
                let mut roots: Vec<u32> = entry.children.values().map(|c| c.id()).collect();
                if cg_dir.exists() {
                    let procs = std::fs::read_to_string(cg_dir.join("cgroup.procs"))
                        .map_err(|e| {
                            QuartzError::new(
                                ErrorClass::ResourceUnavailable,
                                format!(
                                    "failed to freeze domain {id}: cannot enumerate cgroup.procs: {e}"
                                ),
                            )
                        })?;
                    roots.extend(
                        procs
                            .lines()
                            .filter_map(|line| line.trim().parse::<u32>().ok()),
                    );
                }
                let pids = process_subtree(&roots);
                for &(pid, start) in &pids {
                    match signal_verified(pid, start, libc::SIGSTOP) {
                        Ok(()) => {}
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                            ) => {}
                        Err(err) => {
                            return Err(QuartzError::new(
                                ErrorClass::ResourceUnavailable,
                                format!(
                                    "failed to freeze domain {id}: cgroup.freeze unavailable and SIGSTOP pid {pid} failed: {err}"
                                ),
                            ));
                        }
                    }
                }
                for _ in 0..40 {
                    if pids.iter().all(|(pid, _)| proc_stopped_or_gone(*pid)) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if !pids.iter().all(|(pid, _)| proc_stopped_or_gone(*pid)) {
                    return Err(QuartzError::new(
                        ErrorClass::ResourceUnavailable,
                        format!(
                            "failed to freeze domain {id}: processes did not enter stopped state"
                        ),
                    ));
                }
            }
        }
        entry.frozen = true;
        Ok(())
    }

    fn resume_domain(&self, id: DomainId) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;
        #[cfg(target_os = "linux")]
        {
            let cg_dir = self.domain_cgroup_dir(id);
            let freeze_path = cg_dir.join("cgroup.freeze");
            // T2 owns the cgroup in production: it may already have thawed the
            // cgroup even though the daemon cannot write cgroup.freeze itself.
            let freeze_read = std::fs::read_to_string(&freeze_path);
            let already_unfrozen = freeze_read
                .as_deref()
                .map(|v| v.trim() == "0")
                .unwrap_or(false);
            let cgroup_unfrozen = already_unfrozen
                || (std::fs::write(&freeze_path, "0").is_ok()
                    && std::fs::read_to_string(&freeze_path)
                        .map(|v| v.trim() == "0")
                        .unwrap_or(false));
            if !cgroup_unfrozen {
                let mut roots: Vec<u32> = entry.children.values().map(|c| c.id()).collect();
                if cg_dir.exists() {
                    let procs = std::fs::read_to_string(cg_dir.join("cgroup.procs"))
                        .map_err(|e| {
                            QuartzError::new(
                                ErrorClass::ResourceUnavailable,
                                format!(
                                    "failed to resume domain {id}: cannot enumerate cgroup.procs: {e}"
                                ),
                            )
                        })?;
                    roots.extend(
                        procs
                            .lines()
                            .filter_map(|line| line.trim().parse::<u32>().ok()),
                    );
                }
                let pids = process_subtree(&roots);
                for &(pid, start) in &pids {
                    match signal_verified(pid, start, libc::SIGCONT) {
                        Ok(()) => {}
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                            ) => {}
                        Err(err) => {
                            return Err(QuartzError::new(
                                ErrorClass::ResourceUnavailable,
                                format!(
                                    "failed to resume domain {id}: cgroup.freeze unavailable and SIGCONT pid {pid} failed: {err}"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        entry.frozen = false;
        Ok(())
    }

    fn terminate_execution(&self, id: DomainId, execution: ExecutionId) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;
        if let Some(mut child) = entry.children.remove(&execution) {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }

    fn destroy_domain(&self, id: DomainId) -> QuartzResult<Vec<String>> {
        let mut domains = self.domains.lock().unwrap();
        let mut entry = domains.remove(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;
        for (_, mut child) in entry.children.drain() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let mut residuals = Vec::new();
        if let Some(dir) = entry.runtime_dir
            && dir.exists()
            && std::fs::remove_dir_all(&dir).is_err()
        {
            residuals.push(dir.display().to_string());
        }
        let cg_dir = self.domain_cgroup_dir(id);
        if cg_dir.exists() {
            let kill_path = cg_dir.join("cgroup.kill");
            if kill_path.exists()
                && let Err(e) = std::fs::write(&kill_path, "1")
            {
                residuals.push(format!("{}: cgroup.kill failed: {e}", cg_dir.display()));
            }
            let mut removed = false;
            for _ in 0..20 {
                match std::fs::remove_dir(&cg_dir) {
                    Ok(()) => {
                        removed = true;
                        break;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            if !removed && cg_dir.exists() {
                residuals.push(cg_dir.display().to_string());
            }
        }
        Ok(residuals)
    }

    fn collect_metrics(&self, id: DomainId) -> QuartzResult<ResourceMetrics> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;
        reap_finished(&mut entry.children);

        let mut memory_current_bytes = 0u64;
        let mut cpu_usage_us = 0u64;
        let mut pids_current = entry.children.len() as u32;
        #[cfg(target_os = "linux")]
        {
            let cg_base = self.domain_cgroup_dir(id);
            if let Ok(mem_s) = std::fs::read_to_string(cg_base.join("memory.current"))
                && let Ok(v) = mem_s.trim().parse::<u64>()
            {
                memory_current_bytes = v;
            } else {
                for child in entry.children.values() {
                    if let Ok(statm) =
                        std::fs::read_to_string(format!("/proc/{}/statm", child.id()))
                        && let Some(rss_pages) = statm.split_whitespace().nth(1)
                        && let Ok(pages) = rss_pages.parse::<u64>()
                    {
                        memory_current_bytes =
                            memory_current_bytes.saturating_add(pages.saturating_mul(4096));
                    }
                }
            }
            if let Ok(cpu_s) = std::fs::read_to_string(cg_base.join("cpu.stat")) {
                for line in cpu_s.lines() {
                    if let Some(rest) = line.strip_prefix("usage_usec ")
                        && let Ok(us) = rest.trim().parse::<u64>()
                    {
                        cpu_usage_us = us;
                    }
                }
            }
            if let Ok(pids_s) = std::fs::read_to_string(cg_base.join("pids.current"))
                && let Ok(p) = pids_s.trim().parse::<u32>()
            {
                pids_current = p;
            }
        }

        Ok(ResourceMetrics {
            domain_id: id,
            sampled_at: Utc::now(),
            cpu_usage_us,
            memory_current_bytes,
            pids_current,
        })
    }
}

fn reap_finished(children: &mut HashMap<ExecutionId, Child>) {
    children.retain(|_, child| matches!(child.try_wait(), Ok(None)));
}

#[cfg(target_os = "linux")]
fn process_subtree(roots: &[u32]) -> Vec<(u32, u64)> {
    use std::collections::{HashMap, HashSet, VecDeque};
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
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
            let Some((ppid, _)) = parse_proc_stat_line(&stat) else {
                continue;
            };
            children.entry(ppid).or_default().push(pid);
        }
    }
    let mut seen: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    for &root in roots {
        if seen.insert(root) {
            queue.push_back(root);
        }
    }
    let mut out = Vec::new();
    while let Some(pid) = queue.pop_front() {
        // Capture identity now so a later signal cannot hit a reused PID.
        let start = read_starttime(pid).unwrap_or(0);
        out.push((pid, start));
        if let Some(kids) = children.get(&pid) {
            for &kid in kids {
                if seen.insert(kid) {
                    queue.push_back(kid);
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn read_starttime(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_line(&stat).map(|(_, start)| start)
}

/// Signal a process only if it still has the identity observed during
/// enumeration. A pidfd closes the PID-reuse race between check and signal.
#[cfg(target_os = "linux")]
fn signal_verified(pid: u32, expected_start: u64, sig: libc::c_int) -> std::io::Result<()> {
    if pid <= 1 || pid == std::process::id() || expected_start == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "protected process identity",
        ));
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0u32) };
    if pidfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = pidfd as libc::c_int;
    let result = match read_starttime(pid) {
        Some(actual) if actual == expected_start => {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "process identity changed before signal (PID reuse)",
        )),
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(fd) };
    result
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_line(stat: &str) -> Option<(u32, u64)> {
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let start = fields.get(19)?.parse::<u64>().ok()?;
    Some((ppid, start))
}

#[cfg(target_os = "linux")]
fn proc_stopped_or_gone(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return true;
    };
    let Some(rparen) = stat.rfind(')') else {
        return true;
    };
    match stat[rparen + 1..].split_whitespace().next() {
        Some("T") | Some("t") | Some("Z") | Some("X") | Some("x") | None => true,
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quartz_backend::NetworkMode;
    use quartz_resource::ResourceBudget;
    use quartz_types::{PrincipalId, SecurityTier};

    #[test]
    fn feature_discovery_cannot_attest_domain_enforcement() {
        let backend = LinuxDomainBackend::new();
        let capabilities = backend.probe_capabilities().unwrap();
        assert!(
            capabilities
                .as_control_list()
                .iter()
                .all(|(_, value)| *value != ControlEnforcement::Enforced)
        );
        assert!(!capabilities.supports_freeze);
        assert!(backend.prepare_domain(DomainId::new()).is_err());
    }

    #[test]
    fn domain_lifecycle_create_prepare_inspect_destroy() {
        let backend = LinuxDomainBackend::new();
        let id = DomainId::new();
        let spec = DomainSpec {
            owner: PrincipalId::new(),
            label: "base-test".into(),
            requested_tier: SecurityTier::Degraded,
            allow_degraded: true,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::DefaultDeny,
            writable_workspaces: Vec::new(),
        };
        let state = backend
            .create_domain(id, &spec, ObjectGeneration::INITIAL)
            .unwrap();
        assert!(state.exists);
        assert!(!state.running);

        let canary = backend.prepare_domain(id).unwrap();
        assert!(!canary.passed);
        let execution = ExecutionSpec {
            execution_id: ExecutionId::new(),
            command: "unattested-workload".into(),
            args: Vec::new(),
        };
        assert_eq!(
            backend.start_execution(id, &execution).unwrap_err().class,
            ErrorClass::SecurityProfileUnsatisfied
        );

        let inspected = backend.inspect_domain(id).unwrap();
        assert_eq!(inspected.domain_id, id);

        let residuals = backend.destroy_domain(id).unwrap();
        assert!(residuals.is_empty());
        assert!(backend.inspect_domain(id).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_canary_and_isolated_execution_lifecycle() {
        let backend = LinuxDomainBackend::new();
        let id = DomainId::new();
        let spec = DomainSpec {
            owner: PrincipalId::new(),
            label: "linux-isolated-test".into(),
            requested_tier: SecurityTier::Standard,
            allow_degraded: true,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::EgressProxyAllowList(Vec::new()),
            writable_workspaces: Vec::new(),
        };
        backend
            .create_domain(id, &spec, ObjectGeneration::INITIAL)
            .unwrap();
        let canary = backend.prepare_domain(id).unwrap();
        assert!(
            canary.privilege_escalation_denied,
            "canary details: {}",
            canary.details
        );
        assert!(
            canary.readonly_mount_write_denied,
            "canary details: {}",
            canary.details
        );
        assert!(
            canary.host_path_denied,
            "canary details: {}",
            canary.details
        );
        assert!(canary.passed, "canary details: {}", canary.details);
        if canary.passed {
            let exec_id = ExecutionId::new();
            let exec_spec = ExecutionSpec {
                execution_id: exec_id,
                command: "/bin/sleep".into(),
                args: vec!["5".into()],
            };
            backend.start_execution(id, &exec_spec).unwrap();
            let obs = backend.inspect_domain(id).unwrap();
            assert!(obs.running);
            assert_eq!(obs.active_pids, 1);

            backend.freeze_domain(id).unwrap();
            assert!(backend.inspect_domain(id).unwrap().frozen);
            backend.resume_domain(id).unwrap();
            assert!(!backend.inspect_domain(id).unwrap().frozen);

            let metrics = backend.collect_metrics(id).unwrap();
            assert!(metrics.pids_current >= 1);

            backend.terminate_execution(id, exec_id).unwrap();
            assert_eq!(backend.inspect_domain(id).unwrap().active_pids, 0);
        }
        let _ = backend.destroy_domain(id).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_degraded_domain_fails_closed_when_cgroup_missing() {
        let backend = LinuxDomainBackend::new();
        let id = DomainId::new();
        let spec = DomainSpec {
            owner: PrincipalId::new(),
            label: "strict-cgroup-test".into(),
            requested_tier: SecurityTier::Standard,
            allow_degraded: false,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::EgressProxyAllowList(Vec::new()),
            writable_workspaces: Vec::new(),
        };
        let created = backend.create_domain(id, &spec, ObjectGeneration::INITIAL);
        if let Err(err) = created {
            // An existing but unwritable cgroup root is also a fail-closed
            // outcome for a non-degraded Domain.
            assert_eq!(err.class, ErrorClass::SecurityProfileUnsatisfied);
            return;
        }
        let canary = backend.prepare_domain(id).unwrap();
        let cgroup_procs = backend.domain_cgroup_dir(id).join("cgroup.procs");
        if !cgroup_procs.exists() {
            assert!(
                !canary.passed,
                "canary must fail closed without cgroup when allow_degraded=false"
            );
            let err = backend
                .start_execution(
                    id,
                    &ExecutionSpec {
                        execution_id: ExecutionId::new(),
                        command: "/bin/true".into(),
                        args: Vec::new(),
                    },
                )
                .unwrap_err();
            assert_eq!(err.class, ErrorClass::SecurityProfileUnsatisfied);
        }
        let _ = backend.destroy_domain(id).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_cgroup_and_resource_enforcement_acceptance() {
        // Provision a delegated user cgroup v2 subtree if available (or QUARTZ_CGROUP_ROOT).
        let delegated_root = if let Some(env_root) = std::env::var_os("QUARTZ_CGROUP_ROOT") {
            let p = PathBuf::from(env_root);
            if p.exists() { Some((p, false)) } else { None }
        } else {
            std::fs::read_to_string("/proc/self/cgroup")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .next()
                        .and_then(|l| l.split(':').nth(2))
                        .map(str::to_owned)
                })
                .and_then(|rel| {
                    let rel_path = std::path::Path::new(rel.trim_start_matches('/'));
                    let parent = rel_path.parent()?;
                    let slice = PathBuf::from("/sys/fs/cgroup")
                        .join(parent)
                        .join(format!("quartz-test-{}.slice", std::process::id()));
                    std::fs::create_dir_all(&slice).ok()?;
                    let _ =
                        std::fs::write(slice.join("cgroup.subtree_control"), "+cpu +memory +pids");
                    Some((slice, true))
                })
        };

        let Some((cg_root, cleanup_root)) = delegated_root else {
            if std::env::var_os("CI").is_some() || std::env::var_os("QUARTZ_CGROUP_ROOT").is_some()
            {
                panic!("strict cgroup acceptance test requires a delegated cgroup v2 root in CI");
            }
            return;
        };

        let backend = LinuxDomainBackend::with_cgroup_root(cg_root.clone());
        let id = DomainId::new();
        let spec = DomainSpec {
            owner: PrincipalId::new(),
            label: "strict-cgroup-acceptance".into(),
            requested_tier: SecurityTier::Standard,
            allow_degraded: false,
            budget: ResourceBudget {
                cpu_millicores: 250,
                memory_bytes: 64 * 1024 * 1024,
                ..ResourceBudget::default()
            },
            network_mode: NetworkMode::DefaultDeny,
            writable_workspaces: Vec::new(),
        };
        backend
            .create_domain(id, &spec, ObjectGeneration::INITIAL)
            .unwrap();

        // Strict canary must pass and verify grandchild cgroup membership from the host.
        let canary = backend.prepare_domain(id).unwrap();
        assert!(canary.passed, "strict canary failed: {}", canary.details);
        assert!(
            canary.details.contains("host_gc_cgroup=ok"),
            "missing host grandchild cgroup check: {}",
            canary.details
        );

        let cg_dir = cg_root.join(format!("domain-{id}"));
        let freeze_path = cg_dir.join("cgroup.freeze");
        if freeze_path.exists() {
            // Recovery canary must be able to attest a Domain whose cgroup is T2-frozen
            // while ensuring no compromised task remains populated in that cgroup.
            std::fs::write(&freeze_path, "1").unwrap();
            let frozen_canary = backend.prepare_domain(id).unwrap();
            assert!(
                frozen_canary.passed,
                "frozen empty-cgroup canary must pass: {}",
                frozen_canary.details
            );
            assert!(
                frozen_canary.details.contains("frozen_empty_verified"),
                "missing frozen cgroup attestation: {}",
                frozen_canary.details
            );
            std::fs::write(&freeze_path, "0").unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cpu.max"))
                .unwrap()
                .trim(),
            "25000 100000"
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("memory.max"))
                .unwrap()
                .trim(),
            (64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("pids.max"))
                .unwrap()
                .trim(),
            ResourceBudget::default().max_pids.to_string()
        );

        // Start a real workload and verify the grandchild PID is in domain-{id}/cgroup.procs.
        let exec_id = ExecutionId::new();
        backend
            .start_execution(
                id,
                &ExecutionSpec {
                    execution_id: exec_id,
                    command: "/bin/sh".into(),
                    args: vec!["-c".into(), "sleep 2".into()],
                },
            )
            .unwrap();

        if freeze_path.exists() {
            std::fs::write(&freeze_path, "1").unwrap();
            let populated_canary = backend.prepare_domain(id).unwrap();
            assert!(
                !populated_canary.passed,
                "frozen cgroup with live tasks must fail recovery canary"
            );
            assert!(
                populated_canary
                    .details
                    .contains("frozen domain cgroup still populated"),
                "unexpected populated-cgroup canary details: {}",
                populated_canary.details
            );
            std::fs::write(&freeze_path, "0").unwrap();
            let healthy_again = backend.prepare_domain(id).unwrap();
            assert!(healthy_again.passed, "{}", healthy_again.details);
        }
        let reaper_pid = {
            let domains = backend.domains.lock().unwrap();
            domains
                .get(&id)
                .unwrap()
                .children
                .get(&exec_id)
                .unwrap()
                .id()
        };
        let children =
            std::fs::read_to_string(format!("/proc/{reaper_pid}/task/{reaper_pid}/children"))
                .unwrap();
        let gc_pid = children
            .split_whitespace()
            .next()
            .expect("grandchild workload pid");
        let gc_cg = std::fs::read_to_string(format!("/proc/{gc_pid}/cgroup")).unwrap();
        assert!(
            gc_cg.contains(&format!("domain-{id}")),
            "workload PID {gc_pid} not in domain-{id}: {gc_cg}"
        );
        let metrics = backend.collect_metrics(id).unwrap();
        assert!(metrics.pids_current >= 1);

        backend.terminate_execution(id, exec_id).unwrap();
        assert_eq!(backend.inspect_domain(id).unwrap().active_pids, 0);

        // Enforce CPU quota (25% of 1 core = 25000/100000): burn CPU briefly and verify kernel throttling.
        let cpu_exec = ExecutionId::new();
        backend
            .start_execution(
                id,
                &ExecutionSpec {
                    execution_id: cpu_exec,
                    command: "/bin/sh".into(),
                    args: vec![
                        "-c".into(),
                        "i=0; while [ $i -lt 80000 ]; do i=$((i+1)); done".into(),
                    ],
                },
            )
            .unwrap();
        let cpu_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while backend.inspect_domain(id).unwrap().active_pids > 0
            && std::time::Instant::now() < cpu_deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = backend.terminate_execution(id, cpu_exec);
        let cpu_stat = std::fs::read_to_string(cg_dir.join("cpu.stat")).unwrap_or_default();
        let nr_throttled: u64 = cpu_stat
            .lines()
            .find_map(|l| l.strip_prefix("nr_throttled "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        assert!(
            nr_throttled > 0,
            "expected cpu.max throttling in cpu.stat, got:\n{cpu_stat}"
        );

        // Enforce cgroup memory.max (64 MiB) independently of RLIMIT_AS:
        // raise RLIMIT_AS to 512 MiB so mmap succeeds, then touch pages up to 96 MiB
        // to trigger a new kernel cgroup OOM kill. This is a strict acceptance test,
        // so missing its workload runtime must fail rather than silently skip coverage.
        let python = std::path::Path::new("/usr/bin/python3");
        assert!(
            python.exists(),
            "strict cgroup memory acceptance test requires /usr/bin/python3"
        );

        let mem_events_before = std::fs::read_to_string(cg_dir.join("memory.events"))
            .expect("read memory.events before memory enforcement test");
        let read_oom_kill = |events: &str| -> u64 {
            events
                .lines()
                .find_map(|line| line.strip_prefix("oom_kill "))
                .and_then(|value| value.trim().parse::<u64>().ok())
                .expect("memory.events must contain a valid oom_kill counter")
        };
        let oom_kill_before = read_oom_kill(&mem_events_before);

        let mem_exec = ExecutionId::new();
        backend
            .start_execution_with_rlimit_as(
                id,
                &ExecutionSpec {
                    execution_id: mem_exec,
                    command: python.to_string_lossy().into_owned(),
                    args: vec![
                        "-c".into(),
                        "import mmap; m = mmap.mmap(-1, 96 * 1024 * 1024)\nfor i in range(0, 96 * 1024 * 1024, 4096): m[i] = 1".into(),
                    ],
                },
                Some(512 * 1024 * 1024),
            )
            .unwrap();
        let exit_status = {
            let mut domains = backend.domains.lock().unwrap();
            let child = domains
                .get_mut(&id)
                .unwrap()
                .children
                .get_mut(&mem_exec)
                .unwrap();
            child.wait().unwrap()
        };
        assert!(
            !exit_status.success(),
            "expected 96 MiB resident allocation to be OOM-killed under 64 MiB memory.max"
        );

        let mem_events_after = std::fs::read_to_string(cg_dir.join("memory.events"))
            .expect("read memory.events after memory enforcement test");
        let oom_kill_after = read_oom_kill(&mem_events_after);
        assert!(
            oom_kill_after > oom_kill_before,
            "expected this workload to increment cgroup memory.events oom_kill; before={oom_kill_before}, after={oom_kill_after}, events:\\n{mem_events_after}"
        );
        let _ = backend.terminate_execution(id, mem_exec);

        // Enforce pids.max=2 on a running domain workload trying to spawn extra processes.
        let fork_exec = ExecutionId::new();
        backend
            .start_execution(
                id,
                &ExecutionSpec {
                    execution_id: fork_exec,
                    command: "/bin/sh".into(),
                    args: vec![
                        "-c".into(),
                        "sleep 0.15; sleep 0.2 & sleep 0.2 & sleep 0.2 & wait".into(),
                    ],
                },
            )
            .unwrap();
        std::fs::write(cg_dir.join("pids.max"), "2").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(450));
        backend.terminate_execution(id, fork_exec).unwrap();
        let pids_events = std::fs::read_to_string(cg_dir.join("pids.events")).unwrap_or_default();
        assert!(
            pids_events.contains("max ") && !pids_events.contains("max 0"),
            "expected pids.max enforcement in pids.events, got: {pids_events}"
        );

        let residuals = backend.destroy_domain(id).unwrap();
        assert!(residuals.is_empty(), "residuals: {residuals:?}");
        assert!(!cg_dir.exists(), "cgroup dir should be cleaned up");
        if cleanup_root {
            let _ = std::fs::remove_dir(&cg_root);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn frozen_cgroup_empty_requires_procs_and_events_unpopulated() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-frozen-empty-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.procs"), "").unwrap();
        std::fs::write(dir.join("cgroup.events"), "populated 0\n").unwrap();
        verify_frozen_cgroup_empty(&dir).expect("empty unpopulated cgroup must pass");

        std::fs::write(dir.join("cgroup.events"), "populated 1\n").unwrap();
        let err = verify_frozen_cgroup_empty(&dir).unwrap_err();
        assert!(
            err.contains("populated=1"),
            "events populated=1 must fail closed: {err}"
        );

        std::fs::write(dir.join("cgroup.events"), "populated 0\n").unwrap();
        std::fs::write(dir.join("cgroup.procs"), "1234\n").unwrap();
        let err = verify_frozen_cgroup_empty(&dir).unwrap_err();
        assert!(
            err.contains("still populated"),
            "non-empty cgroup.procs must fail closed: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_denies_identity_changes_even_for_a_noop_setuid() {
        // The filter is irreversible, so exercise it in a forked child only.
        // SAFETY: the child performs only async-signal-safe syscalls and _exit.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let allowed = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                && unsafe { apply_seccomp_filter() }.is_ok();
            // setuid(getuid()) is a no-op that always succeeds without the filter.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe { libc::syscall(libc::SYS_setuid, libc::getuid()) };
            let denied = rc == -1;
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(if allowed && denied { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: pid is our child and status is a valid out pointer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "seccomp must deny setuid even when it would be a no-op"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configure_domain_cgroup_skips_missing_cpu_max() {
        let root = {
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            std::env::temp_dir().join(format!("quartz-cgroup-cpu-optional-{}", std::process::id()))
        };
        let _ = std::fs::remove_dir_all(&root);
        let id = DomainId::new();
        let cg = root.join(format!("domain-{id}"));
        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("cgroup.procs"), "").unwrap();
        let configured = configure_domain_cgroup(&root, id, 1000, 0, 64, false);
        assert!(
            configured.is_ok(),
            "missing cpu.max must not fail domain setup: {configured:?}"
        );
        assert!(!cg.join("cpu.max").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_children_scan_finds_direct_child() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let pid = std::process::id();
        let child_pid = child.id();
        let scanned = proc_children_by_scan(pid).unwrap();
        assert!(
            scanned.contains(&child_pid),
            "scan must find direct child {child_pid}, got {scanned:?}"
        );
        let via_api = proc_children_of(pid).unwrap();
        assert!(
            via_api.contains(&child_pid),
            "proc_children_of must find child {child_pid}, got {via_api:?}"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}
