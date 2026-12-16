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
use quartz_backend::{
    BackendCapabilities, CanaryReport, DomainBackend, DomainSpec, ExecutionSpec,
    ObservedDomainState,
};
#[cfg(target_os = "linux")]
use quartz_backend::NetworkMode;
use quartz_resource::ResourceMetrics;
use quartz_types::{
    ControlEnforcement, DomainId, ErrorClass, ExecutionId, QuartzError, QuartzResult,
    ObjectGeneration,
};
#[cfg(target_os = "linux")]
use quartz_types::SecurityTier;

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
            let rlimit_as_bytes = rlimit_as_override.unwrap_or(memory_bytes);
            let cpu_millicores = entry.spec.budget.cpu_millicores;
            let isolate_netns = matches!(entry.spec.network_mode, NetworkMode::DefaultDeny);

            let writable_slice: Vec<&std::path::Path> = entry
                .runtime_dir
                .as_deref()
                .into_iter()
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
                entry.spec.allow_degraded,
            )?;

            let mut cmd = Command::new(&exec_spec.command);
            cmd.args(&exec_spec.args)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("QUARTZ_DOMAIN_ID", id.to_string());
            if let Some(dir) = &entry.runtime_dir {
                cmd.current_dir(dir);
            }
            unsafe {
                cmd.pre_exec(move || {
                    apply_child_isolation(
                        rlimit_as_bytes,
                        cpu_millicores,
                        isolate_netns,
                        &writable_paths,
                        cgroup_procs_cstr.as_deref(),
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

        let netns_egress_proxy = if Path::new("/proc/self/ns/net").exists() {
            ControlEnforcement::Degraded
        } else {
            ControlEnforcement::Unsupported
        };

        let pidfd_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) };
        let pidfd = if pidfd_fd >= 0 {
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
unsafe fn write_proc_bytes(path: &[u8], data: &[u8]) -> std::io::Result<()> {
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
        let rc = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        written += rc as usize;
    }
    if unsafe { libc::close(fd) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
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
unsafe fn apply_landlock(writable_paths: &[std::ffi::CString]) -> std::io::Result<()> {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    const LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_ADD_RULE: libc::c_long = 445;
    const LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 8;

    let ro_access = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    let rw_access = ro_access
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_DIR;

    let attr = LandlockRulesetAttr {
        handled_access_fs: rw_access,
    };
    unsafe {
        let fd = libc::syscall(
            LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0usize,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let add_cpath = |cpath: *const libc::c_char, access: u64, required: bool| -> std::io::Result<()> {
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

        let ro_dirs: [&[u8]; 7] = [
            b"/usr\0",
            b"/lib\0",
            b"/lib64\0",
            b"/bin\0",
            b"/sbin\0",
            b"/etc\0",
            b"/proc\0",
        ];
        for ro_dir in ro_dirs {
            if let Err(e) = add_cpath(ro_dir.as_ptr() as *const libc::c_char, ro_access, false) {
                libc::close(fd as libc::c_int);
                return Err(e);
            }
        }
        let dev_rws: [&[u8]; 3] = [b"/dev/null\0", b"/dev/zero\0", b"/dev/urandom\0"];
        for dev_rw in dev_rws {
            if let Err(e) = add_cpath(
                dev_rw.as_ptr() as *const libc::c_char,
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
                false,
            ) {
                libc::close(fd as libc::c_int);
                return Err(e);
            }
        }
        if let Err(e) = add_cpath(b"/tmp\0".as_ptr() as *const libc::c_char, rw_access, false) {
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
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
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const DENY_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
        SockFilter { code, jt: 0, jf: 0, k }
    }
    const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    const DENIED_SYSCALLS: [u32; 19] = [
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
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_kexec_file_load as u32,
        libc::SYS_bpf as u32,
        libc::SYS_userfaultfd as u32,
    ];

    let mut filter = [bpf_stmt(0, 0); 4 + DENIED_SYSCALLS.len() + 2];
    filter[0] = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4);
    filter[1] = bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    filter[2] = bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    filter[3] = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0);

    let deny_idx = (4 + DENIED_SYSCALLS.len() + 1) as u8;
    for (i, &nr) in DENIED_SYSCALLS.iter().enumerate() {
        let cur = (4 + i) as u8;
        let jt = deny_idx - cur - 1;
        filter[4 + i] = bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jt, 0);
    }
    filter[4 + DENIED_SYSCALLS.len()] = bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filter[4 + DENIED_SYSCALLS.len() + 1] = bpf_stmt(BPF_RET | BPF_K, DENY_EPERM);

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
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

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
unsafe fn apply_seccomp_filter() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "seccomp-bpf filter only implemented for x86_64",
    ))
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
unsafe fn apply_child_isolation(
    memory_bytes: u64,
    cpu_millicores: u32,
    isolate_netns: bool,
    writable_paths: &[std::ffi::CString],
    cgroup_procs_path: Option<&std::ffi::CStr>,
) -> std::io::Result<()> {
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

        let mut ns_flags = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWPID;
        if isolate_netns {
            ns_flags |= libc::CLONE_NEWNET;
        }
        if libc::unshare(ns_flags) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        write_proc_bytes(b"/proc/self/setgroups\0", b"deny")?;
        let target_uid = if orig_uid == 0 { 65534 } else { orig_uid };
        let target_gid = if orig_gid == 0 { 65534 } else { orig_gid };
        let mut uid_buf = [0u8; 64];
        let uid_map = format_id_map(target_uid, &mut uid_buf);
        write_proc_bytes(b"/proc/self/uid_map\0", uid_map)?;
        let mut gid_buf = [0u8; 64];
        let gid_map = format_id_map(target_gid, &mut gid_buf);
        write_proc_bytes(b"/proc/self/gid_map\0", gid_map)?;

        if libc::mount(
            std::ptr::null(),
            b"/\0".as_ptr() as *const libc::c_char,
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        apply_landlock(writable_paths)?;
        apply_seccomp_filter()?;

        if orig_uid == 0 {
            if libc::setgid(65534) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(65534) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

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
fn configure_domain_cgroup(
    cgroup_root: &std::path::Path,
    id: DomainId,
    cpu_millicores: u32,
    memory_bytes: u64,
    allow_degraded: bool,
) -> QuartzResult<Option<std::ffi::CString>> {
    let cgroup_dir = cgroup_root.join(format!("domain-{id}"));
    let cgroup_procs = cgroup_dir.join("cgroup.procs");
    if cgroup_procs.exists() {
        if cpu_millicores > 0 {
            let cpu_max_path = cgroup_dir.join("cpu.max");
            let quota_us = (cpu_millicores as u64) * 100;
            std::fs::write(&cpu_max_path, format!("{quota_us} 100000")).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to set cgroup cpu.max at {}: {e}", cpu_max_path.display()),
                )
            })?;
        }
        if memory_bytes > 0 {
            let mem_max_path = cgroup_dir.join("memory.max");
            std::fs::write(&mem_max_path, memory_bytes.to_string()).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to set cgroup memory.max at {}: {e}", mem_max_path.display()),
                )
            })?;
            let swap_max_path = cgroup_dir.join("memory.swap.max");
            if swap_max_path.exists() {
                std::fs::write(&swap_max_path, "0").map_err(|e| {
                    QuartzError::new(
                        ErrorClass::ResourceUnavailable,
                        format!(
                            "failed to disable cgroup swap at {}: {e}",
                            swap_max_path.display()
                        ),
                    )
                })?;
                let configured_swap = std::fs::read_to_string(&swap_max_path).map_err(|e| {
                    QuartzError::new(
                        ErrorClass::ResourceUnavailable,
                        format!(
                            "failed to verify cgroup swap limit at {}: {e}",
                            swap_max_path.display()
                        ),
                    )
                })?;
                if configured_swap.trim() != "0" {
                    return Err(QuartzError::new(
                        ErrorClass::SecurityProfileUnsatisfied,
                        format!(
                            "cgroup swap limit was not applied at {}: expected 0, got {:?}",
                            swap_max_path.display(),
                            configured_swap.trim()
                        ),
                    ));
                }
            }
        }
        let pids_max_path = cgroup_dir.join("pids.max");
        if pids_max_path.exists() {
            std::fs::write(&pids_max_path, "128").map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to set cgroup pids.max at {}: {e}", pids_max_path.display()),
                )
            })?;
        }
        let cstr = std::ffi::CString::new(cgroup_procs.to_string_lossy().as_bytes()).map_err(|e| {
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
    let children_path = format!("/proc/{child_pid}/task/{child_pid}/children");
    match std::fs::read_to_string(&children_path) {
        Ok(children) => {
            if let Some(gc_pid) = children.split_whitespace().next() {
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
fn run_linux_canary(id: DomainId, spec: &DomainSpec, cgroup_root: &std::path::Path) -> CanaryReport {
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
    let isolate_netns = matches!(spec.network_mode, NetworkMode::DefaultDeny);
    let writable_paths: Vec<std::ffi::CString> = Vec::new();
    let cgroup_procs_cstr = match configure_domain_cgroup(
        cgroup_root,
        id,
        cpu_millicores,
        memory_bytes,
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
    };
    let expected_cgroup_suffix = cgroup_procs_cstr.as_ref().map(|_| format!("domain-{id}"));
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
    unsafe {
        cmd.pre_exec(move || {
            apply_child_isolation(
                memory_bytes,
                cpu_millicores,
                isolate_netns,
                &writable_paths,
                cgroup_procs_for_exec.as_deref(),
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
    let mut reader = stdout_pipe.map(BufReader::new);
    if let Some(ref mut r) = reader {
        let _ = r.read_line(&mut ready_line);
    }

    let (host_ok, host_notes) = if ready_line.trim() == "READY" {
        verify_host_side_isolation(
            child_pid,
            isolate_netns,
            expected_cgroup_suffix.as_deref(),
        )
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
    let exit_ok = child.wait().is_ok_and(|s| s.success());
    let probe_not_written_on_host = !write_probe.exists();
    let _ = std::fs::remove_dir_all(&sentinel_dir);

    let privilege_escalation_denied = rest_stdout.contains("PRIV=1") && host_ok;
    let pidns_ok = rest_stdout.contains("PIDNS=1");
    let res_ok = rest_stdout.contains("RES=1");
    let readonly_mount_write_denied = rest_stdout.contains("RO=1") && probe_not_written_on_host;
    let host_path_denied = rest_stdout.contains("HOST=1");
    let network_loopback_denied = rest_stdout.contains("NET=1");
    let passed = exit_ok
        && host_ok
        && pidns_ok
        && res_ok
        && privilege_escalation_denied
        && readonly_mount_write_denied
        && host_path_denied
        && (network_loopback_denied || !isolate_netns);

    let details = format!(
        "{}; host=[{}]; probe_absent={}; exit_ok={}",
        rest_stdout.trim().replace('\n', "; "),
        host_notes,
        probe_not_written_on_host,
        exit_ok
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
fn run_linux_canary(id: DomainId, spec: &DomainSpec, _cgroup_root: &std::path::Path) -> CanaryReport {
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
                format!("failed to provision domain cgroup at {}: {e}", cg_dir.display()),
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
            let freeze_path = self.domain_cgroup_dir(id).join("cgroup.freeze");
            if std::fs::write(&freeze_path, "1").is_err() {
                for child in entry.children.values() {
                    let _ = Command::new("kill")
                        .args(["-STOP", &child.id().to_string()])
                        .status();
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
            let freeze_path = self.domain_cgroup_dir(id).join("cgroup.freeze");
            if std::fs::write(&freeze_path, "0").is_err() {
                for child in entry.children.values() {
                    let _ = Command::new("kill")
                        .args(["-CONT", &child.id().to_string()])
                        .status();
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
                    if let Ok(statm) = std::fs::read_to_string(format!("/proc/{}/statm", child.id()))
                        && let Some(rss_pages) = statm.split_whitespace().nth(1)
                        && let Ok(pages) = rss_pages.parse::<u64>()
                    {
                        memory_current_bytes = memory_current_bytes.saturating_add(pages.saturating_mul(4096));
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
        assert!(canary.privilege_escalation_denied, "canary details: {}", canary.details);
        assert!(canary.readonly_mount_write_denied, "canary details: {}", canary.details);
        assert!(canary.host_path_denied, "canary details: {}", canary.details);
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
        backend
            .create_domain(id, &spec, ObjectGeneration::INITIAL)
            .unwrap();
        let canary = backend.prepare_domain(id).unwrap();
        let cgroup_procs = backend.domain_cgroup_dir(id).join("cgroup.procs");
        if !cgroup_procs.exists() {
            assert!(!canary.passed, "canary must fail closed without cgroup when allow_degraded=false");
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
                .and_then(|s| s.lines().next().and_then(|l| l.split(':').nth(2)).map(str::to_owned))
                .and_then(|rel| {
                    let rel_path = std::path::Path::new(rel.trim_start_matches('/'));
                    let parent = rel_path.parent()?;
                    let slice = PathBuf::from("/sys/fs/cgroup")
                        .join(parent)
                        .join(format!("quartz-test-{}.slice", std::process::id()));
                    std::fs::create_dir_all(&slice).ok()?;
                    let _ = std::fs::write(slice.join("cgroup.subtree_control"), "+cpu +memory +pids");
                    Some((slice, true))
                })
        };

        let Some((cg_root, cleanup_root)) = delegated_root else {
            if std::env::var_os("CI").is_some() || std::env::var_os("QUARTZ_CGROUP_ROOT").is_some() {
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
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cpu.max")).unwrap().trim(),
            "25000 100000"
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("memory.max")).unwrap().trim(),
            (64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
            "128"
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

        let reaper_pid = {
            let domains = backend.domains.lock().unwrap();
            domains.get(&id).unwrap().children.get(&exec_id).unwrap().id()
        };
        let children = std::fs::read_to_string(format!("/proc/{reaper_pid}/task/{reaper_pid}/children")).unwrap();
        let gc_pid = children.split_whitespace().next().expect("grandchild workload pid");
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

        let mem_events_before =
            std::fs::read_to_string(cg_dir.join("memory.events"))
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

        let mem_events_after =
            std::fs::read_to_string(cg_dir.join("memory.events"))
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
}
