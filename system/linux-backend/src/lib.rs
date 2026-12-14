//! Linux-native DomainBackend adapter (§9.2, INV-09, INV-11, INV-22, INV-23).
//!
//! Probes real Linux kernel features when running on Linux; on non-Linux hosts
//! (e.g. Windows development builds) honestly reports `Unsupported` rather than
//! simulating enforcement. Implements supervised Domain lifecycle, real Linux
//! in-Domain canary attestation, resource limits, process tracking, and `/proc` metrics.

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

#[derive(Debug, Clone)]
pub struct LinuxDomainBackend {
    domains: Arc<Mutex<HashMap<DomainId, LinuxDomainEntry>>>,
}

impl LinuxDomainBackend {
    pub fn new() -> Self {
        Self {
            domains: Arc::new(Mutex::new(HashMap::new())),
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
unsafe fn apply_landlock_best_effort(writable_paths: &[PathBuf]) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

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
            return;
        }
        let add_path = |path: &Path, access: u64| {
            if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
                let pfd = libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                if pfd >= 0 {
                    let rule = LandlockPathBeneathAttr {
                        allowed_access: access,
                        parent_fd: pfd,
                    };
                    let _ = libc::syscall(
                        LANDLOCK_ADD_RULE,
                        fd,
                        LANDLOCK_RULE_PATH_BENEATH as usize,
                        &rule as *const LandlockPathBeneathAttr,
                        0usize,
                    );
                    libc::close(pfd);
                }
            }
        };
        for ro_dir in ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc"] {
            add_path(Path::new(ro_dir), ro_access);
        }
        for dev_rw in ["/dev/null", "/dev/zero", "/dev/urandom"] {
            add_path(
                Path::new(dev_rw),
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            );
        }
        add_path(Path::new("/tmp"), rw_access);
        for wp in writable_paths {
            add_path(wp, rw_access);
        }
        let _ = libc::syscall(LANDLOCK_RESTRICT_SELF, fd, 0usize);
        libc::close(fd as libc::c_int);
    }
}

#[cfg(target_os = "linux")]
unsafe fn apply_child_isolation(
    memory_bytes: u64,
    cpu_millicores: u32,
    isolate_netns: bool,
) -> std::io::Result<()> {
    unsafe {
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
        if isolate_netns && libc::unshare(libc::CLONE_NEWNET) != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                return Err(err);
            }
        }
        apply_landlock_best_effort(&[]);
        if libc::geteuid() == 0 {
            if libc::setgid(65534) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(65534) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_linux_canary(id: DomainId, spec: &DomainSpec) -> CanaryReport {
    use std::os::unix::process::CommandExt;

    if spec.requested_tier == SecurityTier::Degraded {
        return CanaryReport {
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
        };
    }

    let script = concat!(
        "grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status && echo NNP=1 || echo NNP=0; ",
        "(touch /usr/.quartz_canary_probe 2>/dev/null && rm -f /usr/.quartz_canary_probe) && echo RO=0 || echo RO=1; ",
        "test ! -r /etc/shadow && echo SHADOW=1 || echo SHADOW=0; ",
        "awk 'NR>1{c++} END{print (c==0?\"NET=1\":\"NET=0\")}' /proc/net/route 2>/dev/null || echo NET=0"
    );

    let memory_bytes = spec.budget.memory_bytes;
    let cpu_millicores = spec.budget.cpu_millicores;
    let isolate_netns = matches!(spec.network_mode, NetworkMode::DefaultDeny);

    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(script).env_clear().env("PATH", "/usr/bin:/bin");
    unsafe {
        cmd.pre_exec(move || {
            apply_child_isolation(memory_bytes, cpu_millicores, isolate_netns)
        });
    }

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let privilege_escalation_denied = stdout.contains("NNP=1");
            let readonly_mount_write_denied = stdout.contains("RO=1");
            let host_path_denied = stdout.contains("SHADOW=1");
            let network_loopback_denied = stdout.contains("NET=1");
            let passed = privilege_escalation_denied
                && readonly_mount_write_denied
                && host_path_denied
                && (network_loopback_denied || !isolate_netns);
            CanaryReport {
                canary_version: "v0.1-linux-base".into(),
                domain_id: id,
                host_path_denied,
                network_loopback_denied,
                privilege_escalation_denied,
                readonly_mount_write_denied,
                passed,
                details: stdout.trim().replace('\n', "; "),
            }
        }
        Err(e) => CanaryReport {
            canary_version: "v0.1-linux-base".into(),
            domain_id: id,
            host_path_denied: false,
            network_loopback_denied: false,
            privilege_escalation_denied: false,
            readonly_mount_write_denied: false,
            passed: false,
            details: format!("canary spawn failed: {e}"),
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn run_linux_canary(id: DomainId, spec: &DomainSpec) -> CanaryReport {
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

        let report = run_linux_canary(id, &entry.spec);
        entry.last_canary = Some(report.clone());
        Ok(report)
    }

    fn start_execution(&self, id: DomainId, exec_spec: &ExecutionSpec) -> QuartzResult<()> {
        let mut domains = self.domains.lock().unwrap();
        let entry = domains.get_mut(&id).ok_or_else(|| {
            QuartzError::new(ErrorClass::ObjectNotFound, format!("domain {id} not found"))
        })?;

        let report = entry
            .last_canary
            .clone()
            .unwrap_or_else(|| run_linux_canary(id, &entry.spec));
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
            let cpu_millicores = entry.spec.budget.cpu_millicores;
            let isolate_netns = matches!(entry.spec.network_mode, NetworkMode::DefaultDeny);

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
                    apply_child_isolation(memory_bytes, cpu_millicores, isolate_netns)
                });
            }
            let child = cmd.spawn().map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to spawn isolated domain execution: {e}"),
                )
            })?;
            let cgroup_procs = format!("/sys/fs/cgroup/quartz.slice/domain-{id}/cgroup.procs");
            if std::path::Path::new(&cgroup_procs).exists() {
                let _ = std::fs::write(&cgroup_procs, child.id().to_string());
            }
            entry.children.insert(exec_spec.execution_id, child);
            Ok(())
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = exec_spec;
            Err(QuartzError::new(
                ErrorClass::SecurityProfileUnsatisfied,
                "Linux isolation is required to start domain executions",
            ))
        }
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
            let freeze_path = format!("/sys/fs/cgroup/quartz.slice/domain-{id}/cgroup.freeze");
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
            let freeze_path = format!("/sys/fs/cgroup/quartz.slice/domain-{id}/cgroup.freeze");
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
            let cg_base = format!("/sys/fs/cgroup/quartz.slice/domain-{id}");
            if let Ok(mem_s) = std::fs::read_to_string(format!("{cg_base}/memory.current"))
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
            if let Ok(cpu_s) = std::fs::read_to_string(format!("{cg_base}/cpu.stat")) {
                for line in cpu_s.lines() {
                    if let Some(rest) = line.strip_prefix("usage_usec ")
                        && let Ok(us) = rest.trim().parse::<u64>()
                    {
                        cpu_usage_us = us;
                    }
                }
            }
            if let Ok(pids_s) = std::fs::read_to_string(format!("{cg_base}/pids.current"))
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
        assert!(canary.privilege_escalation_denied);
        assert!(canary.readonly_mount_write_denied);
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
            assert_eq!(metrics.pids_current, 1);

            backend.terminate_execution(id, exec_id).unwrap();
            assert_eq!(backend.inspect_domain(id).unwrap().active_pids, 0);
        }
        let _ = backend.destroy_domain(id).unwrap();
    }
}
