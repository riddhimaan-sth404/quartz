//! Principal and OS-backed peer identity primitives (§5.1, §8.1, INV-03, INV-07).

use chrono::{DateTime, Utc};
use quartz_types::{
    AgentId, ErrorClass, ExecutionId, PrincipalId, PrivilegeTier, QuartzError, QuartzResult,
};
use serde::{Deserialize, Serialize};

/// Classes of authenticated principals (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PrincipalClass {
    HumanUser,
    SystemService,
    RuntimeService,
    Agent,
    Execution,
    ExternalCaller,
}

/// Authoritative principal record (§5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: PrincipalId,
    pub class: PrincipalClass,
    pub privilege_tier: PrivilegeTier,
    pub label: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    /// Optional bound OS UID for local IPC verification.
    pub bound_uid: Option<u32>,
    /// Optional bound AgentId (never conflated with PrincipalId, INV-07).
    pub bound_agent: Option<AgentId>,
}

/// OS-backed peer credentials obtained from the IPC transport (§3, §8.4, INV-03).
/// Caller-supplied PID or identity strings alone are never accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    /// True if verified via Linux `pidfd` or equivalent live-process handle at check time.
    pub live_pidfd_verified: bool,
    /// True if peer liveness was confirmed at authorization time.
    pub peer_alive: bool,
}

impl PeerCredentials {
    /// Capture OS-backed peer liveness via Linux `pidfd_open(2)` (§8.4, INV-03).
    ///
    /// On non-Linux hosts, honestly reports `live_pidfd_verified = false` and
    /// `peer_alive = false` rather than simulating verification.
    pub fn from_pid_with_pidfd(pid: u32, uid: u32, gid: u32) -> Self {
        let verified = verify_pid_with_pidfd(pid);
        Self {
            uid,
            gid,
            pid,
            live_pidfd_verified: verified,
            peer_alive: verified,
        }
    }

    /// Validate that OS-backed peer identity is live and not forged (§8.4, INV-03).
    pub fn validate_live(&self) -> QuartzResult<()> {
        if self.pid == 0 {
            return Err(QuartzError::new(
                ErrorClass::Unauthenticated,
                "invalid peer PID 0",
            ));
        }
        if !self.peer_alive || !self.live_pidfd_verified {
            return Err(QuartzError::new(
                ErrorClass::Unauthenticated,
                "peer process is not live-verified via OS credentials",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn verify_pid_with_pidfd(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: `pidfd_open(2)` only inspects the PID and returns an owned fd or -1.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0 as libc::c_uint) };
    if fd < 0 {
        return false;
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::close(fd as libc::c_int);
    }
    true
}

#[cfg(not(target_os = "linux"))]
fn verify_pid_with_pidfd(_pid: u32) -> bool {
    false
}

/// Check whether `/proc/<pid>/cgroup` places a process directly inside `unit`
/// (or its systemd `main` delegation subgroup), excluding nested `domain-*`
/// workloads and scopes.
pub fn cgroup_has_service_unit(cgroup_text: &str, unit: &str) -> bool {
    cgroup_text.lines().any(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().any(|s| s.starts_with("domain-")) {
            return false;
        }
        let Some(pos) = segments.iter().rposition(|s| *s == unit) else {
            return false;
        };
        let tail = &segments[pos + 1..];
        tail.is_empty() || tail == ["main"]
    })
}

/// Extract OS-backed peer credentials via `SO_PEERCRED` + `SO_PEERPIDFD` and
/// verify that the live peer executes `allowed` (and, when required, resides
/// in the `quartzd.service` cgroup). Holding the returned `OwnedFd` pins the
/// PID so it cannot be recycled mid-verification.
#[cfg(unix)]
pub fn verify_unix_peer_signer(
    stream: &std::os::unix::net::UnixStream,
    allowed: &std::path::Path,
    require_service_cgroup: bool,
) -> (PeerCredentials, Option<std::os::fd::OwnedFd>) {
    use std::os::fd::FromRawFd;
    use std::os::unix::io::AsRawFd;

    let mut ucred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `ucred` and `len` are valid writable buffers for SO_PEERCRED.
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
        return (
            PeerCredentials {
                uid: u32::MAX,
                gid: u32::MAX,
                pid: 0,
                live_pidfd_verified: false,
                peer_alive: false,
            },
            None,
        );
    }
    let pid = ucred.pid as u32;
    let mut handle: libc::c_int = -1;
    let mut size = std::mem::size_of_val(&handle) as libc::socklen_t;
    // SAFETY: `handle` and `size` are valid writable buffers for SO_PEERPIDFD.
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
        return (
            PeerCredentials {
                uid: ucred.uid,
                gid: ucred.gid,
                pid,
                live_pidfd_verified: false,
                peer_alive: false,
            },
            None,
        );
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
    let creds = PeerCredentials {
        uid: ucred.uid,
        gid: ucred.gid,
        pid,
        live_pidfd_verified: true,
        peer_alive: alive,
    };
    let exe_ok = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|exe| exe == allowed)
        .unwrap_or(false);
    let cgroup_ok = !require_service_cgroup
        || std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .is_ok_and(|text| cgroup_has_service_unit(&text, "quartzd.service"));
    let trusted = creds.validate_live().is_ok() && alive && exe_ok && cgroup_ok;
    (creds, if trusted { Some(pidfd) } else { None })
}

/// Verified authentication context attached to every API request (§8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationContext {
    pub principal_id: PrincipalId,
    pub principal_class: PrincipalClass,
    pub privilege_tier: PrivilegeTier,
    pub peer: PeerCredentials,
    pub execution_id: Option<ExecutionId>,
    pub authenticated_at: DateTime<Utc>,
}

impl AuthenticationContext {
    /// Authenticate a local peer against a known Principal record (§8.1, §8.4).
    pub fn authenticate(
        principal: &Principal,
        peer: PeerCredentials,
        execution_id: Option<ExecutionId>,
    ) -> QuartzResult<Self> {
        if !principal.active {
            return Err(QuartzError::new(
                ErrorClass::Unauthenticated,
                "principal is inactive or disabled",
            )
            .with_object(principal.id.to_string()));
        }

        peer.validate_live()?;

        if let Some(expected_uid) = principal.bound_uid
            && peer.uid != expected_uid
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthenticated,
                format!(
                    "OS peer uid {} does not match bound principal uid {}",
                    peer.uid, expected_uid
                ),
            )
            .with_object(principal.id.to_string()));
        }

        Ok(Self {
            principal_id: principal.id,
            principal_class: principal.class,
            privilege_tier: principal.privilege_tier,
            peer,
            execution_id,
            authenticated_at: Utc::now(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidfd_verifies_current_process_and_rejects_invalid_pid() {
        let bogus = PeerCredentials::from_pid_with_pidfd(0, 1000, 1000);
        assert!(bogus.validate_live().is_err());

        let me = PeerCredentials::from_pid_with_pidfd(std::process::id(), 1000, 1000);
        if cfg!(target_os = "linux") {
            assert!(me.live_pidfd_verified);
            assert!(me.peer_alive);
            assert!(me.validate_live().is_ok());
        } else {
            assert!(!me.live_pidfd_verified);
            assert!(me.validate_live().is_err());
        }
    }
}
