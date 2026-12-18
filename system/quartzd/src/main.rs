//! Local platform orchestrator & diagnostics endpoint (§1.1, §8.4).

use std::error::Error;

use quartz_backend::DomainBackend;
use quartz_linux_backend::LinuxDomainBackend;

#[cfg(target_os = "linux")]
mod projects;

#[cfg(target_os = "linux")]
pub(crate) type SharedDaemon =
    std::sync::Arc<std::sync::Mutex<quartzd::QuartzDaemon<LinuxDomainBackend>>>;
#[cfg(target_os = "linux")]
pub(crate) type SharedMonitor =
    std::sync::Arc<std::sync::Mutex<quartzd::monitor::AgentMonitor>>;

/// Execute active-monitor violations through the root-backed T2 containment and
/// clean-snapshot rollback path. On failure the violation is marked unreported so
/// the next scan retries rather than silently swallowing containment failure.
#[cfg(target_os = "linux")]
pub(crate) fn handle_violations(
    daemon: &SharedDaemon,
    monitor: &SharedMonitor,
    violations: Vec<quartzd::monitor::AgentViolation>,
) {
    use std::collections::BTreeMap;

    // Contain and roll back once per compromised Domain, killing every flagged
    // process identity in that batch before any thaw.
    let mut batches: BTreeMap<quartz_types::DomainId, Vec<quartzd::monitor::AgentViolation>> =
        BTreeMap::new();
    for v in violations {
        batches.entry(v.domain_id()).or_default().push(v);
    }
    for (domain_id, batch) in batches {
        for v in &batch {
            eprintln!(
                "quartzd-monitor: {} pid={} starttime={} domain={}",
                v.kind_str(),
                v.pid(),
                v.starttime_ticks(),
                v.domain_id()
            );
        }
        let outcome = match daemon.lock() {
            Ok(mut d) => {
                d.handle_agent_violations(&batch, quartz_types::CorrelationId::new())
            }
            Err(_) => {
                eprintln!("quartzd-monitor: daemon lock poisoned during containment");
                Err(quartz_types::QuartzError::new(
                    quartz_types::ErrorClass::RecoveryRequired,
                    "daemon lock poisoned",
                ))
            }
        };
        if let Err(err) = outcome {
            eprintln!(
                "quartzd-monitor: containment/rollback failed for domain {domain_id}: {}",
                err.message
            );
            if let Ok(mut m) = monitor.lock() {
                for v in &batch {
                    m.clear_reported(v);
                }
            }
        }
    }
}

/// Read one bounded request with a whole-request deadline so a slow local
/// client cannot hold the single-threaded IPC loop open indefinitely.
#[cfg(target_os = "linux")]
fn read_bounded_request(
    stream: &mut std::os::unix::net::UnixStream,
    max: usize,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request read deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(remaining.min(Duration::from_secs(1))))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request exceeds size limit",
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Minimal sd_notify(3): report readiness and watchdog keepalives to systemd
/// without adding a dependency. Handles pathname and abstract sockets.
#[cfg(target_os = "linux")]
fn sd_notify(message: &str) {
    use std::os::unix::ffi::OsStrExt;
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let bytes = socket.as_bytes();
    if bytes.is_empty() || bytes.len() >= 107 {
        return;
    }
    // SAFETY: sockaddr_un is initialized, sun_path writes are bounded by the
    // length check, and message is a valid buffer for the duration of sendto.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return;
        }
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let is_abstract = bytes[0] == b'@';
        let name = if is_abstract { &bytes[1..] } else { bytes };
        if name.len() + 1 > addr.sun_path.len() {
            libc::close(fd);
            return;
        }
        let skip = if is_abstract { 1 } else { 0 };
        addr.sun_path[0] = 0;
        for (slot, byte) in addr.sun_path.iter_mut().skip(skip).zip(name.iter()) {
            *slot = *byte as libc::c_char;
        }
        let addr_len = std::mem::size_of::<libc::sa_family_t>() + name.len() + 1;
        let _ = libc::sendto(
            fd,
            message.as_ptr().cast(),
            message.len(),
            libc::MSG_NOSIGNAL,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            addr_len as libc::socklen_t,
        );
        libc::close(fd);
    }
}

/// Keep systemd's hardware/software watchdog fed; systemd restarts the daemon
/// if this thread or the main process stops making progress.
#[cfg(target_os = "linux")]
fn spawn_notify_watchdog() -> std::io::Result<()> {
    use std::time::Duration;
    let interval = std::env::var("WATCHDOG_USEC")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|usec| Duration::from_micros(usec / 3).max(Duration::from_secs(1)))
        .unwrap_or_else(|| Duration::from_secs(10));
    std::thread::Builder::new()
        .name("quartz-systemd-watchdog".into())
        .spawn(move || {
            loop {
                std::thread::sleep(interval);
                sd_notify("WATCHDOG=1");
            }
        })?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let backend = LinuxDomainBackend::new();
    // nosemgrep: rust.lang.security.args.args
    if std::env::args().any(|a| a == "--check") {
        println!("quartzd check ok: {}", backend.probe_capabilities()?.backend_name);
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return serve(backend);
    #[cfg(not(target_os = "linux"))]
    Err("quartzd requires Linux".into())
}

#[cfg(target_os = "linux")]
fn serve(backend: LinuxDomainBackend) -> Result<(), Box<dyn Error>> {
    use std::collections::{BTreeSet, HashMap};
    use std::fs::{Permissions, remove_file, set_permissions};
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use chrono::Utc;
    use quartz_api::{
        ApiRequest, DaemonStatus, PlatformClientEnvelope, diagnostics_socket,
        ipc_linux::extract_live_peer_credentials_and_pidfd, platform_socket,
    };
    use quartz_identity::{Principal, PrincipalClass};
    use quartz_policy::CapabilityOp;
    use quartz_types::{ApiVersion, CommandId, CorrelationId, PrincipalId, PrivilegeTier};

    // Domain workloads share this service UID. Make the daemon non-dumpable so a
    // same-UID process cannot open /proc/<quartzd>/mem even if Yama is relaxed.
    // SAFETY: prctl(PR_SET_DUMPABLE) has no memory preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };

    let state = std::env::var_os("STATE_DIRECTORY")
        .or_else(|| std::env::var_os("QUARTZ_PLATFORM_DIR"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let sys = std::path::PathBuf::from("/var/lib/quartz-platform");
            if std::fs::create_dir_all(&sys).is_ok() {
                sys
            } else if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
                std::path::PathBuf::from(xdg).join("quartz-platform")
            } else if let Some(home) = std::env::var_os("HOME") {
                std::path::PathBuf::from(home).join(".local/state/quartz-platform")
            } else {
                sys
            }
        });
    let _ = std::fs::create_dir_all(&state);
    let store = quartz_store::PlatformStore::open(state.join("platform.db"))?;
    let mut daemon_inner = quartzd::QuartzDaemon::new(backend.clone(), store)?;
    let root_pid = quartz_types::PrincipalId::parse("6d79656c-0000-4000-8000-000000000000")
        .unwrap_or_else(|_| PrincipalId::new());
    daemon_inner.register_principal(Principal {
        id: root_pid,
        class: PrincipalClass::HumanUser,
        privilege_tier: PrivilegeTier::T0,
        label: "unix-uid-0".into(),
        active: true,
        created_at: Utc::now(),
        bound_uid: Some(0),
        bound_agent: None,
    });
    daemon_inner.ensure_default_domains_for(root_pid, CorrelationId::new());
    let daemon: SharedDaemon = Arc::new(Mutex::new(daemon_inner));
    let monitor: SharedMonitor = Arc::new(Mutex::new(
        quartzd::monitor::AgentMonitor::new()
            .with_state_path(state.join("monitor-state.json")),
    ));
    projects::start(&state, Arc::clone(&monitor), Arc::clone(&daemon))?;

    let platform_path = platform_socket();
    if platform_path.exists() {
        let _ = remove_file(&platform_path);
    }
    let platform_listener = UnixListener::bind(&platform_path)?;
    set_permissions(&platform_path, Permissions::from_mode(0o666))?;
    let daemon_ipc = Arc::clone(&daemon);
    let monitor_ipc = Arc::clone(&monitor);
    std::thread::Builder::new()
        .name("quartz-platform-ipc".into())
        .spawn(move || {
            let mut peer_principals: HashMap<(u32, bool, Option<quartz_types::DomainId>), PrincipalId> = HashMap::new();
            for stream in platform_listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Ok((peer, _peer_pidfd)) = extract_live_peer_credentials_and_pidfd(&stream) else {
                    continue;
                };
                if peer.validate_live().is_err() {
                    continue;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

                // Scan and classify before reading or dispatching anything from the peer.
                // Violations found during IPC are handled immediately, never discarded.
                let assessment = {
                    let Ok(mut m) = monitor_ipc.lock() else {
                        continue;
                    };
                    m.assess_peer(peer.pid)
                };
                let peer_class = assessment.class;
                let scoped_domain = assessment.scoped_domain;
                let allowed = assessment.platform_allowed(peer.uid);
                let violations = assessment.violations;
                handle_violations(&daemon_ipc, &monitor_ipc, violations);
                let is_agent = matches!(peer_class, PrincipalClass::Agent);
                if !allowed {
                    eprintln!(
                        "quartzd-ipc: rejecting compromised or unclassified peer pid={} uid={}",
                        peer.pid, peer.uid
                    );
                    continue;
                }

                let Ok(buf) = read_bounded_request(&mut stream, 65536) else {
                    continue;
                };
                let Ok(env) = serde_json::from_slice::<PlatformClientEnvelope>(&buf) else {
                    continue;
                };
                let mut d = match daemon_ipc.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let principal_id = *peer_principals
                    .entry((peer.uid, is_agent, scoped_domain))
                    .or_insert_with(|| {
                        // One OS account maps to one human principal; reuse the
                        // startup principal for uid 0 instead of minting a twin.
                        if !is_agent
                            && let Some(existing) = d.human_principal_for_uid(peer.uid)
                        {
                            return existing;
                        }
                        let pid = PrincipalId::new();
                        let label = if is_agent {
                            format!("domain-agent-uid-{}", peer.uid)
                        } else {
                            format!("unix-uid-{}", peer.uid)
                        };
                        d.register_principal(Principal {
                            id: pid,
                            class: peer_class,
                            privilege_tier: PrivilegeTier::T0,
                            label,
                            active: true,
                            created_at: Utc::now(),
                            bound_uid: Some(peer.uid),
                            bound_agent: None,
                        });
                        pid
                    });
                let ops: BTreeSet<CapabilityOp> = if is_agent {
                    [CapabilityOp::DomainInspect].into_iter().collect()
                } else {
                    [
                        CapabilityOp::DomainCreate,
                        CapabilityOp::DomainStart,
                        CapabilityOp::DomainInspect,
                        CapabilityOp::DomainSuspend,
                        CapabilityOp::DomainResume,
                        CapabilityOp::DomainDestroy,
                    ]
                    .into_iter()
                    .collect()
                };
                let token = d
                    .policy
                    .mint_root_token(
                        principal_id,
                        ops,
                        chrono::Duration::minutes(5),
                        if is_agent { scoped_domain } else { None },
                    )
                    .ok();
                let req = ApiRequest {
                    schema_version: env.schema_version,
                    request_id: CommandId::new(),
                    correlation_id: CorrelationId::new(),
                    idempotency_key: env.idempotency_key,
                    peer,
                    principal_id,
                    execution_id: None,
                    token,
                    operation: env.operation,
                    deadline: Some(Utc::now() + chrono::Duration::seconds(30)),
                    // Approval receipt is never taken from the client envelope.
                    human_approved: false,
                };
                let resp = d.handle_request(req);
                let _ = serde_json::to_writer(stream, &resp);
            }
        })?;

    let monitor_daemon = Arc::clone(&daemon);
    let monitor_state = Arc::clone(&monitor);
    std::thread::Builder::new()
        .name("quartz-agent-monitor".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let violations = {
                    let Ok(mut m) = monitor_state.lock() else {
                        continue;
                    };
                    m.scan_once()
                };
                if violations.is_empty() {
                    continue;
                }
                handle_violations(&monitor_daemon, &monitor_state, violations);
            }
        })?;

    let watchdog_daemon = Arc::clone(&daemon);
    std::thread::Builder::new()
        .name("quartz-domain-watchdog".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(15));
                if let Ok(mut d) = watchdog_daemon.lock() {
                    let _ = d.watchdog_sweep(CorrelationId::new());
                    // Bounded, canary-gated recovery for Domains left frozen by a
                    // dead-man switch, expired lease, or failed restore.
                    let _ = d.recovery_sweep(CorrelationId::new());
                }
            }
        })?;

    let path = diagnostics_socket();
    if path.exists() {
        let _ = remove_file(&path);
    }
    let listener = UnixListener::bind(&path)?;
    // Public system diagnostics. The containing directory is service-owned.
    set_permissions(&path, Permissions::from_mode(0o666))?;
    // Tell systemd we are ready and start feeding its watchdog.
    spawn_notify_watchdog()?;
    sd_notify("READY=1\nSTATUS=Quartz platform daemon ready");
    for connection in listener.incoming() {
        let stream = connection?;
        let (peer, _peer_pidfd) = match extract_live_peer_credentials_and_pidfd(&stream) {
            Ok((peer, pidfd)) if peer.validate_live().is_ok() => (peer, pidfd),
            _ => continue,
        };
        let assessment = {
            let Ok(mut m) = monitor.lock() else {
                continue;
            };
            m.assess_peer(peer.pid)
        };
        let allowed = assessment.human_only_allowed();
        let violations = assessment.violations;
        handle_violations(&daemon, &monitor, violations);
        if !allowed {
            eprintln!(
                "quartzd-status: rejecting agent/compromised peer pid={} uid={}",
                peer.pid, peer.uid
            );
            continue;
        }
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        let report = DaemonStatus {
            api_version: ApiVersion::CURRENT,
            peer_uid: peer.uid,
            backend: backend.probe_capabilities()?,
        };
        // Client disconnects have no effect on other clients.
        let _ = serde_json::to_writer(stream, &report);
    }
    Ok(())
}
