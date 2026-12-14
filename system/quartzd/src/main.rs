//! Local platform orchestrator & diagnostics endpoint (§1.1, §8.4).

use std::error::Error;

use quartz_backend::DomainBackend;
use quartz_linux_backend::LinuxDomainBackend;

#[cfg(target_os = "linux")]
mod projects;

fn main() -> Result<(), Box<dyn Error>> {
    let backend = LinuxDomainBackend::new();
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
    use std::io::Read;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use chrono::Utc;
    use quartz_api::{
        ApiRequest, DaemonStatus, PlatformClientEnvelope, diagnostics_socket,
        ipc_linux::extract_live_peer_credentials, platform_socket,
    };
    use quartz_identity::{Principal, PrincipalClass};
    use quartz_policy::CapabilityOp;
    use quartz_types::{ApiVersion, CommandId, CorrelationId, PrincipalId, PrivilegeTier};

    let state = std::env::var_os("STATE_DIRECTORY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/var/lib/quartz-platform".into());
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
    let daemon = Arc::new(Mutex::new(daemon_inner));
    projects::start(&state)?;

    let platform_path = platform_socket();
    if platform_path.exists() {
        let _ = remove_file(&platform_path);
    }
    let platform_listener = UnixListener::bind(&platform_path)?;
    set_permissions(&platform_path, Permissions::from_mode(0o666))?;
    let daemon_ipc = Arc::clone(&daemon);
    std::thread::Builder::new()
        .name("quartz-platform-ipc".into())
        .spawn(move || {
            let mut uid_principals: HashMap<u32, PrincipalId> = HashMap::new();
            for stream in platform_listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Ok(peer) = extract_live_peer_credentials(&stream) else {
                    continue;
                };
                if peer.validate_live().is_err() {
                    continue;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                if stream.by_ref().take(65536).read_to_end(&mut buf).is_err() {
                    continue;
                }
                let Ok(env) = serde_json::from_slice::<PlatformClientEnvelope>(&buf) else {
                    continue;
                };
                let mut d = daemon_ipc.lock().unwrap();
                let principal_id = *uid_principals.entry(peer.uid).or_insert_with(|| {
                    let s = format!("6d79656c-{:04x}-4000-8000-{:012x}", (peer.uid >> 16) & 0xffff, peer.uid as u64);
                    let pid = quartz_types::PrincipalId::parse(&s).unwrap_or_else(|_| PrincipalId::new());
                    let label = format!("unix-uid-{}", peer.uid);
                    d.register_principal(Principal {
                        id: pid,
                        class: PrincipalClass::HumanUser,
                        privilege_tier: PrivilegeTier::T0,
                        label,
                        active: true,
                        created_at: Utc::now(),
                        bound_uid: Some(peer.uid),
                        bound_agent: None,
                    });
                    pid
                });
                let ops: BTreeSet<CapabilityOp> = [
                    CapabilityOp::DomainCreate,
                    CapabilityOp::DomainStart,
                    CapabilityOp::DomainInspect,
                    CapabilityOp::DomainSuspend,
                    CapabilityOp::DomainResume,
                    CapabilityOp::DomainDestroy,
                ]
                .into_iter()
                .collect();
                let token = d
                    .policy
                    .mint_root_token(
                        principal_id,
                        ops,
                        chrono::Duration::minutes(5),
                        None,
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
                    human_approved: env.human_approved,
                };
                let resp = d.handle_request(req);
                let _ = serde_json::to_writer(stream, &resp);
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
    for connection in listener.incoming() {
        let stream = connection?;
        let peer = match extract_live_peer_credentials(&stream) {
            Ok(peer) if peer.validate_live().is_ok() => peer,
            _ => continue,
        };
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
