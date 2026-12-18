use std::error::Error;
use std::fs::{Permissions, set_permissions};
use std::io::Read;
use std::os::unix::{fs::PermissionsExt, net::UnixListener};
use std::path::Path;
use std::time::{Duration, Instant};

use quartz_api::{ProjectOperation, ProjectRequest, ipc_linux::extract_live_peer_credentials_and_pidfd};
use quartz_store::{PlatformStore, ProjectRecord};
use quartz_types::{ApiVersion, ErrorClass, QuartzError, QuartzResult};

pub fn start(
    state: &Path,
    monitor: crate::SharedMonitor,
    daemon: crate::SharedDaemon,
) -> Result<(), Box<dyn Error>> {
    let store = PlatformStore::open(state.join("projects.db"))?;
    let path = quartz_api::project_socket();
    // The containing runtime directory is writable by the service only.
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let listener = UnixListener::bind(&path)?;
    set_permissions(&path, Permissions::from_mode(0o666))?;
    std::thread::Builder::new()
        .name("quartz-projects".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Ok((peer, _peer_pidfd)) = extract_live_peer_credentials_and_pidfd(&stream) else {
                    continue;
                };
                let result = (|| -> QuartzResult<Vec<ProjectRecord>> {
                    peer.validate_live()?;
                    // The projects endpoint must apply the same agent/root-escape
                    // classification and active containment as the platform socket.
                    let assessment = {
                        let mut m = monitor.lock().map_err(|_| {
                            QuartzError::new(
                                ErrorClass::RecoveryRequired,
                                "monitor lock poisoned",
                            )
                        })?;
                        m.assess_peer(peer.pid)
                    };
                    let allowed = assessment.human_only_allowed();
                    let violations = assessment.violations;
                    crate::handle_violations(&daemon, &monitor, violations);
                    if !allowed {
                        return Err(QuartzError::new(
                            ErrorClass::Unauthorized,
                            "agent or compromised peer rejected on project socket",
                        ));
                    }
                    let request = receive(&mut stream)?;
                    dispatch(&store, peer.uid, request)
                })();
                if stream
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .is_ok()
                {
                    let _ = serde_json::to_writer(stream, &result);
                }
            }
        })?;
    Ok(())
}

fn receive(stream: &mut std::os::unix::net::UnixStream) -> QuartzResult<ProjectRequest> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let invalid = || {
        QuartzError::new(
            ErrorClass::InvalidInput,
            "invalid or incomplete project request",
        )
    };
    let mut request = Vec::new();
    let mut buffer = [0; 512];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(invalid());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| invalid())?;
        let len = stream.read(&mut buffer).map_err(|_| invalid())?;
        if len == 0 {
            break;
        }
        if request.len() + len > 4096 {
            return Err(invalid());
        }
        request.extend_from_slice(&buffer[..len]);
    }
    serde_json::from_slice(&request).map_err(|_| invalid())
}

fn dispatch(
    store: &PlatformStore,
    uid: u32,
    request: ProjectRequest,
) -> QuartzResult<Vec<ProjectRecord>> {
    if !request.api_version.is_compatible_with(&ApiVersion::CURRENT) {
        return Err(QuartzError::new(
            ErrorClass::InvalidInput,
            "unsupported project API version",
        ));
    }
    let owner = store.local_project_principal(uid)?;
    match request.operation {
        ProjectOperation::List { after } => store.project_page(owner, after),
        ProjectOperation::Create { request_id, name } => {
            let name = name.trim();
            if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
                return Err(QuartzError::new(
                    ErrorClass::InvalidInput,
                    "invalid project name",
                ));
            }
            if let Some(existing) = store.get_project(owner, request_id)? {
                if existing.name == name {
                    return Ok(vec![existing]);
                }
                return Err(QuartzError::new(
                    ErrorClass::ObjectConflict,
                    "project request ID is already in use",
                ));
            }
            let project = ProjectRecord {
                id: request_id,
                owner,
                name: name.into(),
                repositories: Vec::new(),
                workspaces: Vec::new(),
                environments: Vec::new(),
                artifacts: Vec::new(),
                executions: Vec::new(),
            };
            store.insert_project(&project)?;
            Ok(vec![project])
        }
    }
}
