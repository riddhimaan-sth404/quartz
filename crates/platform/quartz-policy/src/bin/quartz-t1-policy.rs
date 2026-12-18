//! `quartz-t1-policy`: persistent T1 Policy & Capability Signing daemon (§7.2, INV-02, INV-03).
//!
//! Holds the Ed25519 T1 signing key in an isolated process (never loaded into T0 `quartzd`),
//! verifies every Unix-socket caller via `SO_PEERCRED` + `pidfd_open(2)`, and explicitly
//! reports `key_protection: "software"` until hardware-backed key storage is configured.

use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use quartz_identity::PeerCredentials;
use rand::RngCore;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum T1Request {
    Probe,
    SignPayload { payload_hex: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T1Response {
    pub ok: bool,
    pub key_protection: String,
    pub verifying_key_hex: Option<String>,
    pub signature_hex: Option<String>,
    pub error: Option<String>,
}

impl T1Response {
    fn err(msg: impl Into<String>, vk_hex: String) -> Self {
        Self {
            ok: false,
            key_protection: "software".to_string(),
            verifying_key_hex: Some(vk_hex),
            signature_hex: None,
            error: Some(msg.into()),
        }
    }
}

pub fn load_or_create_signing_key(path: &Path) -> std::io::Result<SigningKey> {
    match std::fs::read_to_string(path) {
        Ok(hex_str) => {
            let s = hex_str.trim();
            if s.len() == 64
                && let Ok(bytes) = hex::decode(s)
                && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
            {
                return Ok(SigningKey::from_bytes(&arr));
            }
            // Never silently re-key: that would re-anchor the whole trust root.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "existing T1 signing key at {} is malformed; refusing to regenerate it",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    std::fs::write(path, format!("{}\n", hex::encode(seed)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

/// Validate the structure and freshness of a payload before signing it. The
/// signature must not be a blank cheque: T2 bundles are the only authorized
/// privileged operations, so malformed, stale, or obviously unsafe payloads
/// are rejected here as well as in T2.
fn validate_sign_payload(payload: &[u8]) -> Result<(), &'static str> {
    const MAX_LIFETIME_SECS: i64 = 120;
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| "payload is not valid JSON")?;
    let obj = value.as_object().ok_or("payload must be a JSON object")?;
    let domain = obj
        .get("domain_id")
        .and_then(|v| v.as_str())
        .ok_or("payload is missing domain_id")?;
    quartz_types::DomainId::parse(domain).map_err(|_| "payload domain_id is invalid")?;
    let nonce = obj
        .get("nonce")
        .and_then(|v| v.as_str())
        .ok_or("payload is missing nonce")?;
    if nonce.is_empty() || nonce.len() > 128 {
        return Err("payload nonce is invalid");
    }
    let expires = obj
        .get("expires_unix_secs")
        .and_then(|v| v.as_i64())
        .ok_or("payload is missing expires_unix_secs")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is invalid")?
        .as_secs() as i64;
    if expires <= now {
        return Err("payload has already expired");
    }
    if expires > now + MAX_LIFETIME_SECS {
        return Err("payload lifetime exceeds the permitted window");
    }
    let op = obj
        .get("operation")
        .and_then(|v| v.as_object())
        .ok_or("payload is missing a typed operation")?;
    let op_name = op
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or("payload operation is missing its op tag")?;
    if matches!(op_name, "rollback_domain" | "snapshot_domain" | "restore_domain") {
        let label = op
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or("payload operation is missing its snapshot label")?;
        if label.is_empty() || label.contains('/') || label.contains("..") {
            return Err("payload contains an unsafe snapshot label");
        }
    }
    if op_name == "kill_process" {
        let pid = op.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
        if pid <= 1 {
            return Err("payload attempts to signal a protected pid");
        }
    }
    Ok(())
}

pub fn handle_request(raw: &[u8], key: &SigningKey, peer: &PeerCredentials) -> T1Response {
    let vk_hex = hex::encode(key.verifying_key().to_bytes());
    if let Err(e) = peer.validate_live() {
        return T1Response::err(format!("peer rejected: {}", e.message), vk_hex);
    }
    let req: T1Request = match serde_json::from_slice(raw) {
        Ok(r) => r,
        Err(e) => return T1Response::err(format!("invalid request: {e}"), vk_hex),
    };
    match req {
        T1Request::Probe => T1Response {
            ok: true,
            key_protection: "software".to_string(),
            verifying_key_hex: Some(vk_hex),
            signature_hex: None,
            error: None,
        },
        T1Request::SignPayload { payload_hex } => {
            let payload = match hex::decode(payload_hex.trim()) {
                Ok(b) => b,
                Err(_) => return T1Response::err("invalid payload_hex", vk_hex),
            };
            if let Err(reason) = validate_sign_payload(&payload) {
                return T1Response::err(format!("sign_payload rejected: {reason}"), vk_hex);
            }
            let sig = key.sign(&payload);
            T1Response {
                ok: true,
                key_protection: "software".to_string(),
                verifying_key_hex: Some(vk_hex),
                signature_hex: Some(hex::encode(sig.to_bytes())),
                error: None,
            }
        }
    }
}

/// Extract peer credentials and decide whether a socket peer is the authorized
/// daemon executable. A `pidfd_open` handle is held across every `/proc` check so
/// the inspected PID cannot be recycled into a different process mid-verification.
#[cfg(unix)]
fn peer_signer_trusted(
    stream: &std::os::unix::net::UnixStream,
    allowed: &Path,
    require_service_cgroup: bool,
) -> (PeerCredentials, bool) {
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
            &mut ucred as *mut libc::ucred as *mut libc::c_void,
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
            false,
        );
    }
    let pid = ucred.pid as u32;
    // Ask the socket for the original peer process. `SO_PEERPIDFD` avoids the
    // reuse race of resolving `SO_PEERCRED.pid` with `pidfd_open`, and holding
    // the fd pins the PID so `/proc/<pid>` cannot be recycled mid-verification.
    let mut handle: libc::c_int = -1;
    let mut size = std::mem::size_of_val(&handle) as libc::socklen_t;
    // SAFETY: handle and size are valid writable buffers for SO_PEERPIDFD.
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
            false,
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
    let cgroup_ok = !require_service_cgroup || peer_in_daemon_service_cgroup(pid);
    let live_ok = creds.validate_live().is_ok();
    drop(pidfd);
    (creds, live_ok && alive && exe_ok && cgroup_ok)
}

#[cfg(unix)]
fn allowed_signer_exe() -> std::path::PathBuf {
    std::env::var_os("QUARTZ_T1_ALLOWED_SIGNER_EXE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/usr/bin/quartzd"))
}

/// Only the T0 platform daemon is permitted to request T1 signatures. The T1
/// socket itself is local-only; identity is bound to the live peer's
/// `/proc/<pid>/exe`, not to a spoofable UID or payload field.
#[cfg(test)]
fn peer_exe_allowed(peer: &PeerCredentials, allowed: &Path) -> bool {
    if peer.validate_live().is_err() || peer.pid <= 1 {
        return false;
    }
    match std::fs::read_link(format!("/proc/{}/exe", peer.pid)) {
        Ok(exe) => exe == allowed,
        Err(_) => false,
    }
}

#[cfg(unix)]
fn cgroup_has_service_unit(cgroup_text: &str, unit: &str) -> bool {
    cgroup_text.lines().any(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        // Domain workloads are nested under the service cgroup but are not the daemon.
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

/// The default `/usr/bin/quartzd` binary is also readable/executable by sandboxed
/// agents, so exe-path equality alone is spoofable by exec'ing the binary. Require
/// the peer to also live in the systemd `quartzd.service` cgroup (the env override
/// is reserved for isolated tests/dev harnesses).
#[cfg(unix)]
fn peer_in_daemon_service_cgroup(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .is_ok_and(|text| cgroup_has_service_unit(&text, "quartzd.service"))
}

/// Restrict the T1 socket inode to the `quartzd` service account. The peer
/// authorization below is still mandatory; this shrinks the reachable set.
#[cfg(unix)]
fn restrict_socket_to_service_owner(sock: &Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let cgroup_root = std::env::var_os("QUARTZ_CGROUP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from("/sys/fs/cgroup/quartz.slice/quartzd.service")
        });
    let Ok(meta) = std::fs::metadata(&cgroup_root) else {
        return;
    };
    if std::os::unix::fs::chown(sock, Some(meta.uid()), Some(meta.gid())).is_ok() {
        let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o660));
    }
}

#[cfg(unix)]
fn run_server() -> std::io::Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let key_path = std::env::var("QUARTZ_T1_KEY_PATH")
        .unwrap_or_else(|_| "/var/lib/quartz-t1/signing.key".to_string());
    let sock_path = std::env::var("QUARTZ_T1_SOCKET")
        .unwrap_or_else(|_| "/run/quartz-t1/policy.sock".to_string());
    let vk_path = std::env::var("QUARTZ_T1_VERIFYING_KEY_PATH")
        .unwrap_or_else(|_| "/etc/quartz/t1-verifying.key".to_string());

    let key = load_or_create_signing_key(Path::new(&key_path))?;
    let vk_hex = hex::encode(key.verifying_key().to_bytes());
    if let Some(parent) = Path::new(&vk_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&vk_path, format!("{vk_hex}\n"));

    let sock = Path::new(&sock_path);
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock.exists() {
        let _ = std::fs::remove_file(sock);
    }
    let listener = UnixListener::bind(sock)?;
    restrict_socket_to_service_owner(sock);
    let allowed_signer = allowed_signer_exe();
    let require_service_cgroup = std::env::var_os("QUARTZ_T1_ALLOWED_SIGNER_EXE").is_none();

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(1)));
        let (peer, peer_trusted) =
            peer_signer_trusted(&stream, &allowed_signer, require_service_cgroup);
        let mut line = String::new();
        // Bound the request read: an untrusted local peer must never be able to
        // force unbounded allocation in the T1 signing daemon.
        if let Ok(cloned) = stream.try_clone() {
            use std::io::Read;
            let mut reader = BufReader::new(cloned.take(65_536));
            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                continue;
            }
        } else {
            continue;
        }
        let wants_signature =
            matches!(serde_json::from_str::<T1Request>(line.trim()), Ok(T1Request::SignPayload { .. }));
        let resp = if wants_signature && !peer_trusted {
            T1Response::err(
                "sign_payload rejected: peer is not the authorized quartz daemon",
                vk_hex.clone(),
            )
        } else {
            handle_request(line.as_bytes(), &key, &peer)
        };
        if let Ok(encoded) = serde_json::to_vec(&resp) {
            let _ = stream.write_all(&encoded);
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    }
    Ok(())
}

fn main() {
    #[cfg(unix)]
    if let Err(e) = run_server() {
        eprintln!("quartz-t1-policy failed: {e}");
        std::process::exit(1);
    }
    #[cfg(not(unix))]
    {
        eprintln!("quartz-t1-policy requires Unix domain sockets");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    #[test]
    fn rejects_unverified_peer_and_signs_for_live_peer() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let dead = PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: 0,
            live_pidfd_verified: false,
            peer_alive: false,
        };
        let req = serde_json::to_vec(&T1Request::Probe).unwrap();
        let resp = handle_request(&req, &key, &dead);
        assert!(!resp.ok);
        assert_eq!(resp.key_protection, "software");

        let live = PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: 42,
            live_pidfd_verified: true,
            peer_alive: true,
        };
        let payload = serde_json::to_vec(&serde_json::json!({
            "api_version": {"major": 0, "minor": 1},
            "domain_id": quartz_types::DomainId::new().to_string(),
            "generation": 1,
            "operation": {"op": "probe"},
            "nonce": "t1-unit-test-nonce",
            "expires_unix_secs": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64 + 60,
        }))
        .unwrap();
        let sign_req = serde_json::to_vec(&T1Request::SignPayload {
            payload_hex: hex::encode(&payload),
        })
        .unwrap();
        let sign_resp = handle_request(&sign_req, &key, &live);
        assert!(sign_resp.ok, "{sign_resp:?}");
        assert_eq!(sign_resp.key_protection, "software");
        let sig_bytes = hex::decode(sign_resp.signature_hex.unwrap()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert!(key.verifying_key().verify(&payload, &sig).is_ok());
    }

    #[test]
    fn sign_payload_only_accepts_authorized_daemon_executable() {
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        let peer = PeerCredentials::from_pid_with_pidfd(
            std::process::id(),
            // SAFETY: getuid has no preconditions.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::getuid() },
            // SAFETY: getgid has no preconditions.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::getgid() },
        );
        assert!(peer_exe_allowed(&peer, &exe));
        assert!(!peer_exe_allowed(&peer, Path::new("/bin/false")));

        let dead = PeerCredentials {
            uid: 0,
            gid: 0,
            pid: 42,
            live_pidfd_verified: false,
            peer_alive: false,
        };
        assert!(!peer_exe_allowed(&dead, &exe));
    }

    #[test]
    fn service_cgroup_check_requires_exact_quartzd_unit() {
        assert!(cgroup_has_service_unit(
            "0::/system.slice/quartzd.service\n",
            "quartzd.service"
        ));
        assert!(cgroup_has_service_unit(
            "0::/system.slice/quartzd.service/main\n",
            "quartzd.service"
        ));
        // Nested scopes and Domain cgroups under the service are not the daemon.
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
            "0::/system.slice/not-quartzd.service\n",
            "quartzd.service"
        ));
        // The current test process is not running under quartzd.service.
        assert!(!peer_in_daemon_service_cgroup(std::process::id()));
    }

    #[test]
    fn pidfd_held_signer_check_rejects_spoofed_executable() {
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
        let (creds, trusted) = peer_signer_trusted(&server, &exe, false);
        assert_eq!(creds.pid, std::process::id());
        assert!(trusted, "live peer executing allowed binary should be trusted");
        let (_, untrusted) = peer_signer_trusted(&server, Path::new("/bin/false"), false);
        assert!(!untrusted, "different executable must be rejected");
        // No service-cgroup override: this test process is not quartzd.service.
        let (_, untrusted_cgroup) = peer_signer_trusted(&server, &exe, true);
        assert!(!untrusted_cgroup, "spoofed process outside service cgroup must be rejected");
    }
}
