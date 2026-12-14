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
    if let Ok(hex_str) = std::fs::read_to_string(path) {
        let s = hex_str.trim();
        if s.len() == 64
            && let Ok(bytes) = hex::decode(s)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Ok(SigningKey::from_bytes(&arr));
        }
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

#[cfg(target_os = "linux")]
fn peer_creds_from_stream(stream: &std::os::unix::net::UnixStream) -> PeerCredentials {
    use std::os::unix::io::AsRawFd;
    let mut ucred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `ucred` is initialized and `len` matches its exact size.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || ucred.pid <= 0 {
        return PeerCredentials {
            uid: u32::MAX,
            gid: u32::MAX,
            pid: 0,
            live_pidfd_verified: false,
            peer_alive: false,
        };
    }
    PeerCredentials::from_pid_with_pidfd(ucred.pid as u32, ucred.uid, ucred.gid)
}

#[cfg(not(target_os = "linux"))]
fn peer_creds_from_stream(_stream: &std::os::unix::net::UnixStream) -> PeerCredentials {
    PeerCredentials {
        uid: u32::MAX,
        gid: u32::MAX,
        pid: 0,
        live_pidfd_verified: false,
        peer_alive: false,
    }
}

#[cfg(unix)]
fn run_server() -> std::io::Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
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
    let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o666));

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let peer = peer_creds_from_stream(&stream);
        let mut line = String::new();
        if let Ok(mut reader) = stream.try_clone().map(BufReader::new)
            && reader.read_line(&mut line).is_ok()
            && !line.trim().is_empty()
        {
            let resp = handle_request(line.as_bytes(), &key, &peer);
            if let Ok(encoded) = serde_json::to_vec(&resp) {
                let _ = stream.write_all(&encoded);
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
            }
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
        let payload = b"quartz-t1-test-payload";
        let sign_req = serde_json::to_vec(&T1Request::SignPayload {
            payload_hex: hex::encode(payload),
        })
        .unwrap();
        let sign_resp = handle_request(&sign_req, &key, &live);
        assert!(sign_resp.ok);
        assert_eq!(sign_resp.key_protection, "software");
        let sig_bytes = hex::decode(sign_resp.signature_hex.unwrap()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert!(key.verifying_key().verify(payload, &sig).is_ok());
    }
}
