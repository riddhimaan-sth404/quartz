//! Linux OS-backed peer credential extraction via `SO_PEERCRED` and `SO_PEERPIDFD` (§8.4, INV-03).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use quartz_identity::PeerCredentials;
use quartz_types::{ErrorClass, QuartzError, QuartzResult};

/// Extract OS-backed `PeerCredentials` from a connected `UnixStream` together
/// with the owned `SO_PEERPIDFD`. Holding the pidfd keeps the peer's numeric PID
/// pinned (not reusable) while the caller performs `/proc` classification.
pub fn extract_live_peer_credentials_and_pidfd(
    stream: &UnixStream,
) -> QuartzResult<(PeerCredentials, OwnedFd)> {
    let fd = stream.as_raw_fd();
    let mut ucred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    // SAFETY: `fd` is a valid open UnixStream socket and `ucred`/`len` are properly aligned.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 || ucred.pid <= 0 {
        return Err(QuartzError::new(
            ErrorClass::Unauthenticated,
            "failed to read SO_PEERCRED from local IPC socket",
        ));
    }

    // Ask the socket for its original peer to avoid resolving a recycled PID.
    let mut handle: libc::c_int = -1;
    let mut size = std::mem::size_of_val(&handle) as libc::socklen_t;
    // SAFETY: handle and size are writable buffers for this socket option.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut handle as *mut libc::c_int).cast(),
            &mut size,
        )
    };
    if rc != 0 || handle < 0 {
        return Err(QuartzError::new(
            ErrorClass::Unauthenticated,
            "socket peer pidfd unavailable",
        ));
    }
    // SAFETY: successful SO_PEERPIDFD transferred ownership of the fd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pidfd = unsafe { OwnedFd::from_raw_fd(handle) };
    let mut pollfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pollfd points to one initialized descriptor, with a zero timeout.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let peer_alive = unsafe { libc::poll(&mut pollfd, 1, 0) } == 0;
    let creds = PeerCredentials {
        uid: ucred.uid,
        gid: ucred.gid,
        pid: ucred.pid as u32,
        live_pidfd_verified: true,
        peer_alive,
    };
    Ok((creds, pidfd))
}

/// Extract OS-backed `PeerCredentials` from a connected `UnixStream` and verify
/// live process identity via `SO_PEERPIDFD` (§8.4, INV-03).
pub fn extract_live_peer_credentials(stream: &UnixStream) -> QuartzResult<PeerCredentials> {
    extract_live_peer_credentials_and_pidfd(stream).map(|(creds, _pidfd)| creds)
}
