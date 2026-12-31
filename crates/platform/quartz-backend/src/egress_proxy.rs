//! Live per-Domain TCP/HTTP egress proxy server enforcing `EgressProxyGate` (§9.2).

use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::egress::{EgressProxyGate, EgressProxyPolicy, RegoHttpsPolicy, read_line_bounded};
use quartz_types::{ErrorClass, QuartzError, QuartzResult};

const MAX_PROXY_HEADER_BYTES: usize = 8192;
const MAX_PROXY_CONNECTIONS: usize = 64;

pub struct EgressProxyServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EgressProxyServer {
    pub fn bind_loopback(policy: EgressProxyPolicy) -> QuartzResult<Self> {
        Self::bind_with_gate(EgressProxyGate::new(policy))
    }

    pub fn bind_loopback_with_rego(
        policy: EgressProxyPolicy,
        rego: RegoHttpsPolicy,
    ) -> QuartzResult<Self> {
        Self::bind_with_gate(EgressProxyGate::new(policy).with_rego_policy(rego))
    }

    fn bind_with_gate(gate: EgressProxyGate) -> QuartzResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("egress proxy bind failed: {e}"),
            )
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("egress proxy nonblocking failed: {e}"),
            )
        })?;
        let addr = listener.local_addr().map_err(|e| {
            QuartzError::new(
                ErrorClass::BackendUnavailable,
                format!("egress proxy addr failed: {e}"),
            )
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            static ACTIVE: AtomicUsize = AtomicUsize::new(0);
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if ACTIVE.load(Ordering::Relaxed) >= MAX_PROXY_CONNECTIONS {
                            // Shed load instead of spawning unbounded threads.
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                            continue;
                        }
                        ACTIVE.fetch_add(1, Ordering::Relaxed);
                        let g = gate.clone();
                        thread::spawn(move || {
                            handle_client(stream, &g);
                            ACTIVE.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for EgressProxyServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn parse_target(method: &str, target: &str) -> (String, u16) {
    if method.eq_ignore_ascii_case("CONNECT") {
        let mut parts = target.splitn(2, ':');
        let host = parts.next().unwrap_or("").to_string();
        let port = parts
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        return (host, port);
    }
    let stripped = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(target);
    let authority = stripped.split('/').next().unwrap_or("");
    let mut parts = authority.splitn(2, ':');
    let host = parts.next().unwrap_or("").to_string();
    let default_port = if target.starts_with("https://") {
        443
    } else {
        80
    };
    let port = parts
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(default_port);
    (host, port)
}

fn handle_client(mut stream: TcpStream, gate: &EgressProxyGate) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let request_line = match read_line_bounded(&mut reader, MAX_PROXY_HEADER_BYTES) {
        Ok(line) if !line.is_empty() => line,
        _ => return,
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (host, port) = parse_target(method, target);

    let mut content_length: usize = 0;
    loop {
        let line = match read_line_bounded(&mut reader, MAX_PROXY_HEADER_BYTES) {
            Ok(line) => line,
            Err(_) => return,
        };
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
        }
    }

    if let Err(err) = gate.check_request(&host, port, method, content_length) {
        let body = format!("Blocked by Quartz egress proxy: {}\n", err.message);
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    // Resolve once here so the connect cannot be rebound to loopback after the
    // string-level allow-list check.
    let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
        let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    let addrs: Vec<SocketAddr> = addrs.collect();
    if gate.loopback_denied()
        && addrs
            .iter()
            .any(|addr| addr.ip().is_loopback() || addr.ip().is_unspecified())
    {
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    let Some(addr) = addrs.first().copied() else {
        let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    let Ok(mut upstream) = TcpStream::connect(addr) else {
        let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let _ = std::io::copy(&mut reader, &mut upstream);
    } else {
        let _ = upstream.write_all(request_line.as_bytes());
        let _ = upstream.write_all(b"\r\n");
        let _ = std::io::copy(&mut upstream, &mut stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_proxy_blocks_disallowed_and_loopback_requests() {
        let server = EgressProxyServer::bind_loopback(EgressProxyPolicy::default()).unwrap();
        let mut client = TcpStream::connect(server.addr()).unwrap();
        client
            .write_all(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        let mut br = BufReader::new(client);
        use std::io::BufRead;
        br.read_line(&mut resp).unwrap();
        assert!(resp.contains("403 Forbidden"), "expected 403, got: {resp}");
    }
}
