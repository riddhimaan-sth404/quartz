//! Per-Domain egress proxy policy (§9.2, Appendix D):
//! Host/port allow-lists, HTTP method restrictions, request-size/rate limits,
//! single permitted DNS resolver, and loopback denial.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quartz_types::{ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

/// Allow-listed egress rule for a single host:port (§9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAllowRule {
    pub host: String,
    pub port: u16,
    pub allowed_methods: BTreeSet<String>,
}

/// Per-Domain egress proxy configuration (§9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressProxyPolicy {
    pub default_deny: bool,
    pub deny_host_loopback: bool,
    pub permitted_dns_resolver: String,
    pub max_request_bytes: usize,
    pub max_requests_per_minute: u32,
    pub allow_rules: Vec<EgressAllowRule>,
}

impl Default for EgressProxyPolicy {
    fn default() -> Self {
        Self {
            default_deny: true,
            deny_host_loopback: true,
            permitted_dns_resolver: "127.0.0.53:53".into(),
            max_request_bytes: 1024 * 1024, // 1 MiB
            max_requests_per_minute: 60,
            allow_rules: Vec::new(),
        }
    }
}

/// One rate-limit window per destination. The window starts with the first
/// request and resets a minute later, so the limit really is per minute.
#[derive(Debug, Clone)]
struct RateWindow {
    window_start: Instant,
    count: u32,
}

/// Deterministic egress proxy gate (§9.2).
#[derive(Debug, Clone)]
pub struct EgressProxyGate {
    policy: EgressProxyPolicy,
    request_counts: Arc<Mutex<HashMap<String, RateWindow>>>,
}

impl EgressProxyGate {
    pub fn new(policy: EgressProxyPolicy) -> Self {
        Self {
            policy,
            request_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Evaluate an outbound request from a Domain against the egress proxy policy.
    pub fn check_request(
        &self,
        host: &str,
        port: u16,
        method: &str,
        payload_bytes: usize,
    ) -> QuartzResult<()> {
        self.check_request_at(host, port, method, payload_bytes, Instant::now())
    }

    fn check_request_at(
        &self,
        host: &str,
        port: u16,
        method: &str,
        payload_bytes: usize,
        now: Instant,
    ) -> QuartzResult<()> {
        if self.policy.deny_host_loopback && is_loopback_host(host) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!("egress proxy denied loopback destination {host}:{port}"),
            ));
        }

        if payload_bytes > self.policy.max_request_bytes {
            return Err(QuartzError::new(
                ErrorClass::QuotaExceeded,
                format!(
                    "egress payload {} bytes exceeds limit {} bytes",
                    payload_bytes, self.policy.max_request_bytes
                ),
            ));
        }

        let method_upper = method.to_ascii_uppercase();
        let matched = self.policy.allow_rules.iter().find(|r| {
            r.host.eq_ignore_ascii_case(host)
                && r.port == port
                && r.allowed_methods.contains(&method_upper)
        });

        if matched.is_none() && self.policy.default_deny {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!("egress proxy default-deny blocked {method_upper} {host}:{port}"),
            ));
        }

        let mut counts = self.request_counts.lock().unwrap();
        let key = format!("{host}:{port}");
        let window = counts.entry(key).or_insert(RateWindow {
            window_start: now,
            count: 0,
        });
        if now.duration_since(window.window_start) >= Duration::from_secs(60) {
            window.window_start = now;
            window.count = 0;
        }
        if window.count >= self.policy.max_requests_per_minute {
            return Err(QuartzError::new(
                ErrorClass::QuotaExceeded,
                format!("egress rate limit exceeded for {host}:{port}"),
            ));
        }
        window.count += 1;

        Ok(())
    }

    pub fn check_dns_resolver(&self, resolver: &str) -> QuartzResult<()> {
        if resolver != self.policy.permitted_dns_resolver {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "DNS resolver {resolver} denied; only {} is permitted",
                    self.policy.permitted_dns_resolver
                ),
            ));
        }
        Ok(())
    }

    /// Whether the policy requires loopback destinations to be denied. Callers
    /// that resolve a hostname themselves must re-check the resolved addresses.
    pub fn loopback_denied(&self) -> bool {
        self.policy.deny_host_loopback
    }
}

/// Bounded line reader: an untrusted local peer must not be able to force
/// unbounded allocation in the proxy.
pub(crate) fn read_line_bounded<R: std::io::BufRead>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = std::io::Read::read(reader, &mut byte)?;
        if n == 0 {
            break;
        }
        if line.len() >= max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "proxy header line exceeds limit",
            ));
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn is_loopback_host(host: &str) -> bool {
    let mut name = host.trim().to_ascii_lowercase();
    while name.ends_with('.') {
        name.pop();
    }
    let bare = name.trim_start_matches('[').trim_end_matches(']');
    if bare == "localhost" {
        return true;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
    }
    // getaddrinfo also accepts inet_aton shorthand ("127.1", "0x7f.0.0.1",
    // "0177.0.0.1") and the decimal form; none parse as Rust IP addresses.
    // Names that simply resolve to loopback cannot be checked without DNS.
    let first = bare.split('.').next().unwrap_or("");
    matches!(first, "127" | "0x7f" | "0177") || bare == "2130706433" || bare == "0"
}

/// Real local TCP proxy enforcing `EgressProxyGate` on incoming HTTP/CONNECT requests (§9.2).
pub struct EgressProxyServer {
    gate: EgressProxyGate,
    listener: std::net::TcpListener,
}

impl EgressProxyServer {
    pub fn bind(bind_addr: &str, policy: EgressProxyPolicy) -> QuartzResult<Self> {
        let listener = std::net::TcpListener::bind(bind_addr).map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("bind egress proxy: {e}"))
        })?;
        Ok(Self {
            gate: EgressProxyGate::new(policy),
            listener,
        })
    }

    pub fn local_addr(&self) -> QuartzResult<std::net::SocketAddr> {
        self.listener.local_addr().map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("egress local_addr: {e}"))
        })
    }

    /// Accept and enforce policy on a single HTTP/CONNECT connection.
    pub fn serve_one(&self) -> QuartzResult<()> {
        use std::io::{BufReader, Write};
        let (mut stream, _) = self.listener.accept().map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("accept: {e}"))
        })?;
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string())
        })?);
        let first_line = read_line_bounded(&mut reader, 8192).unwrap_or_default();
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let (host, port) = parse_host_port(target);
        match self.gate.check_request(&host, port, method, first_line.len()) {
            Ok(()) => {
                if method.eq_ignore_ascii_case("CONNECT") {
                    if let Ok(mut upstream) = std::net::TcpStream::connect((host.as_str(), port)) {
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let mut up_clone = upstream.try_clone().ok();
                        let mut st_clone = stream.try_clone().ok();
                        if let (Some(mut u), Some(mut s)) = (up_clone.take(), st_clone.take()) {
                            std::thread::spawn(move || {
                                let _ = std::io::copy(&mut s, &mut u);
                            });
                            let _ = std::io::copy(&mut upstream, &mut stream);
                        }
                    } else {
                        let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    }
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
            }
            Err(err) => {
                let body = format!("{{\"error\":\"{}\"}}", err.message);
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
        Ok(())
    }
}

fn parse_host_port(target: &str) -> (String, u16) {
    let trimmed = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(target);
    let authority = trimmed.split('/').next().unwrap_or(trimmed);
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    let default_port = if target.starts_with("https://") { 443 } else { 80 };
    (authority.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_with_limit(max_requests_per_minute: u32) -> EgressProxyPolicy {
        EgressProxyPolicy {
            max_request_bytes: 1024,
            max_requests_per_minute,
            allow_rules: vec![EgressAllowRule {
                host: "example.com".into(),
                port: 443,
                allowed_methods: ["GET".to_string()].into_iter().collect(),
            }],
            ..EgressProxyPolicy::default()
        }
    }

    #[test]
    fn rate_limit_is_per_minute_not_for_the_lifetime_of_the_process() {
        let gate = EgressProxyGate::new(policy_with_limit(2));
        let start = Instant::now();
        assert!(gate.check_request_at("example.com", 443, "GET", 10, start).is_ok());
        assert!(gate.check_request_at("example.com", 443, "GET", 10, start).is_ok());
        assert!(gate.check_request_at("example.com", 443, "GET", 10, start).is_err());
        let next_minute = start + Duration::from_secs(61);
        assert!(
            gate.check_request_at("example.com", 443, "GET", 10, next_minute).is_ok(),
            "the rate-limit window must reset after a minute"
        );
    }

    #[test]
    fn loopback_denial_covers_address_aliases() {
        for host in [
            "127.0.0.1",
            "127.1",
            "localhost",
            "localhost.",
            "[::1]",
            "::1",
            "::ffff:127.0.0.1",
            "2130706433",
            "0x7f.0.0.1",
            "0.0.0.0",
            "0",
        ] {
            assert!(is_loopback_host(host), "{host} should be treated as local");
        }
        for host in ["example.com", "10.0.0.1", "[::2]", "192.168.1.1"] {
            assert!(!is_loopback_host(host), "{host} should not be treated as local");
        }
    }
}
