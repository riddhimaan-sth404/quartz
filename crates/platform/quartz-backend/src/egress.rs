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

/// Deterministic Rego-subset HTTPS egress rule evaluated by [`RegoHttpsPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegoHttpsRule {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path_prefix: Option<String>,
}

impl RegoHttpsRule {
    fn matches(&self, host: &str, port: u16, method_upper: &str, path: &str) -> bool {
        if let Some(pat) = &self.host
            && !host_matches_pattern(pat, host)
        {
            return false;
        }
        if let Some(expected_port) = self.port
            && port != expected_port
        {
            return false;
        }
        if let Some(expected_method) = &self.method
            && !expected_method.eq_ignore_ascii_case(method_upper)
        {
            return false;
        }
        if let Some(prefix) = &self.path_prefix
            && !path.starts_with(prefix.as_str())
        {
            return false;
        }
        true
    }
}

/// Zero-dependency parser and evaluator for a strict Rego subset governing
/// HTTPS egress (`default allow`, `allow { ... }`, `deny { ... }`).
/// Explicit `deny` rules always win over `allow` rules, and unknown clauses
/// fail closed at parse time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegoHttpsPolicy {
    pub default_allow: bool,
    pub allow_rules: Vec<RegoHttpsRule>,
    pub deny_rules: Vec<RegoHttpsRule>,
}

impl RegoHttpsPolicy {
    pub fn parse(src: &str) -> QuartzResult<Self> {
        let mut default_allow = false;
        let mut allow_rules = Vec::new();
        let mut deny_rules = Vec::new();

        let mut lines = src
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty());

        while let Some(line) = lines.next() {
            if line.starts_with("package ") {
                continue;
            }
            if let Some(val) = line.strip_prefix("default allow =") {
                match val.trim() {
                    "true" => default_allow = true,
                    "false" => default_allow = false,
                    other => {
                        return Err(QuartzError::new(
                            ErrorClass::InvalidInput,
                            format!("invalid Rego default allow value: {other}"),
                        ));
                    }
                }
                continue;
            }
            let (is_deny, rest) = if let Some(r) = line.strip_prefix("deny") {
                (true, r.trim())
            } else if let Some(r) = line.strip_prefix("allow") {
                (false, r.trim())
            } else {
                return Err(QuartzError::new(
                    ErrorClass::InvalidInput,
                    format!("unsupported Rego statement: {line}"),
                ));
            };
            if !rest.starts_with('{') {
                return Err(QuartzError::new(
                    ErrorClass::InvalidInput,
                    format!("expected '{{' after rule head: {line}"),
                ));
            }
            let mut body_parts = Vec::new();
            let after_open = rest[1..].trim();
            if let Some(closed) = after_open.strip_suffix('}') {
                body_parts.push(closed.trim().to_string());
            } else {
                if !after_open.is_empty() {
                    body_parts.push(after_open.to_string());
                }
                let mut found_close = false;
                for inner in lines.by_ref() {
                    if let Some(before_close) = inner.strip_suffix('}') {
                        if !before_close.trim().is_empty() {
                            body_parts.push(before_close.trim().to_string());
                        }
                        found_close = true;
                        break;
                    }
                    body_parts.push(inner.to_string());
                }
                if !found_close {
                    return Err(QuartzError::new(
                        ErrorClass::InvalidInput,
                        "unterminated Rego rule block",
                    ));
                }
            }
            let mut rule = RegoHttpsRule::default();
            for clause in body_parts
                .iter()
                .flat_map(|p| p.split(';'))
                .map(str::trim)
                .filter(|c| !c.is_empty())
            {
                if let Some(v) = clause.strip_prefix("input.host ==") {
                    rule.host = Some(parse_quoted_str(v.trim())?);
                } else if let Some(v) = clause.strip_prefix("input.port ==") {
                    rule.port = Some(v.trim().parse::<u16>().map_err(|_| {
                        QuartzError::new(
                            ErrorClass::InvalidInput,
                            format!("invalid port in Rego: {v}"),
                        )
                    })?);
                } else if let Some(v) = clause.strip_prefix("input.method ==") {
                    rule.method = Some(parse_quoted_str(v.trim())?.to_ascii_uppercase());
                } else if let Some(inner) = clause
                    .strip_prefix("startswith(input.path,")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    rule.path_prefix = Some(parse_quoted_str(inner.trim())?);
                } else {
                    return Err(QuartzError::new(
                        ErrorClass::InvalidInput,
                        format!("unsupported Rego clause: {clause}"),
                    ));
                }
            }
            if is_deny {
                deny_rules.push(rule);
            } else {
                allow_rules.push(rule);
            }
        }

        Ok(Self {
            default_allow,
            allow_rules,
            deny_rules,
        })
    }

    pub fn evaluate(&self, host: &str, port: u16, method: &str, path: &str) -> QuartzResult<()> {
        let method_upper = method.to_ascii_uppercase();
        if self
            .deny_rules
            .iter()
            .any(|r| r.matches(host, port, &method_upper, path))
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "Rego egress policy explicitly denied {method_upper} https://{host}:{port}{path}"
                ),
            ));
        }
        let allowed = self
            .allow_rules
            .iter()
            .any(|r| r.matches(host, port, &method_upper, path));
        if allowed || self.default_allow {
            Ok(())
        } else {
            Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!(
                    "Rego egress policy default-denied {method_upper} https://{host}:{port}{path}"
                ),
            ))
        }
    }
}

fn parse_quoted_str(s: &str) -> QuartzResult<String> {
    if let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        Ok(inner.to_string())
    } else {
        Err(QuartzError::new(
            ErrorClass::InvalidInput,
            format!("expected quoted string in Rego policy, got: {s}"),
        ))
    }
}

fn host_matches_pattern(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let host_lc = host.to_ascii_lowercase();
        let suffix_lc = suffix.to_ascii_lowercase();
        host_lc.ends_with(&format!(".{suffix_lc}")) && host_lc.len() > suffix_lc.len() + 1
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}

/// Deterministic egress proxy gate (§9.2).
#[derive(Debug, Clone)]
pub struct EgressProxyGate {
    policy: EgressProxyPolicy,
    rego: Option<RegoHttpsPolicy>,
    request_counts: Arc<Mutex<HashMap<String, RateWindow>>>,
}

impl EgressProxyGate {
    pub fn new(policy: EgressProxyPolicy) -> Self {
        Self {
            policy,
            rego: None,
            request_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_rego_policy(mut self, rego: RegoHttpsPolicy) -> Self {
        self.rego = Some(rego);
        self
    }

    /// Evaluate an HTTPS request (host, port, method, path, payload size)
    /// against loopback rules, size limits, Rego HTTPS policy (if attached),
    /// allow-list rules, and per-minute rate limits.
    pub fn check_https_request(
        &self,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        payload_bytes: usize,
    ) -> QuartzResult<()> {
        if let Some(rego) = &self.rego {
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
            rego.evaluate(host, port, method, path)?;
            return self.charge_rate_limit(host, port, Instant::now());
        }
        self.check_request(host, port, method, payload_bytes)
    }

    fn charge_rate_limit(&self, host: &str, port: u16, now: Instant) -> QuartzResult<()> {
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
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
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
            QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!("bind egress proxy: {e}"),
            )
        })?;
        Ok(Self {
            gate: EgressProxyGate::new(policy),
            listener,
        })
    }

    pub fn local_addr(&self) -> QuartzResult<std::net::SocketAddr> {
        self.listener.local_addr().map_err(|e| {
            QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!("egress local_addr: {e}"),
            )
        })
    }

    /// Accept and enforce policy on a single HTTP/CONNECT connection.
    pub fn serve_one(&self) -> QuartzResult<()> {
        use std::io::{BufReader, Write};
        let (mut stream, _) = self.listener.accept().map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("accept: {e}"))
        })?;
        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string()))?,
        );
        let first_line = read_line_bounded(&mut reader, 8192).unwrap_or_default();
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let (host, port) = parse_host_port(target);
        match self
            .gate
            .check_request(&host, port, method, first_line.len())
        {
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
    let default_port = if target.starts_with("https://") {
        443
    } else {
        80
    };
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
        assert!(
            gate.check_request_at("example.com", 443, "GET", 10, start)
                .is_ok()
        );
        assert!(
            gate.check_request_at("example.com", 443, "GET", 10, start)
                .is_ok()
        );
        assert!(
            gate.check_request_at("example.com", 443, "GET", 10, start)
                .is_err()
        );
        let next_minute = start + Duration::from_secs(61);
        assert!(
            gate.check_request_at("example.com", 443, "GET", 10, next_minute)
                .is_ok(),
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
            assert!(
                !is_loopback_host(host),
                "{host} should not be treated as local"
            );
        }
    }

    #[test]
    fn rego_https_policy_enforces_wildcard_path_and_explicit_deny() {
        let src = r#"
            package quartz.egress
            default allow = false
            allow {
                input.host == "*.openai.com"
                input.port == 443
                input.method == "POST"
                startswith(input.path, "/v1/")
            }
            deny {
                input.host == "admin.openai.com"
            }
        "#;
        let rego = RegoHttpsPolicy::parse(src).unwrap();
        let gate = EgressProxyGate::new(EgressProxyPolicy::default()).with_rego_policy(rego);

        assert!(
            gate.check_https_request("api.openai.com", 443, "POST", "/v1/chat/completions", 64)
                .is_ok()
        );
        assert!(
            gate.check_https_request("api.openai.com", 443, "GET", "/v1/chat/completions", 64)
                .is_err()
        );
        assert!(
            gate.check_https_request("api.openai.com", 443, "POST", "/admin/keys", 64)
                .is_err()
        );
        assert!(
            gate.check_https_request("admin.openai.com", 443, "POST", "/v1/chat/completions", 64)
                .is_err()
        );
        assert!(
            gate.check_https_request("127.0.0.1", 443, "POST", "/v1/chat/completions", 64)
                .is_err()
        );
        assert!(RegoHttpsPolicy::parse("allow { bogus_clause }").is_err());
    }
}
