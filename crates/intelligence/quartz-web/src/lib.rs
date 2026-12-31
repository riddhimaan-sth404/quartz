//! Phase 7: Policy-controlled web requests and content extraction (§18.2, §22, INV-25).

use quartz_backend::egress::EgressProxyGate;
use quartz_types::{QuartzResult, TrustClass};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebContent {
    pub host: String,
    pub port: u16,
    pub body: String,
    /// All web content is permanently tagged TrustClass::External (INV-25).
    pub trust: TrustClass,
}

pub struct PolicyWebClient {
    egress: EgressProxyGate,
}

impl PolicyWebClient {
    pub fn new(egress: EgressProxyGate) -> Self {
        Self { egress }
    }

    pub fn validate_fetch(&self, host: &str, port: u16, method: &str) -> QuartzResult<()> {
        self.egress.check_request(host, port, method, 0)
    }

    pub fn tag_response(host: impl Into<String>, port: u16, body: impl Into<String>) -> WebContent {
        WebContent {
            host: host.into(),
            port,
            body: body.into(),
            trust: TrustClass::External,
        }
    }

    /// Perform an egress-policy-checked HTTP(S) GET request and extract text content (§18.2, INV-25).
    pub fn fetch_get(&self, host: &str, port: u16, path: &str) -> QuartzResult<WebContent> {
        self.validate_fetch(host, port, "GET")?;
        let scheme = if port == 443 { "https" } else { "http" };
        let norm_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let url = format!("{scheme}://{host}:{port}{norm_path}");
        let out = std::process::Command::new("curl")
            .args(["-fsSL", "--max-time", "15", &url])
            .output()
            .map_err(|e| {
                quartz_types::QuartzError::new(
                    quartz_types::ErrorClass::ResourceUnavailable,
                    format!("web fetch failed: {e}"),
                )
            })?;
        if !out.status.success() {
            return Err(quartz_types::QuartzError::new(
                quartz_types::ErrorClass::ResourceUnavailable,
                format!(
                    "HTTP fetch failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        Ok(Self::tag_response(host, port, strip_html_tags(&raw)))
    }
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}
