//! Phase 7: Model provider interface, router, usage accounting,
//! and recorded-response deterministic replay (§22, §24, §49).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use quartz_types::{ErrorClass, QuartzError, QuartzResult, TrustClass};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRequest {
    pub prompt: String,
    pub input_trust: TrustClass,
    pub max_tokens: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelResponse {
    pub provider: String,
    pub model: String,
    pub content: String,
    /// Model output inherits the least-trusted class of any input (§22, INV-25).
    pub output_trust: TrustClass,
    pub input_tokens: u32,
    pub output_tokens: u32,
}

pub trait ModelProvider: Send + Sync {
    fn provider_name(&self) -> &str;
    fn infer(&self, req: &ModelRequest) -> QuartzResult<ModelResponse>;
}

/// Deterministic recorded-response provider for replay tests (§24, §35.6).
#[derive(Clone)]
pub struct RecordedResponseProvider {
    name: String,
    model: String,
    queue: Arc<Mutex<VecDeque<String>>>,
}

impl RecordedResponseProvider {
    pub fn new(name: impl Into<String>, model: impl Into<String>, responses: Vec<String>) -> Self {
        Self {
            name: name.into(),
            model: model.into(),
            queue: Arc::new(Mutex::new(responses.into())),
        }
    }
}

impl ModelProvider for RecordedResponseProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    fn infer(&self, req: &ModelRequest) -> QuartzResult<ModelResponse> {
        let content = self.queue.lock().unwrap().pop_front().ok_or_else(|| {
            QuartzError::new(
                ErrorClass::ReplayUnsafe,
                "recorded response queue exhausted",
            )
        })?;

        Ok(ModelResponse {
            provider: self.name.clone(),
            model: self.model.clone(),
            content,
            output_trust: req.input_trust.combine(TrustClass::Model),
            input_tokens: (req.prompt.len() / 4) as u32,
            output_tokens: 32,
        })
    }
}

/// Usage/cost accounting and budget-bounded router (§22, §49).
pub struct ModelRouter {
    total_tokens_used: u64,
    token_budget: u64,
}

impl ModelRouter {
    pub fn new(token_budget: u64) -> Self {
        Self {
            total_tokens_used: 0,
            token_budget,
        }
    }

    pub fn route(
        &mut self,
        provider: &dyn ModelProvider,
        req: &ModelRequest,
    ) -> QuartzResult<ModelResponse> {
        let est_input = (req.prompt.len() / 4) as u64;
        if self.total_tokens_used >= self.token_budget
            || self.total_tokens_used.saturating_add(est_input) > self.token_budget
        {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                "model router token budget exhausted",
            ));
        }
        let resp = provider.infer(req)?;
        let used = u64::from(resp.input_tokens).saturating_add(u64::from(resp.output_tokens));
        let next_total = self.total_tokens_used.saturating_add(used);
        self.total_tokens_used = next_total;
        if next_total > self.token_budget {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                "model response exceeded router token budget",
            ));
        }
        Ok(resp)
    }

    pub fn total_tokens_used(&self) -> u64 {
        self.total_tokens_used
    }

    /// Route with retries and fallback across ordered providers (§18.2, §22).
    pub fn route_with_fallback(
        &mut self,
        providers: &[&dyn ModelProvider],
        req: &ModelRequest,
        retries_per_provider: usize,
    ) -> QuartzResult<ModelResponse> {
        let mut last_err = QuartzError::new(
            ErrorClass::ResourceUnavailable,
            "no model providers configured",
        );
        for provider in providers {
            for _ in 0..=retries_per_provider {
                match self.route(*provider, req) {
                    Ok(resp) => return Ok(resp),
                    Err(e) => last_err = e,
                }
            }
        }
        Err(last_err)
    }
}

/// Real HTTP OpenAI-compatible provider (e.g. local Ollama / vLLM / API endpoint) (§18.2, §49).
pub struct HttpOpenAiProvider {
    pub name: String,
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout_secs: u64,
}

impl HttpOpenAiProvider {
    pub fn new(
        name: impl Into<String>,
        endpoint: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            endpoint: endpoint.into(),
            model: model.into(),
            api_key,
            timeout_secs: 30,
        }
    }
}

impl ModelProvider for HttpOpenAiProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    fn infer(&self, req: &ModelRequest) -> QuartzResult<ModelResponse> {
        if !(self.endpoint.starts_with("http://") || self.endpoint.starts_with("https://")) {
            return Err(QuartzError::new(
                ErrorClass::InvalidInput,
                "model endpoint must be an http(s) URL",
            ));
        }
        let body = serde_json::json!({
            "model": self.model,
            "max_tokens": req.max_tokens,
            "messages": [{"role": "user", "content": req.prompt}],
        });
        // Never put secrets or prompt content in argv: /proc/<pid>/cmdline is
        // readable by other local processes. Use private temp files instead.
        static REQUEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = REQUEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!("quartz-llm-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| {
            QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!("llm temp dir: {e}"),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let body_path = dir.join(format!("body-{seq}"));
        let mut body_file = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&body_path).map_err(|e| {
                QuartzError::new(ErrorClass::ResourceUnavailable, format!("llm body: {e}"))
            })?
        };
        std::io::Write::write_all(&mut body_file, body.to_string().as_bytes()).map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("llm body: {e}"))
        })?;
        drop(body_file);
        let header_path = self.api_key.as_ref().map(|key| {
            let path = dir.join(format!("header-{seq}"));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            if let Ok(mut file) = options.open(&path) {
                let _ = std::io::Write::write_all(
                    &mut file,
                    format!("Authorization: Bearer {key}\n").as_bytes(),
                );
            }
            path
        });

        let mut cmd = std::process::Command::new("curl");
        cmd.args([
            "-fsS",
            "--max-time",
            &self.timeout_secs.to_string(),
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            &format!("@{}", body_path.display()),
        ]);
        if let Some(ref header) = header_path {
            cmd.args(["-H", &format!("@{}", header.display())]);
        }
        cmd.arg("--url").arg(&self.endpoint);
        let out = cmd.output();
        let _ = std::fs::remove_file(&body_path);
        if let Some(header) = header_path {
            let _ = std::fs::remove_file(header);
        }
        let out = out.map_err(|e| {
            QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!("curl llm invoke: {e}"),
            )
        })?;
        if !out.status.success() {
            return Err(QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!(
                    "HTTP model provider error: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            QuartzError::new(ErrorClass::InvalidInput, format!("invalid model JSON: {e}"))
        })?;
        let content = json["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let in_tok = json["usage"]["prompt_tokens"]
            .as_u64()
            .unwrap_or((req.prompt.len() / 4) as u64) as u32;
        let out_tok = json["usage"]["completion_tokens"]
            .as_u64()
            .unwrap_or((content.len() / 4) as u64) as u32;
        Ok(ModelResponse {
            provider: self.name.clone(),
            model: self.model.clone(),
            content,
            output_trust: req.input_trust.combine(TrustClass::Model),
            input_tokens: in_tok,
            output_tokens: out_tok,
        })
    }
}
