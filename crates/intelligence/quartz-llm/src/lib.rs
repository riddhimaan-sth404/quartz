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
        let mut last_err = QuartzError::new(ErrorClass::ResourceUnavailable, "no model providers configured");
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
        let body = serde_json::json!({
            "model": self.model,
            "max_tokens": req.max_tokens,
            "messages": [{"role": "user", "content": req.prompt}],
        });
        let mut cmd = std::process::Command::new("curl");
        cmd.args([
            "-fsS",
            "--max-time",
            &self.timeout_secs.to_string(),
            "-H",
            "Content-Type: application/json",
            "-d",
            &body.to_string(),
        ]);
        if let Some(ref key) = self.api_key {
            cmd.args(["-H", &format!("Authorization: Bearer {key}")]);
        }
        cmd.arg(&self.endpoint);
        let out = cmd.output().map_err(|e| {
            QuartzError::new(ErrorClass::ResourceUnavailable, format!("curl llm invoke: {e}"))
        })?;
        if !out.status.success() {
            return Err(QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!("HTTP model provider error: {}", String::from_utf8_lossy(&out.stderr).trim()),
            ));
        }
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            QuartzError::new(ErrorClass::InvalidInput, format!("invalid model JSON: {e}"))
        })?;
        let content = json["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let in_tok = json["usage"]["prompt_tokens"].as_u64().unwrap_or((req.prompt.len() / 4) as u64) as u32;
        let out_tok = json["usage"]["completion_tokens"].as_u64().unwrap_or((content.len() / 4) as u64) as u32;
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
