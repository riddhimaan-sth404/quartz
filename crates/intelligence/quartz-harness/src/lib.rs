//! Phase 7: Deterministic test harness and explicit replay modes (§24, §35.6).

use quartz_llm::{ModelProvider, ModelRequest, RecordedResponseProvider};
use quartz_types::{ExternalEffectClass, QuartzResult, TrustClass};
use serde::{Deserialize, Serialize};

/// Explicit replay modes (§24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReplayMode {
    EventReconstruction,
    RecordedResponseReplay,
    DeterministicReExecution,
    CounterfactualReExecution,
    AnalysisOnlyReplay,
}

impl ReplayMode {
    /// Ensure external irreversible actions are never blindly re-executed during replay (§24, INV-16).
    pub fn permits_external_effect(self, effect: ExternalEffectClass) -> bool {
        match self {
            Self::EventReconstruction | Self::AnalysisOnlyReplay | Self::RecordedResponseReplay => {
                false
            }
            Self::DeterministicReExecution | Self::CounterfactualReExecution => {
                !matches!(effect, ExternalEffectClass::ExternalIrreversible)
            }
        }
    }
}

pub fn run_recorded_turn(responses: Vec<String>, prompt: &str) -> QuartzResult<String> {
    let provider = RecordedResponseProvider::new("recorded", "mock-v1", responses);
    let resp = provider.infer(&ModelRequest {
        prompt: prompt.to_string(),
        input_trust: TrustClass::Operator,
        max_tokens: 256,
    })?;
    Ok(resp.content)
}
