//! Phase 7: Structured inter-agent communication protocol (§20).

use chrono::{DateTime, Utc};
use quartz_types::{AgentId, ApiVersion, ContractId, TrustClass};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageKind {
    Task,
    Finding,
    Hypothesis,
    Evidence,
    Patch,
    Review,
    Question,
    Decision,
    Result,
}

/// Typed inter-agent message (§20). Sending a message never grants workspace/memory access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMessage {
    pub id: Uuid,
    pub schema_version: ApiVersion,
    pub sender: AgentId,
    pub recipient: AgentId,
    pub contract_id: Option<ContractId>,
    pub kind: MessageKind,
    pub trust: TrustClass,
    pub payload: serde_json::Value,
    pub sent_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Bounded in-process inter-agent message bus with expiry and trust tracking (§18.2, §20).
#[derive(Default)]
pub struct MessageBus {
    inboxes: std::collections::HashMap<AgentId, Vec<AgentMessage>>,
    delivered_log: Vec<Uuid>,
}

impl MessageBus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn send(&mut self, msg: AgentMessage) -> quartz_types::QuartzResult<()> {
        if let Some(exp) = msg.expires_at
            && Utc::now() > exp
        {
            return Err(quartz_types::QuartzError::new(
                quartz_types::ErrorClass::DeadlineExceeded,
                "cannot send expired agent message",
            ));
        }
        self.delivered_log.push(msg.id);
        self.inboxes.entry(msg.recipient).or_default().push(msg);
        Ok(())
    }

    pub fn drain_inbox(&mut self, recipient: AgentId) -> Vec<AgentMessage> {
        let now = Utc::now();
        self.inboxes
            .remove(&recipient)
            .unwrap_or_default()
            .into_iter()
            .filter(|m| m.expires_at.is_none_or(|exp| now <= exp))
            .collect()
    }

    pub fn delivered_count(&self) -> usize {
        self.delivered_log.len()
    }
}
