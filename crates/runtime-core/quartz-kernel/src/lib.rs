//! Phase 6: Runtime kernel — AgentInstance lifecycle, Goal/Task state,
//! runtime Checkpoints, and separate RuntimeEvents stream (§17.4–§17.6, §48, INV-07, INV-17).

use chrono::{DateTime, Utc};
use quartz_audit::{AuditChain, EventAuthority};
use quartz_compiler::CompiledArch;
use quartz_types::{
    AgentId, ArchitectureId, CorrelationId, DomainId, ErrorClass, ExecutionId, ObjectGeneration,
    QuartzError, QuartzResult, RevocationEpoch, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Runtime AgentInstance lifecycle (§17.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentStatus {
    Created,
    Ready,
    Running,
    Waiting,
    Suspended,
    Terminated,
}

impl AgentStatus {
    pub fn can_transition_to(self, next: Self) -> bool {
        use AgentStatus::*;
        matches!(
            (self, next),
            (Created, Ready)
                | (Ready, Running)
                | (Running, Waiting)
                | (Waiting, Running)
                | (Running, Suspended)
                | (Suspended, Running)
                | (Ready | Running | Waiting | Suspended, Terminated)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Goal {
    pub id: Uuid,
    pub description: String,
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub id: Uuid,
    pub goal_id: Uuid,
    pub title: String,
    pub status: TaskStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskStatus {
    Pending,
    InProgress,
    Blocked,
    Completed,
    Failed,
    Cancelled,
}

/// Persistent agent identity record; outlives individual executions (§17.1, INV-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentAgent {
    pub agent_id: AgentId,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub execution_history: Vec<ExecutionId>,
}

impl PersistentAgent {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            agent_id: AgentId::new(),
            name: name.into(),
            created_at: Utc::now(),
            execution_history: Vec::new(),
        }
    }
}

/// Runtime Checkpoint (§17.6): references platform state without owning it or storing grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCheckpoint {
    pub id: Uuid,
    pub agent_id: AgentId,
    pub execution_id: ExecutionId,
    pub architecture_id: ArchitectureId,
    pub domain_id: DomainId,
    pub domain_generation: ObjectGeneration,
    pub workspace_id: WorkspaceId,
    pub runtime_event_cursor: usize,
    pub goal_stack: Vec<Goal>,
    pub created_at: DateTime<Utc>,
}

/// Live agent execution context (§17.4).
pub struct AgentInstance {
    pub agent_id: AgentId,
    pub execution_id: ExecutionId,
    pub compiled_arch: CompiledArch,
    pub domain_id: DomainId,
    pub domain_generation: ObjectGeneration,
    pub workspace_id: WorkspaceId,
    pub status: AgentStatus,
    pub goals: Vec<Goal>,
    pub tasks: Vec<Task>,
    pub runtime_events: AuditChain,
}

impl AgentInstance {
    pub fn spawn(
        agent: &mut PersistentAgent,
        compiled_arch: CompiledArch,
        domain_id: DomainId,
        domain_generation: ObjectGeneration,
        workspace_id: WorkspaceId,
    ) -> Self {
        let execution_id = ExecutionId::new();
        agent.execution_history.push(execution_id);

        Self {
            agent_id: agent.agent_id,
            execution_id,
            compiled_arch,
            domain_id,
            domain_generation,
            workspace_id,
            status: AgentStatus::Created,
            goals: Vec::new(),
            tasks: Vec::new(),
            // Separate event authority from PlatformAudit (§15.1)
            runtime_events: AuditChain::new(EventAuthority::RuntimeEvents),
        }
    }

    pub fn transition(&mut self, next: AgentStatus) -> QuartzResult<()> {
        if !self.status.can_transition_to(next) {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!("invalid runtime transition {:?} -> {:?}", self.status, next),
            ));
        }
        self.status = next;
        Ok(())
    }

    /// Create a runtime checkpoint at the current event cursor (§17.6).
    /// Checkpoints carry NO capability grants (INV-17).
    pub fn checkpoint(&self) -> RuntimeCheckpoint {
        RuntimeCheckpoint {
            id: Uuid::now_v7(),
            agent_id: self.agent_id,
            execution_id: self.execution_id,
            architecture_id: self.compiled_arch.architecture_id,
            domain_id: self.domain_id,
            domain_generation: self.domain_generation,
            workspace_id: self.workspace_id,
            runtime_event_cursor: self.runtime_events.len(),
            goal_stack: self.goals.clone(),
            created_at: Utc::now(),
        }
    }

    /// Validate resume from checkpoint against current platform revocation epoch (INV-17).
    pub fn validate_resume(
        checkpoint: &RuntimeCheckpoint,
        token_epoch: RevocationEpoch,
        current_platform_epoch: RevocationEpoch,
    ) -> QuartzResult<()> {
        let _ = checkpoint;
        if token_epoch != current_platform_epoch {
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "cannot resume checkpoint with obsolete revocation epoch; grants must be reissued",
            ));
        }
        Ok(())
    }

    /// Add a goal and top-level task to the instance.
    pub fn enqueue_goal(&mut self, description: impl Into<String>) -> Uuid {
        let gid = Uuid::now_v7();
        self.goals.push(Goal {
            id: gid,
            description: description.into(),
            completed: false,
        });
        gid
    }

    pub fn enqueue_task(&mut self, goal_id: Uuid, title: impl Into<String>) -> Uuid {
        let tid = Uuid::now_v7();
        self.tasks.push(Task {
            id: tid,
            goal_id,
            title: title.into(),
            status: TaskStatus::Pending,
        });
        tid
    }

    /// Execute one scheduler turn over pending tasks (§17.2, §18.1, §48).
    pub fn run_turn<F>(&mut self, mut executor: F) -> QuartzResult<Option<RuntimeCheckpoint>>
    where
        F: FnMut(&Task) -> QuartzResult<()>,
    {
        if self.status == AgentStatus::Created {
            self.transition(AgentStatus::Ready)?;
        }
        if self.status == AgentStatus::Ready {
            self.transition(AgentStatus::Running)?;
        }
        if self.status != AgentStatus::Running {
            return Err(QuartzError::new(
                ErrorClass::InvalidTransition,
                format!("cannot run turn in state {:?}", self.status),
            ));
        }
        if let Some(task) = self
            .tasks
            .iter_mut()
            .find(|t| t.status == TaskStatus::Pending)
        {
            task.status = TaskStatus::InProgress;
            match executor(task) {
                Ok(()) => {
                    task.status = TaskStatus::Completed;
                }
                Err(err) => {
                    task.status = TaskStatus::Failed;
                    self.transition(AgentStatus::Terminated)?;
                    return Err(err);
                }
            }
        }
        if !self.tasks.is_empty() && self.tasks.iter().all(|t| t.status == TaskStatus::Completed) {
            for g in &mut self.goals {
                g.completed = true;
            }
            self.transition(AgentStatus::Terminated)?;
        }
        Ok(Some(self.checkpoint()))
    }

    /// Cancel all pending/in-progress tasks and transition to Terminated.
    pub fn cancel(&mut self) -> QuartzResult<()> {
        for task in &mut self.tasks {
            if matches!(
                task.status,
                TaskStatus::Pending | TaskStatus::InProgress | TaskStatus::Blocked
            ) {
                task.status = TaskStatus::Cancelled;
            }
        }
        if self.status == AgentStatus::Created {
            self.transition(AgentStatus::Ready)?;
        }
        self.transition(AgentStatus::Terminated)
    }
}

pub type KernelCorrelation = CorrelationId;
