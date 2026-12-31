//! Authenticated local IPC/API contracts (§8.4, §37, INV-03).

#[cfg(target_os = "linux")]
pub mod ipc_linux;

use chrono::{DateTime, Utc};
use quartz_backend::{BackendCapabilities, DomainSpec, ExecutionSpec, ObservedDomainState};
use quartz_domain::{DomainRecord, ReconciliationOutcome};
use quartz_identity::PeerCredentials;
use quartz_policy::{CapabilityOp, CapabilityToken};
use quartz_resource::ResourceMetrics;
use quartz_types::{
    ApiVersion, CommandId, CorrelationId, DomainId, ErrorClass, ExecutionId, ObjectGeneration,
    PrincipalId, QuartzError, QuartzResult,
};
use serde::{Deserialize, Serialize};

/// Typed platform operations; arbitrary shell strings are prohibited (§8.4, §33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlatformOperation {
    ProbeCapabilities,
    CreateDomain {
        spec: DomainSpec,
    },
    StartExecution {
        domain_id: DomainId,
        expected_generation: ObjectGeneration,
        exec_spec: ExecutionSpec,
    },
    InspectDomain {
        domain_id: DomainId,
    },
    SuspendDomain {
        domain_id: DomainId,
        expected_generation: ObjectGeneration,
    },
    ResumeDomain {
        domain_id: DomainId,
        expected_generation: ObjectGeneration,
    },
    DestroyDomain {
        domain_id: DomainId,
        expected_generation: Option<ObjectGeneration>,
    },
    ReconcileDomain {
        domain_id: DomainId,
    },
    CollectMetrics {
        domain_id: DomainId,
    },
    QuarantineDomain {
        domain_id: DomainId,
    },
    SnapshotDomain {
        domain_id: DomainId,
        label: String,
    },
    RestoreDomain {
        domain_id: DomainId,
        label: String,
    },
    ListDomains,
    ListEvents {
        limit: usize,
    },
    VerifyAudit,
    QueryCommand {
        idempotency_key: String,
    },
}

impl PlatformOperation {
    /// Map each operation to the required capability operation (§8.2, INV-04).
    pub fn required_capability(&self) -> Option<CapabilityOp> {
        match self {
            Self::ProbeCapabilities
            | Self::ListDomains
            | Self::ListEvents { .. }
            | Self::VerifyAudit
            | Self::QueryCommand { .. } => None,
            Self::CreateDomain { .. } => Some(CapabilityOp::DomainCreate),
            Self::StartExecution { .. } => Some(CapabilityOp::DomainStart),
            Self::InspectDomain { .. }
            | Self::ReconcileDomain { .. }
            | Self::CollectMetrics { .. } => Some(CapabilityOp::DomainInspect),
            Self::SuspendDomain { .. } | Self::QuarantineDomain { .. } => {
                Some(CapabilityOp::DomainSuspend)
            }
            Self::ResumeDomain { .. }
            | Self::SnapshotDomain { .. }
            | Self::RestoreDomain { .. } => Some(CapabilityOp::DomainResume),
            Self::DestroyDomain { .. } => Some(CapabilityOp::DomainDestroy),
        }
    }

    pub fn target_domain(&self) -> Option<DomainId> {
        match self {
            Self::StartExecution { domain_id, .. }
            | Self::InspectDomain { domain_id }
            | Self::SuspendDomain { domain_id, .. }
            | Self::ResumeDomain { domain_id, .. }
            | Self::DestroyDomain { domain_id, .. }
            | Self::ReconcileDomain { domain_id }
            | Self::CollectMetrics { domain_id }
            | Self::QuarantineDomain { domain_id }
            | Self::SnapshotDomain { domain_id, .. }
            | Self::RestoreDomain { domain_id, .. } => Some(*domain_id),
            _ => None,
        }
    }

    pub fn target_generation(&self) -> Option<ObjectGeneration> {
        match self {
            Self::StartExecution {
                expected_generation,
                ..
            }
            | Self::SuspendDomain {
                expected_generation,
                ..
            }
            | Self::ResumeDomain {
                expected_generation,
                ..
            } => Some(*expected_generation),
            Self::DestroyDomain {
                expected_generation,
                ..
            } => *expected_generation,
            _ => None,
        }
    }

    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::CreateDomain { .. }
                | Self::StartExecution { .. }
                | Self::SuspendDomain { .. }
                | Self::ResumeDomain { .. }
                | Self::DestroyDomain { .. }
                | Self::ReconcileDomain { .. }
                | Self::QuarantineDomain { .. }
                | Self::SnapshotDomain { .. }
                | Self::RestoreDomain { .. }
        )
    }
}

/// Authenticated local IPC request envelope (§8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiRequest {
    pub schema_version: ApiVersion,
    pub request_id: CommandId,
    pub correlation_id: CorrelationId,
    pub idempotency_key: Option<String>,
    pub peer: PeerCredentials,
    pub principal_id: PrincipalId,
    pub execution_id: Option<ExecutionId>,
    pub token: Option<CapabilityToken>,
    pub operation: PlatformOperation,
    pub deadline: Option<DateTime<Utc>>,
    pub human_approved: bool,
}

impl ApiRequest {
    /// Fail-closed validation of schema version, deadline, and OS peer liveness (§8.4, INV-03).
    pub fn validate_envelope(&self) -> QuartzResult<()> {
        if !self.schema_version.is_compatible_with(&ApiVersion::CURRENT) {
            return Err(QuartzError::new(
                ErrorClass::SchemaVersionUnsupported,
                format!(
                    "unsupported schema version {}; server supports {}",
                    self.schema_version,
                    ApiVersion::CURRENT
                ),
            )
            .with_correlation(self.correlation_id));
        }

        if let Some(deadline) = self.deadline
            && Utc::now() > deadline
        {
            return Err(QuartzError::new(
                ErrorClass::DeadlineExceeded,
                "request deadline exceeded before execution",
            )
            .with_correlation(self.correlation_id));
        }

        self.peer.validate_live()?;
        Ok(())
    }
}

/// Typed platform API response (§8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiResponse {
    Capabilities(BackendCapabilities),
    Domain(DomainRecord),
    DomainObserved(ObservedDomainState),
    Domains(Vec<DomainRecord>),
    Events(Vec<quartz_audit::AuditEventEnvelope>),
    AuditStatus {
        events: usize,
        head_hash: String,
        verified: bool,
    },
    Reconciled {
        domain: DomainRecord,
        outcome: ReconciliationOutcome,
    },
    Metrics(ResourceMetrics),
    CommandStatus {
        command_id: CommandId,
        status: String,
    },
}

/// Public diagnostics returned once per authenticated connection.
#[derive(Debug, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub api_version: ApiVersion,
    pub peer_uid: u32,
    pub backend: BackendCapabilities,
}

pub fn diagnostics_socket() -> std::path::PathBuf {
    std::env::var_os("QUARTZ_DIAGNOSTICS_SOCKET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/run/quartz/status.sock".into())
}

/// Project requests carry no principal field. The server authenticates the Unix peer.
#[derive(Debug, Serialize, Deserialize)]
pub enum ProjectOperation {
    Create {
        request_id: quartz_types::ProjectId,
        name: String,
    },
    List {
        after: Option<quartz_types::ProjectId>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProjectRequest {
    pub api_version: ApiVersion,
    pub operation: ProjectOperation,
}

pub fn project_socket() -> std::path::PathBuf {
    diagnostics_socket().with_file_name("projects.sock")
}

/// Client envelope sent over `platform.sock`; `quartzd` binds `PeerCredentials` via `SO_PEERCRED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformClientEnvelope {
    pub schema_version: ApiVersion,
    pub idempotency_key: Option<String>,
    pub operation: PlatformOperation,
    pub human_approved: bool,
}

pub fn platform_socket() -> std::path::PathBuf {
    diagnostics_socket().with_file_name("platform.sock")
}
