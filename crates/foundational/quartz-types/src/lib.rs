//! Foundational typed identifiers, canonical error taxonomy, trust classes,
//! and schema versioning for Quartz (§33, §37, Appendix C).
//!
//! No side effects or platform I/O are permitted in this crate (§32).

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use uuid::Uuid;

macro_rules! define_typed_id {
    ($(#[$meta:meta])* $name:ident, $prefix:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Mint a new unique time-ordered identifier (UUIDv7).
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// Construct from a known UUID.
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Return the underlying UUID.
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// Parse from a hyphenated UUID string (with or without `<prefix>_`).
            pub fn parse(s: &str) -> Result<Self, uuid::Error> {
                let raw = s.strip_prefix(concat!($prefix, "_")).unwrap_or(s);
                Uuid::parse_str(raw).map(Self)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}_{}", $prefix, self.0)
            }
        }
    };
}

define_typed_id!(
    /// Immutable, globally unique identity for a persistent autonomous agent (§17.1).
    AgentId, "agt"
);
define_typed_id!(
    /// Unique identity for one bounded run/attempt of an agent or task (§17.1).
    ExecutionId, "exe"
);
define_typed_id!(
    /// Identity of a specific declarative architecture version (§17.1).
    ArchitectureId, "arch"
);
define_typed_id!(
    /// Authenticated security principal participating in platform operations (§5.1).
    PrincipalId, "pri"
);
define_typed_id!(
    /// Unique lifecycle-managed execution, authority, and resource boundary (§5.2).
    DomainId, "dom"
);
define_typed_id!(
    /// Managed project/task working area (§5.5).
    WorkspaceId, "wks"
);
define_typed_id!(
    /// Stable identity of a project coordination record (§5.6).
    ProjectId, "prj"
);
define_typed_id!(
    /// Unique durable event record identifier (§15.2).
    EventId, "evt"
);
define_typed_id!(
    /// Unique request/command identifier (§8.4, §15.3).
    CommandId, "cmd"
);
define_typed_id!(
    /// Immutable published system or environment generation identifier (§5.8).
    GenerationId, "gen"
);
define_typed_id!(
    /// Immutable or versioned artifact identifier (§5.7).
    ArtifactId, "art"
);
define_typed_id!(
    /// Multi-step platform transaction identifier (§5.9).
    TransactionId, "tx"
);
define_typed_id!(
    /// Bounded delegation contract identifier (§17.13).
    ContractId, "ctr"
);
define_typed_id!(
    /// Captured point-in-time state snapshot identifier (§5.10).
    SnapshotId, "snp"
);
define_typed_id!(
    /// Capability grant/token identifier (§10).
    GrantId, "grt"
);
define_typed_id!(
    /// Cross-boundary correlation identifier linking platform and runtime (§15.1).
    CorrelationId, "cor"
);

/// Monotonic fencing generation counter for optimistic concurrency on mutable objects (§1.6, §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectGeneration(pub u64);

impl ObjectGeneration {
    pub const INITIAL: Self = Self(1);

    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Monotonically increasing revocation epoch (§8.3, §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RevocationEpoch(pub u64);

impl RevocationEpoch {
    pub const INITIAL: Self = Self(1);

    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Platform API semantic version (§8.4, §37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiVersion {
    pub major: u16,
    pub minor: u16,
}

impl ApiVersion {
    pub const CURRENT: Self = Self { major: 0, minor: 1 };

    pub const fn is_compatible_with(&self, supported: &Self) -> bool {
        self.major == supported.major && self.minor <= supported.minor
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}", self.major, self.minor)
    }
}

/// Three-tier privilege separation model (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PrivilegeTier {
    /// Unprivileged orchestrator (`quartzd`), runtime, CLI/desktop clients.
    T0,
    /// Policy service: signs capability tokens and compiled policy bundles; no host privilege.
    T1,
    /// Privileged helper: narrow typed Linux operations; accepts signed bundles from T1 only.
    T2,
}

/// Requested Domain security tier (§10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecurityTier {
    /// Lab/red-team or explicit degraded mode with acknowledged missing controls.
    Degraded,
    /// Standard rootless container isolation (namespaces, cgroups v2, seccomp, netns).
    Standard,
    /// Strict isolation requiring full LSM/seccomp/netns/canary verification.
    Strict,
}

/// Honest per-control enforcement status (§9.1, §10.1, INV-11, INV-22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ControlEnforcement {
    Enforced,
    Degraded,
    Unsupported,
}

/// Context trust/taint classification (§22, INV-25).
/// Ordered from highest trust (`Platform`) to lowest trust (`Model`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustClass {
    /// Signed operator-authored policy.
    Platform = 4,
    /// Authenticated human input.
    Operator = 3,
    /// Artifact/result confirmed by deterministic checks.
    Verified = 2,
    /// Web content, third-party data, outside-workspace files, other agents' free text.
    External = 1,
    /// Model output (inherits least-trusted input).
    Model = 0,
}

impl TrustClass {
    /// Model output inherits the least-trusted class of any input that informed it (§22).
    pub fn combine(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

/// Authoritative state classification (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StateClass {
    System,
    Domain,
    Environment,
    Application,
    Workspace,
    User,
    ExternalShared,
    Derived,
}

/// External effect classification for replay and recovery semantics (§14.6, INV-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExternalEffectClass {
    LocalReversible,
    LocalCompensatable,
    ExternalIdempotent,
    ExternalIrreversible,
}

/// Canonical machine-readable error classes (Appendix C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorClass {
    Unauthenticated,
    Unauthorized,
    CapabilityMissing,
    CapabilityExpired,
    CapabilityRevoked,
    DelegationInvalid,
    ObjectNotFound,
    ObjectConflict,
    InvalidTransition,
    CommandStale,
    GenerationMismatch,
    UnsupportedBackendCapability,
    SecurityProfileUnsatisfied,
    SecurityDegraded,
    PolicyCompilationFailed,
    ResourceUnavailable,
    BudgetExceeded,
    QuotaExceeded,
    DeadlineExceeded,
    InvalidInput,
    SchemaVersionUnsupported,
    ArtifactIntegrityFailed,
    ProvenanceInsufficient,
    OperationTimedOut,
    OperationCancelled,
    OperationPartiallyCompleted,
    CompensationFailed,
    RecoveryRequired,
    BackendUnavailable,
    ProcessContainmentFailed,
    CleanupIncomplete,
    SnapshotInconsistent,
    RestoreConflict,
    ExternalEffectUncertain,
    ReplayUnsafe,
    VerificationFailed,
    PromotionDenied,
}

/// Structured, secret-free error type used across Quartz APIs (Appendix C).
#[derive(Debug, Clone, Error, Serialize, Deserialize)]
#[error("[{class:?}] {message}")]
pub struct QuartzError {
    pub class: ErrorClass,
    pub message: String,
    pub object_id: Option<String>,
    pub correlation_id: Option<CorrelationId>,
}

impl QuartzError {
    pub fn new(class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
            object_id: None,
            correlation_id: None,
        }
    }

    pub fn with_object(mut self, object_id: impl Into<String>) -> Self {
        self.object_id = Some(object_id.into());
        self
    }

    pub fn with_correlation(mut self, correlation_id: CorrelationId) -> Self {
        self.correlation_id = Some(correlation_id);
        self
    }
}

pub type QuartzResult<T> = Result<T, QuartzError>;

impl ErrorClass {
    /// A short, non-technical suggestion shown after an error message so
    /// people know what to do next (Appendix C).
    pub fn hint(self) -> &'static str {
        use ErrorClass::*;
        match self {
            Unauthenticated => {
                "Check that your session is active and that you are using the right account."
            }
            Unauthorized => {
                "This action is not permitted for your account. Ask an administrator if you need it."
            }
            CapabilityMissing => {
                "Request access to this action first; the operation needs a capability you do not hold."
            }
            CapabilityExpired | CapabilityRevoked => {
                "The permission for this action is no longer valid. Retry the action to get a fresh grant."
            }
            DelegationInvalid => {
                "The delegated permission could not be verified. Ask the issuer to create it again."
            }
            ObjectNotFound => {
                "The object may have been removed, or the identifier may be wrong. Refresh and try again."
            }
            ObjectConflict => {
                "Something else changed this object first. Refresh, then retry with the current state."
            }
            InvalidTransition => {
                "This action is not possible in the object's current state. Refresh to see the latest state."
            }
            CommandStale => {
                "The object changed since you loaded it. Refresh and repeat the action."
            }
            GenerationMismatch => "You are acting on an outdated version. Refresh and try again.",
            UnsupportedBackendCapability => {
                "This machine's kernel or backend does not provide the required feature."
            }
            SecurityProfileUnsatisfied => {
                "The requested isolation level cannot be provided here. Choose a lower tier or allow a degraded profile."
            }
            SecurityDegraded => {
                "Isolation is degraded. Review the Isolation page in the Security Center before sensitive work."
            }
            PolicyCompilationFailed => {
                "The policy could not be compiled. Check the configuration for invalid values."
            }
            ResourceUnavailable => "A resource is busy or missing. Close other work and try again.",
            BudgetExceeded | QuotaExceeded => {
                "You have reached a limit. Free up resources or raise the limit, then retry."
            }
            DeadlineExceeded | OperationTimedOut => {
                "The operation took too long. Check the connection and try again."
            }
            InvalidInput => "Check the values you entered and try again.",
            SchemaVersionUnsupported => "Update the client and server so their API versions match.",
            ArtifactIntegrityFailed => {
                "Content did not match its expected digest. Treat it as corrupted and download or rebuild it."
            }
            ProvenanceInsufficient => {
                "The artifact lacks a trusted origin. Publish it through a signed build first."
            }
            OperationCancelled => "The operation was cancelled; nothing further happened.",
            OperationPartiallyCompleted => {
                "Some steps succeeded. Review the object's state before retrying."
            }
            CompensationFailed => "Undoing the failed operation also failed. Recovery is required.",
            RecoveryRequired => {
                "The system needs a recovery pass before it can continue. Check the Security Center."
            }
            BackendUnavailable => {
                "The underlying service is not available. Start it and try again."
            }
            ProcessContainmentFailed => {
                "A process could not be contained. Check the Domains page for what was stopped."
            }
            CleanupIncomplete => {
                "Some resources were left behind. They are reported so they can be cleaned up."
            }
            SnapshotInconsistent => {
                "The snapshot does not match the current state. Take a fresh one."
            }
            RestoreConflict => {
                "The snapshot belongs to a different object or state. Pick a matching snapshot."
            }
            ExternalEffectUncertain => {
                "An outside system may or may not have received the change. Check it before retrying."
            }
            ReplayUnsafe => {
                "This action cannot be safely replayed. Review the original outcome first."
            }
            VerificationFailed => {
                "Independent verification did not pass. Review the evidence before promoting anything."
            }
            PromotionDenied => "The gate for this promotion is not satisfied yet.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_hints_are_actionable_and_shared_where_the_fix_is_the_same() {
        assert!(
            ErrorClass::CapabilityRevoked
                .hint()
                .contains("no longer valid")
        );
        assert!(ErrorClass::QuotaExceeded.hint().contains("limit"));
        assert_eq!(
            ErrorClass::BudgetExceeded.hint(),
            ErrorClass::QuotaExceeded.hint()
        );
        assert_eq!(
            ErrorClass::DeadlineExceeded.hint(),
            ErrorClass::OperationTimedOut.hint()
        );
        assert_ne!(
            ErrorClass::Unauthorized.hint(),
            ErrorClass::BackendUnavailable.hint()
        );
    }
}
