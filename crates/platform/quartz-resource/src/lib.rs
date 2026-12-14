//! Resource budgets, hierarchical narrowing, scheduling profiles, and
//! non-authoritative resource metrics (§11, §15.4, INV-09, INV-14).

use chrono::{DateTime, Utc};
use quartz_types::{DomainId, ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

/// Hard platform-enforced resource budget for a Domain or Execution (§11.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudget {
    /// CPU quota in millicores (1000 = 1 full core).
    pub cpu_millicores: u32,
    /// Hard memory limit in bytes (`memory.max` in cgroups v2).
    pub memory_bytes: u64,
    /// Maximum process/thread count (`pids.max` in cgroups v2).
    pub max_pids: u32,
    /// Storage quota in bytes.
    pub storage_bytes: u64,
    /// Optional I/O bandwidth limit in bytes/sec.
    pub io_bps: Option<u64>,
    /// Wall-clock execution limit in seconds.
    pub wall_clock_secs: u64,
    /// Optional runtime model token budget.
    pub model_tokens_limit: Option<u64>,
    /// Optional runtime tool-call limit.
    pub tool_calls_limit: Option<u32>,
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            cpu_millicores: 1000,
            memory_bytes: 512 * 1024 * 1024, // 512 MiB
            max_pids: 64,
            storage_bytes: 1024 * 1024 * 1024, // 1 GiB
            io_bps: None,
            wall_clock_secs: 300,
            model_tokens_limit: Some(100_000),
            tool_calls_limit: Some(100),
        }
    }
}

impl ResourceBudget {
    /// Hierarchical budget check: a child workload MUST NOT exceed its parent's effective budget (§11.1, INV-09).
    pub fn validate_child_request(&self, child: &Self) -> QuartzResult<()> {
        if child.cpu_millicores > self.cpu_millicores {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                format!(
                    "requested cpu_millicores {} exceeds parent budget {}",
                    child.cpu_millicores, self.cpu_millicores
                ),
            ));
        }
        if child.memory_bytes > self.memory_bytes {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                format!(
                    "requested memory_bytes {} exceeds parent budget {}",
                    child.memory_bytes, self.memory_bytes
                ),
            ));
        }
        if child.max_pids > self.max_pids {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                format!(
                    "requested max_pids {} exceeds parent budget {}",
                    child.max_pids, self.max_pids
                ),
            ));
        }
        if child.storage_bytes > self.storage_bytes {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                format!(
                    "requested storage_bytes {} exceeds parent budget {}",
                    child.storage_bytes, self.storage_bytes
                ),
            ));
        }
        if child.wall_clock_secs > self.wall_clock_secs {
            return Err(QuartzError::new(
                ErrorClass::BudgetExceeded,
                format!(
                    "requested wall_clock_secs {} exceeds parent budget {}",
                    child.wall_clock_secs, self.wall_clock_secs
                ),
            ));
        }
        if let Some(parent_io) = self.io_bps {
            match child.io_bps {
                Some(child_io) if child_io <= parent_io => {}
                _ => {
                    return Err(QuartzError::new(
                        ErrorClass::BudgetExceeded,
                        "child io_bps must not exceed or remove parent io_bps limit",
                    ));
                }
            }
        }
        if let Some(parent_tokens) = self.model_tokens_limit {
            match child.model_tokens_limit {
                Some(child_tokens) if child_tokens <= parent_tokens => {}
                _ => {
                    return Err(QuartzError::new(
                        ErrorClass::BudgetExceeded,
                        "child model_tokens_limit exceeds or removes parent limit",
                    ));
                }
            }
        }
        if let Some(parent_calls) = self.tool_calls_limit {
            match child.tool_calls_limit {
                Some(child_calls) if child_calls <= parent_calls => {}
                _ => {
                    return Err(QuartzError::new(
                        ErrorClass::BudgetExceeded,
                        "child tool_calls_limit exceeds or removes parent limit",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// User-facing scheduling profiles (§11.2, §29).
/// Tune allocation priority without ever bypassing hard limits or safety policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SchedulingProfile {
    QuartzPriority,
    Balanced,
    DevelopmentFocused,
    DesktopFocused,
    GamingInteractive,
}

/// High-frequency resource metrics (§15.4, INV-14).
/// Metrics are strictly observational and cannot mutate lifecycle or policy state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceMetrics {
    pub domain_id: DomainId,
    pub sampled_at: DateTime<Utc>,
    pub cpu_usage_us: u64,
    pub memory_current_bytes: u64,
    pub pids_current: u32,
}
