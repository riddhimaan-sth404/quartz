//! Active process & cgroup monitor for agent root-escalation and escape detection.
//!
//! Tracks live agent processes by `(pid, starttime_ticks)` from `domain-<uuid>` cgroups
//! and their descendant lineage so that:
//! - An agent process (or descendant) that gains host `uid=0`/`euid=0` or escapes its
//!   `domain-<uuid>` cgroup is still classified as `PrincipalClass::Agent`, audited, and stopped.
//! - Genuine `HumanUser` processes (including `uid=0` admin shells outside agent lineage)
//!   are never flagged or stopped.
//! - Tracked identities are persisted across daemon restarts and kills verify
//!   `(pid, starttime_ticks)` via pidfd to eliminate PID-reuse races.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use quartz_identity::PrincipalClass;
use quartz_types::DomainId;
use serde::{Deserialize, Serialize};

use crate::classify_peer_cgroup_content;

/// Unique process identity that is immune to PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub starttime_ticks: u64,
}

/// Parsed metadata from `/proc/<pid>/{stat,status,cgroup}`.
#[derive(Debug, Clone)]
pub struct ProcSnapshot {
    pub key: ProcessKey,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    pub cgroup_domain: Option<DomainId>,
    /// True only when the process's cgroup is a recognizable host user-session
    /// hierarchy. A `uid=0` peer outside any Domain cgroup is accepted as a genuine
    /// human only inside such a hierarchy; anything else fails closed as Agent.
    pub human_session_cgroup: bool,
}

/// Tracked state for an agent or descendant process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedAgentProcess {
    pub domain_id: DomainId,
    pub escalated_root: bool,
    pub escaped_cgroup: bool,
}

/// Security violation detected by the active agent monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentViolation {
    /// An agent or descendant process is running with host `uid=0` or `euid=0`.
    RootEscalation {
        pid: u32,
        starttime_ticks: u64,
        domain_id: DomainId,
        uid: u32,
        euid: u32,
    },
    /// A tracked agent or descendant process is no longer in its `domain-<uuid>` cgroup.
    CgroupEscape {
        pid: u32,
        starttime_ticks: u64,
        domain_id: DomainId,
    },
    /// A tracked agent process exists but its `/proc` metadata became unreadable.
    ProcUnreadable {
        pid: u32,
        starttime_ticks: u64,
        domain_id: DomainId,
    },
}

impl AgentViolation {
    pub fn pid(&self) -> u32 {
        match self {
            Self::RootEscalation { pid, .. }
            | Self::CgroupEscape { pid, .. }
            | Self::ProcUnreadable { pid, .. } => *pid,
        }
    }

    pub fn starttime_ticks(&self) -> u64 {
        match self {
            Self::RootEscalation {
                starttime_ticks, ..
            }
            | Self::CgroupEscape {
                starttime_ticks, ..
            }
            | Self::ProcUnreadable {
                starttime_ticks, ..
            } => *starttime_ticks,
        }
    }

    pub fn domain_id(&self) -> DomainId {
        match self {
            Self::RootEscalation { domain_id, .. }
            | Self::CgroupEscape { domain_id, .. }
            | Self::ProcUnreadable { domain_id, .. } => *domain_id,
        }
    }

    pub fn process_key(&self) -> ProcessKey {
        ProcessKey {
            pid: self.pid(),
            starttime_ticks: self.starttime_ticks(),
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::RootEscalation { .. } => "agent_root_escalation",
            Self::CgroupEscape { .. } => "agent_cgroup_escape",
            Self::ProcUnreadable { .. } => "agent_proc_unreadable",
        }
    }
}

/// Result of scanning the monitor and classifying a specific IPC peer.
#[derive(Debug, Clone)]
pub struct PeerAssessment {
    pub class: PrincipalClass,
    pub scoped_domain: Option<DomainId>,
    pub violation: Option<AgentViolation>,
    pub violations: Vec<AgentViolation>,
}

impl PeerAssessment {
    /// Platform socket permits scoped non-root agents (inspect only) and humans,
    /// but rejects any compromised/escaped/root-escalated peer or unclassified
    /// agent without a Domain scope.
    pub fn platform_allowed(&self, uid: u32) -> bool {
        self.violation.is_none()
            && match self.class {
                PrincipalClass::HumanUser | PrincipalClass::SystemService => true,
                PrincipalClass::RuntimeService
                | PrincipalClass::Execution
                | PrincipalClass::ExternalCaller => false,
                PrincipalClass::Agent => {
                    uid != 0
                        && self.scoped_domain.is_some_and(|domain| {
                            self.violations
                                .iter()
                                .all(|violation| violation.domain_id() != domain)
                        })
                }
            }
    }

    /// Status and project endpoints are human-only surfaces.
    pub fn human_only_allowed(&self) -> bool {
        self.violation.is_none() && matches!(self.class, PrincipalClass::HumanUser)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedTracked {
    pid: u32,
    starttime_ticks: u64,
    domain_id: DomainId,
    escalated_root: bool,
    escaped_cgroup: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedMonitorState {
    tracked: Vec<PersistedTracked>,
}

/// Active monitor that tracks agent processes, lineage, root escalation, and cgroup escapes.
pub struct AgentMonitor {
    proc_root: PathBuf,
    cgroup_root: PathBuf,
    self_pid: u32,
    tracked: HashMap<ProcessKey, TrackedAgentProcess>,
    reported_violations: HashSet<(ProcessKey, &'static str)>,
    state_path: Option<PathBuf>,
    dirty: bool,
}

impl AgentMonitor {
    /// Create a monitor targeting `/proc` and the configured Quartz cgroup root.
    pub fn new() -> Self {
        let cgroup_root = std::env::var_os("QUARTZ_CGROUP_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup/quartz.slice"));
        Self::with_roots("/proc", cgroup_root, std::process::id())
    }

    /// Create a monitor with explicit `/proc` and cgroup roots (useful for isolated tests).
    pub fn with_roots(
        proc_root: impl Into<PathBuf>,
        cgroup_root: impl Into<PathBuf>,
        self_pid: u32,
    ) -> Self {
        Self {
            proc_root: proc_root.into(),
            cgroup_root: cgroup_root.into(),
            self_pid,
            tracked: HashMap::new(),
            reported_violations: HashSet::new(),
            state_path: None,
            dirty: false,
        }
    }

    /// Persist tracked agent identities to `path` so restarts do not lose taint.
    pub fn with_state_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_path = Some(path.into());
        self.load_state();
        self
    }

    pub fn tracked_count(&self) -> usize {
        self.tracked.len()
    }

    /// Record a parent-to-child process birth edge directly from an event source
    /// (e.g. spawn hook, proc connector, or eBPF `sched_process_fork`).
    ///
    /// Propagates the parent's Domain taint immediately so a short-lived child
    /// that double-forks or reparents to PID 1 between `/proc` sweeps cannot
    /// drop lineage. Returns `true` if the child is now tracked.
    pub fn record_fork_edge(
        &mut self,
        parent: ProcessKey,
        child: ProcessKey,
        child_domain_hint: Option<DomainId>,
    ) -> bool {
        if child.pid <= 1 || child.pid == self.self_pid || child.starttime_ticks == 0 {
            return false;
        }
        let domain_id =
            child_domain_hint.or_else(|| self.tracked.get(&parent).map(|rec| rec.domain_id));
        let Some(domain_id) = domain_id else {
            return false;
        };
        let inserted = self
            .tracked
            .entry(child)
            .or_insert(TrackedAgentProcess {
                domain_id,
                escalated_root: false,
                escaped_cgroup: false,
            })
            .domain_id
            == domain_id;
        if inserted {
            self.dirty = true;
            self.save_state();
        }
        true
    }

    fn load_state(&mut self) {
        let Some(path) = &self.state_path else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(persisted) = serde_json::from_str::<PersistedMonitorState>(&raw) else {
            return;
        };
        for item in persisted.tracked {
            self.tracked.insert(
                ProcessKey {
                    pid: item.pid,
                    starttime_ticks: item.starttime_ticks,
                },
                TrackedAgentProcess {
                    domain_id: item.domain_id,
                    escalated_root: item.escalated_root,
                    escaped_cgroup: item.escaped_cgroup,
                },
            );
        }
    }

    fn save_state(&mut self) {
        let Some(path) = self.state_path.clone() else {
            self.dirty = false;
            return;
        };
        let mut tracked: Vec<PersistedTracked> = self
            .tracked
            .iter()
            .map(|(key, rec)| PersistedTracked {
                pid: key.pid,
                starttime_ticks: key.starttime_ticks,
                domain_id: rec.domain_id,
                escalated_root: rec.escalated_root,
                escaped_cgroup: rec.escaped_cgroup,
            })
            .collect();
        tracked.sort_by_key(|item| (item.pid, item.starttime_ticks));
        let state = PersistedMonitorState { tracked };
        let Ok(json) = serde_json::to_vec(&state) else {
            return;
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && std::fs::create_dir_all(parent).is_err()
        {
            return;
        }
        let tmp = path.with_extension("tmp");
        let persisted = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            if let Some(parent) = path.parent()
                && let Ok(dir) = std::fs::File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(())
        })()
        .is_ok();
        if persisted {
            self.dirty = false;
        }
    }

    /// Perform one active scan of domain cgroups and `/proc` lineage.
    ///
    /// Returns newly observed violations (`RootEscalation`, `CgroupEscape`, or
    /// `ProcUnreadable`). Root escalation is reported immediately with no multi-scan
    /// grace period so a root-escalated process cannot act on a second scan window.
    pub fn scan_once(&mut self) -> Vec<AgentViolation> {
        let (domain_root_readable, has_domain_cgroup, domain_pids) = self.read_domain_cgroup_pids();
        // Skip the expensive host /proc scan only when the cgroup root is
        // readable and contains no Domain cgroups. If it is unreadable we must
        // still enumerate /proc so Domain membership and root escalation are not
        // missed (fail closed).
        if domain_root_readable
            && !has_domain_cgroup
            && domain_pids.is_empty()
            && self.tracked.is_empty()
        {
            return Vec::new();
        }

        let procs = self.read_all_procs();
        let by_pid: HashMap<u32, &ProcSnapshot> = procs.iter().map(|p| (p.key.pid, p)).collect();

        // Prune exited processes so PID reuse cannot inherit stale agent state. Keep
        // tracked entries whose /proc directory still exists but became unreadable;
        // those are reported fail-closed as ProcUnreadable below.
        let mut unreadable: Vec<(ProcessKey, TrackedAgentProcess)> = Vec::new();
        let old_tracked = std::mem::take(&mut self.tracked);
        let old_len = old_tracked.len();
        for (key, rec) in old_tracked {
            match by_pid.get(&key.pid) {
                Some(snap) if snap.key == key => {
                    self.tracked.insert(key, rec);
                }
                Some(_) => {
                    // PID was reused by a new process; the tracked identity is gone.
                }
                None if self.proc_dir_exists(key.pid) => {
                    unreadable.push((key, rec.clone()));
                    self.tracked.insert(key, rec);
                }
                None => {}
            }
        }
        if self.tracked.len() != old_len {
            self.dirty = true;
        }
        self.reported_violations
            .retain(|(k, _)| self.tracked.contains_key(k));

        // 1. Seed directly from domain-<uuid>/cgroup.procs and /proc/<pid>/cgroup.
        for (pid, dom_id) in domain_pids {
            if pid == self.self_pid || pid <= 1 {
                continue;
            }
            if let Some(snap) = by_pid.get(&pid)
                && !self.tracked.contains_key(&snap.key)
            {
                self.tracked.insert(
                    snap.key,
                    TrackedAgentProcess {
                        domain_id: dom_id,
                        escalated_root: false,
                        escaped_cgroup: false,
                    },
                );
                self.dirty = true;
            }
        }
        for snap in &procs {
            if snap.key.pid == self.self_pid || snap.key.pid <= 1 {
                continue;
            }
            if let Some(dom_id) = snap.cgroup_domain
                && !self.tracked.contains_key(&snap.key)
            {
                self.tracked.insert(
                    snap.key,
                    TrackedAgentProcess {
                        domain_id: dom_id,
                        escalated_root: false,
                        escaped_cgroup: false,
                    },
                );
                self.dirty = true;
            }
        }

        // 2. Propagate taint to all descendants of tracked agent processes until no
        // new descendant is discovered (no fixed-depth cutoff that deeper trees evade).
        let mut sorted: Vec<&ProcSnapshot> = procs.iter().collect();
        sorted.sort_by_key(|p| p.key.starttime_ticks);
        loop {
            let mut added = false;
            for snap in &sorted {
                if snap.key.pid == self.self_pid || snap.key.pid <= 1 {
                    continue;
                }
                if self.tracked.contains_key(&snap.key) {
                    continue;
                }
                if let Some(parent) = by_pid.get(&snap.ppid)
                    && let Some(parent_rec) = self.tracked.get(&parent.key).cloned()
                {
                    self.tracked.insert(
                        snap.key,
                        TrackedAgentProcess {
                            domain_id: parent_rec.domain_id,
                            escalated_root: false,
                            escaped_cgroup: false,
                        },
                    );
                    added = true;
                    self.dirty = true;
                }
            }
            if !added {
                break;
            }
        }

        // 3. Check every tracked agent/descendant for host root escalation or cgroup escape.
        let mut violations = Vec::new();
        for (key, rec) in &mut self.tracked {
            if let Some(snap) = by_pid.get(&key.pid) {
                if snap.key != *key {
                    continue;
                }

                if snap.cgroup_domain != Some(rec.domain_id) {
                    if !rec.escaped_cgroup {
                        rec.escaped_cgroup = true;
                        self.dirty = true;
                    }
                    let v = AgentViolation::CgroupEscape {
                        pid: key.pid,
                        starttime_ticks: key.starttime_ticks,
                        domain_id: rec.domain_id,
                    };
                    if self.reported_violations.insert((*key, v.kind_str())) {
                        violations.push(v);
                    }
                }

                // Immediate fail-closed root escalation detection: no grace period once
                // the process is under agent tracking.
                if snap.uid == 0 || snap.euid == 0 {
                    if !rec.escalated_root {
                        rec.escalated_root = true;
                        self.dirty = true;
                    }
                    let v = AgentViolation::RootEscalation {
                        pid: key.pid,
                        starttime_ticks: key.starttime_ticks,
                        domain_id: rec.domain_id,
                        uid: snap.uid,
                        euid: snap.euid,
                    };
                    if self.reported_violations.insert((*key, v.kind_str())) {
                        violations.push(v);
                    }
                }
            }
        }
        for (key, rec) in &unreadable {
            let v = AgentViolation::ProcUnreadable {
                pid: key.pid,
                starttime_ticks: key.starttime_ticks,
                domain_id: rec.domain_id,
            };
            if self.reported_violations.insert((*key, v.kind_str())) {
                violations.push(v);
            }
        }

        if self.dirty {
            self.save_state();
        }
        violations
    }

    /// Allow an unhandled violation to be reported again on a subsequent scan.
    pub fn clear_reported(&mut self, violation: &AgentViolation) {
        self.reported_violations
            .remove(&(violation.process_key(), violation.kind_str()));
    }

    /// Classify an IPC peer by its `/proc/<pid>/cgroup`, tracked `(pid, starttime)` state,
    /// and ancestor `PPid` lineage up to PID 1.
    ///
    /// Even if an agent gained `uid=0` and moved itself out of `domain-<uuid>`, its
    /// tracked `(pid, starttime)` or ancestor lineage keeps it classified as `Agent`.
    /// Unreadable `/proc` metadata fails closed as `Agent`. A host `uid=0` peer is
    /// only accepted as `HumanUser` when its cgroup is a recognized user-session
    /// hierarchy; an unknown root process fails closed as `Agent`.
    pub fn classify_peer(&self, pid: u32) -> (PrincipalClass, Option<DomainId>) {
        if pid <= 1 {
            return (PrincipalClass::Agent, None);
        }

        let mut cur = pid;
        let mut visited = HashSet::new();
        let mut peer_snap: Option<ProcSnapshot> = None;
        while cur > 1 && visited.insert(cur) {
            let Some(snap) = self.read_proc(cur) else {
                // Fail closed: an unreadable peer or ancestor must never bypass agent gating.
                return (PrincipalClass::Agent, None);
            };
            if peer_snap.is_none() {
                peer_snap = Some(snap.clone());
            }
            if let Some(dom_id) = snap.cgroup_domain {
                return (PrincipalClass::Agent, Some(dom_id));
            }
            if let Some(rec) = self.tracked.get(&snap.key) {
                return (PrincipalClass::Agent, Some(rec.domain_id));
            }
            if snap.ppid == cur {
                break;
            }
            cur = snap.ppid;
        }
        if let Some(snap) = peer_snap
            && (snap.uid == 0 || snap.euid == 0)
            && !snap.human_session_cgroup
        {
            return (PrincipalClass::Agent, None);
        }
        (PrincipalClass::HumanUser, None)
    }

    /// Return a violation if a live peer is a tracked rogue agent, is running as root
    /// while classified as an agent, or has moved out of its domain cgroup.
    pub fn violation_for_peer(&self, pid: u32) -> Option<AgentViolation> {
        let Some(snap) = self.read_proc(pid) else {
            // If a tracked process became unreadable while still present, fail closed
            // and report it against its tracked Domain identity.
            if self.proc_dir_exists(pid)
                && let Some((key, rec)) = self.tracked.iter().find(|(key, _)| key.pid == pid)
            {
                return Some(AgentViolation::ProcUnreadable {
                    pid,
                    starttime_ticks: key.starttime_ticks,
                    domain_id: rec.domain_id,
                });
            }
            return None;
        };
        if let Some(rec) = self.tracked.get(&snap.key) {
            if snap.uid == 0 || snap.euid == 0 {
                return Some(AgentViolation::RootEscalation {
                    pid,
                    starttime_ticks: snap.key.starttime_ticks,
                    domain_id: rec.domain_id,
                    uid: snap.uid,
                    euid: snap.euid,
                });
            }
            if snap.cgroup_domain != Some(rec.domain_id) {
                return Some(AgentViolation::CgroupEscape {
                    pid,
                    starttime_ticks: snap.key.starttime_ticks,
                    domain_id: rec.domain_id,
                });
            }
            return None;
        }
        let (class, scoped) = self.classify_peer(pid);
        if matches!(class, PrincipalClass::Agent) {
            let domain_id = scoped?;
            // Any agent lineage process outside its Domain cgroup is an escape even
            // when it has not (yet) gained uid=0.
            if snap.cgroup_domain != Some(domain_id) {
                return Some(AgentViolation::CgroupEscape {
                    pid,
                    starttime_ticks: snap.key.starttime_ticks,
                    domain_id,
                });
            }
            if snap.uid == 0 || snap.euid == 0 {
                return Some(AgentViolation::RootEscalation {
                    pid,
                    starttime_ticks: snap.key.starttime_ticks,
                    domain_id,
                    uid: snap.uid,
                    euid: snap.euid,
                });
            }
        }
        None
    }

    /// Perform one scan and classify a peer, folding any peer-specific violation
    /// into the returned batch exactly once. Every IPC endpoint uses this so a
    /// compromised peer can neither bypass detection nor have its violation lost.
    pub fn assess_peer(&mut self, pid: u32) -> PeerAssessment {
        let mut violations = self.scan_once();
        let violation = self.violation_for_peer(pid);
        if let Some(v) = &violation
            && !violations
                .iter()
                .any(|existing| existing.pid() == v.pid() && existing.kind_str() == v.kind_str())
        {
            violations.push(v.clone());
        }
        let (class, scoped_domain) = self.classify_peer(pid);
        PeerAssessment {
            class,
            scoped_domain,
            violation,
            violations,
        }
    }

    /// Return whether a live PID is currently marked as an escalated/escaped agent.
    pub fn is_rogue_agent_pid(&self, pid: u32) -> bool {
        if let Some(snap) = self.read_proc(pid) {
            return self
                .tracked
                .get(&snap.key)
                .is_some_and(|r| r.escalated_root || r.escaped_cgroup);
        }
        // If /proc is unreadable while the directory still exists, we cannot verify
        // identity or state; fail closed for any tracked PID.
        self.proc_dir_exists(pid) && self.tracked.keys().any(|key| key.pid == pid)
    }

    fn proc_dir_exists(&self, pid: u32) -> bool {
        self.proc_root.join(pid.to_string()).exists()
    }

    fn read_domain_cgroup_pids(&self) -> (bool, bool, Vec<(u32, DomainId)>) {
        let mut out = Vec::new();
        let mut has_domain_cgroup = false;
        let Ok(entries) = std::fs::read_dir(&self.cgroup_root) else {
            return (false, false, out);
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(rest) = name_str.strip_prefix("domain-") else {
                continue;
            };
            let Ok(dom_id) = DomainId::parse(rest) else {
                continue;
            };
            has_domain_cgroup = true;
            let procs_path = entry.path().join("cgroup.procs");
            if let Ok(text) = std::fs::read_to_string(procs_path) {
                for line in text.lines() {
                    if let Ok(pid) = line.trim().parse::<u32>() {
                        out.push((pid, dom_id));
                    }
                }
            }
        }
        (true, has_domain_cgroup, out)
    }

    fn read_all_procs(&self) -> Vec<ProcSnapshot> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.proc_root) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else {
                continue;
            };
            let Ok(pid) = s.parse::<u32>() else {
                continue;
            };
            if let Some(snap) = self.read_proc(pid) {
                out.push(snap);
            }
        }
        out
    }

    fn read_proc(&self, pid: u32) -> Option<ProcSnapshot> {
        let dir = self.proc_root.join(pid.to_string());
        let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
        let (ppid, starttime_ticks) = parse_proc_stat(&stat)?;
        let status = std::fs::read_to_string(dir.join("status")).ok()?;
        let (uid, euid) = parse_proc_status_uids(&status)?;
        let cgroup_text = std::fs::read_to_string(dir.join("cgroup")).ok()?;
        let (_, cgroup_domain) = classify_peer_cgroup_content(&cgroup_text);
        Some(ProcSnapshot {
            key: ProcessKey {
                pid,
                starttime_ticks,
            },
            ppid,
            uid,
            euid,
            cgroup_domain,
            human_session_cgroup: is_human_session_cgroup(&cgroup_text),
        })
    }
}

/// Recognize a standard systemd host user-session cgroup path such as
/// `0::/user.slice/user-1000.slice/session-1.scope`. A Domain cgroup (or any
/// nested workload) never counts as a human session, no matter what it is named.
pub fn is_human_session_cgroup(cgroup_text: &str) -> bool {
    cgroup_text.lines().any(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        if path
            .split('/')
            .any(|segment| segment.starts_with("domain-"))
        {
            return false;
        }
        path.contains("/user.slice/") && (path.contains("/user-") || path.contains("session-"))
    })
}

impl Default for AgentMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// Read the starttime tick of a live process from the real host `/proc`.
pub fn live_proc_starttime(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(&stat).map(|(_, start)| start)
}

/// Send `SIGKILL` to an exact process identity using pidfd and verifying starttime.
#[cfg(target_os = "linux")]
pub fn kill_rogue_agent_verified(pid: u32, starttime_ticks: u64) -> std::io::Result<()> {
    if pid <= 1 || pid == std::process::id() || starttime_ticks == 0 {
        return Ok(());
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0u32) };
    if pidfd >= 0 {
        let fd = pidfd as libc::c_int;
        if live_proc_starttime(pid) != Some(starttime_ticks) {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "process identity changed before kill (PID reuse)",
            ));
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd,
                libc::SIGKILL as libc::c_int,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        let err = std::io::Error::last_os_error();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
        if rc == 0 {
            return Ok(());
        }
        return Err(err);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOSYS) {
        return Err(err);
    }
    if live_proc_starttime(pid) != Some(starttime_ticks) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "process identity changed before kill (PID reuse)",
        ));
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Backwards-compatible kill helper that verifies the live starttime before signaling.
#[cfg(target_os = "linux")]
pub fn kill_rogue_agent_pid(pid: u32) -> std::io::Result<()> {
    let Some(start) = live_proc_starttime(pid) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "process no longer exists",
        ));
    };
    kill_rogue_agent_verified(pid, start)
}

/// Parse `(ppid, starttime_ticks)` from `/proc/<pid>/stat`.
pub fn parse_proc_stat(stat: &str) -> Option<(u32, u64)> {
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 1..)?.trim_start();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After `(<comm>)`: [0]=state(3), [1]=ppid(4), ..., [19]=starttime(22)
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let starttime = fields.get(19)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

/// Parse `(uid, euid)` from `/proc/<pid>/status`.
pub fn parse_proc_status_uids(status: &str) -> Option<(u32, u32)> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let uid = parts.next()?.parse::<u32>().ok()?;
            let euid = parts.next()?.parse::<u32>().ok()?;
            return Some((uid, euid));
        }
    }
    None
}

/// Write `cgroup.kill` for a domain cgroup if it exists (best-effort containment).
pub fn kill_domain_cgroup(cgroup_root: &Path, domain_id: DomainId) {
    let path = cgroup_root
        .join(format!("domain-{domain_id}"))
        .join("cgroup.kill");
    let _ = std::fs::write(path, b"1");
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            let p = std::env::temp_dir().join(format!(
                "quartz-mon-{tag}-{}-{}",
                std::process::id(),
                DomainId::new()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_fake_proc(
        proc_root: &Path,
        pid: u32,
        ppid: u32,
        starttime: u64,
        uid: u32,
        euid: u32,
        cgroup: &str,
    ) {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        let ppid_s = ppid.to_string();
        let start_s = starttime.to_string();
        fields[1] = &ppid_s;
        fields[19] = &start_s;
        let stat = format!("{pid} (test proc) {}\n", fields.join(" "));
        std::fs::write(dir.join("stat"), stat).unwrap();
        std::fs::write(
            dir.join("status"),
            format!("Name:\ttest\nUid:\t{uid}\t{euid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        std::fs::write(dir.join("cgroup"), cgroup).unwrap();
    }

    #[test]
    fn detects_agent_root_escalation_immediately_but_ignores_human_root() {
        let tmp = TestDir::new("root-esc");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(dom_dir.join("cgroup.procs"), "200\n").unwrap();

        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        let user_cg = "0::/user.slice/user-0.slice/session-1.scope\n";

        // Genuine human root shell (PID 100, outside any domain).
        write_fake_proc(&proc_root, 100, 1, 1000, 0, 0, user_cg);
        // Agent process (PID 200) that escalated to uid=0 inside domain.
        write_fake_proc(&proc_root, 200, 1, 2000, 0, 0, &dom_cg);

        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        // Immediate detection: no two-scan grace window.
        let v = mon.scan_once();
        assert_eq!(v.len(), 1);
        assert!(matches!(
            v[0],
            AgentViolation::RootEscalation { pid: 200, domain_id, uid: 0, euid: 0, .. }
            if domain_id == dom
        ));
        assert!(!mon.is_rogue_agent_pid(100));
        assert!(mon.is_rogue_agent_pid(200));
        assert_eq!(mon.classify_peer(100), (PrincipalClass::HumanUser, None));
        assert_eq!(mon.classify_peer(200), (PrincipalClass::Agent, Some(dom)));
    }

    #[test]
    fn unknown_host_root_outside_user_session_fails_closed() {
        let tmp = TestDir::new("unknown-root");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        write_fake_proc(
            &proc_root,
            150,
            1,
            1000,
            0,
            0,
            "0::/system.slice/other.service\n",
        );
        let mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert_eq!(mon.classify_peer(150), (PrincipalClass::Agent, None));
        // Unreadable /proc also fails closed.
        assert_eq!(mon.classify_peer(999), (PrincipalClass::Agent, None));

        let root_shell = proc_root.clone();
        write_fake_proc(
            &root_shell,
            100,
            1,
            1000,
            0,
            0,
            "0::/user.slice/user-0.slice/session-1.scope\n",
        );
        let mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert_eq!(mon.classify_peer(100), (PrincipalClass::HumanUser, None));
    }

    #[test]
    fn escaped_root_agent_child_is_detected_and_classified_as_agent() {
        let tmp = TestDir::new("root-esc-child");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(dom_dir.join("cgroup.procs"), "200\n").unwrap();

        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        let user_cg = "0::/user.slice/user-0.slice/session-1.scope\n";

        // Unprivileged agent PID 200 inside domain.
        write_fake_proc(&proc_root, 200, 1, 2000, 65534, 65534, &dom_cg);

        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert!(mon.scan_once().is_empty());

        // Agent forks PID 201, gains root, and moves PID 201 out of domain-<uuid> into user.slice!
        write_fake_proc(&proc_root, 201, 200, 2500, 0, 0, user_cg);
        let v1 = mon.scan_once();
        assert!(v1.iter().any(|v| matches!(
            v,
            AgentViolation::CgroupEscape { pid: 201, domain_id, .. } if *domain_id == dom
        )));
        assert!(v1.iter().any(|v| matches!(
            v,
            AgentViolation::RootEscalation { pid: 201, domain_id, .. } if *domain_id == dom
        )));

        // Even though PID 201 is uid=0 and in user.slice, classify_peer MUST return Agent!
        assert_eq!(mon.classify_peer(201), (PrincipalClass::Agent, Some(dom)));
        assert!(mon.is_rogue_agent_pid(201));
    }

    #[test]
    fn escaped_nonroot_descendant_is_a_peer_violation() {
        let tmp = TestDir::new("nonroot-escape");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(dom_dir.join("cgroup.procs"), "200\n").unwrap();
        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        let user_cg = "0::/user.slice/user-1000.slice/session-1.scope\n";
        write_fake_proc(&proc_root, 200, 1, 2000, 1000, 1000, &dom_cg);

        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert!(mon.scan_once().is_empty());
        // Descendant escapes to the host user slice without changing UID.
        write_fake_proc(&proc_root, 201, 200, 2500, 1000, 1000, user_cg);
        let v = mon.scan_once();
        assert!(v.iter().any(|v| matches!(
            v,
            AgentViolation::CgroupEscape { pid: 201, domain_id, .. } if *domain_id == dom
        )));
        assert_eq!(mon.classify_peer(201), (PrincipalClass::Agent, Some(dom)));
        assert!(matches!(
            mon.violation_for_peer(201),
            Some(AgentViolation::CgroupEscape { pid: 201, .. })
        ));
    }

    #[test]
    fn unreadable_tracked_proc_fails_closed() {
        let tmp = TestDir::new("proc-unreadable");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(dom_dir.join("cgroup.procs"), "200\n").unwrap();
        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        write_fake_proc(&proc_root, 200, 1, 2000, 65534, 65534, &dom_cg);

        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert!(mon.scan_once().is_empty());
        // Make /proc/200 unreadable but still present, while cgroup clears to look escaped.
        std::fs::write(dom_dir.join("cgroup.procs"), "").unwrap();
        std::fs::remove_file(proc_root.join("200/stat")).unwrap();
        let v = mon.scan_once();
        assert!(v.iter().any(|v| matches!(
            v,
            AgentViolation::ProcUnreadable { pid: 200, domain_id, .. } if *domain_id == dom
        )));
        assert_eq!(mon.classify_peer(200), (PrincipalClass::Agent, None));
        assert!(mon.is_rogue_agent_pid(200));
    }

    #[test]
    fn tracked_state_survives_monitor_restart() {
        let tmp = TestDir::new("persist");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(dom_dir.join("cgroup.procs"), "200\n").unwrap();
        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        let user_cg = "0::/user.slice/user-0.slice/session-1.scope\n";
        write_fake_proc(&proc_root, 200, 1, 2000, 65534, 65534, &dom_cg);
        let state_path = tmp.path().join("monitor-state.json");

        let mut first =
            AgentMonitor::with_roots(&proc_root, &cg_root, 9999).with_state_path(&state_path);
        assert!(first.scan_once().is_empty());
        assert!(state_path.exists());

        // Agent escapes and becomes root while daemon restarts.
        std::fs::write(dom_dir.join("cgroup.procs"), "").unwrap();
        write_fake_proc(&proc_root, 200, 1, 2000, 0, 0, user_cg);
        let mut restarted =
            AgentMonitor::with_roots(&proc_root, &cg_root, 9999).with_state_path(&state_path);
        let v = restarted.scan_once();
        assert!(
            v.iter()
                .any(|v| matches!(v, AgentViolation::RootEscalation { pid: 200, .. }))
        );
        assert_eq!(
            restarted.classify_peer(200),
            (PrincipalClass::Agent, Some(dom))
        );
    }

    #[test]
    fn pid_reuse_does_not_taint_new_human_process() {
        let tmp = TestDir::new("root-esc");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(dom_dir.join("cgroup.procs"), "200\n").unwrap();

        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        let user_cg = "0::/user.slice/user-0.slice/session-1.scope\n";

        write_fake_proc(&proc_root, 200, 1, 2000, 65534, 65534, &dom_cg);
        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert!(mon.scan_once().is_empty());

        // PID 200 exits, cgroup clears, and a human root process later gets PID 200 (starttime 9999).
        std::fs::write(dom_dir.join("cgroup.procs"), "").unwrap();
        write_fake_proc(&proc_root, 200, 1, 9999, 0, 0, user_cg);
        assert!(mon.scan_once().is_empty());
        assert_eq!(mon.classify_peer(200), (PrincipalClass::HumanUser, None));
        assert!(!mon.is_rogue_agent_pid(200));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_kill_rejects_mismatched_starttime_and_kills_exact_child() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = live_proc_starttime(pid).unwrap();
        assert!(kill_rogue_agent_verified(pid, start.wrapping_add(1)).is_err());
        assert!(child.try_wait().unwrap().is_none());
        kill_rogue_agent_verified(pid, start).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    #[test]
    fn peer_assessment_gates_platform_status_and_projects_fail_closed() {
        let tmp = TestDir::new("peer-gating");
        let proc_root = tmp.path().join("proc");
        let cg_root = tmp.path().join("cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        std::fs::write(
            dom_dir.join("cgroup.procs"),
            "200
",
        )
        .unwrap();
        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");
        let user_cg = "0::/user.slice/user-1000.slice/session-1.scope\n";
        let root_user_cg = "0::/user.slice/user-0.slice/session-1.scope\n";

        write_fake_proc(&proc_root, 100, 1, 1000, 0, 0, root_user_cg);
        write_fake_proc(&proc_root, 101, 1, 1001, 1000, 1000, user_cg);
        write_fake_proc(
            &proc_root,
            150,
            1,
            1002,
            0,
            0,
            "0::/system.slice/unclassified-root.service\n",
        );
        write_fake_proc(&proc_root, 200, 1, 2000, 1000, 1000, &dom_cg);

        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);

        // Scoped non-root agent: platform inspect allowed, human-only endpoints denied.
        let agent = mon.assess_peer(200);
        assert_eq!(agent.class, PrincipalClass::Agent);
        assert_eq!(agent.scoped_domain, Some(dom));
        assert!(agent.violation.is_none());
        assert!(agent.platform_allowed(1000));
        assert!(!agent.human_only_allowed());

        // Human (including root in user session): both endpoints allowed.
        let human = mon.assess_peer(101);
        assert_eq!(human.class, PrincipalClass::HumanUser);
        assert!(human.platform_allowed(1000));
        assert!(human.human_only_allowed());
        let root_human = mon.assess_peer(100);
        assert_eq!(root_human.class, PrincipalClass::HumanUser);
        assert!(root_human.platform_allowed(0));
        assert!(root_human.human_only_allowed());

        // Unknown host root outside user-session cgroup: violation_for_peer may be
        // None, but both endpoints must still fail closed.
        let unknown_root = mon.assess_peer(150);
        assert_eq!(unknown_root.class, PrincipalClass::Agent);
        assert_eq!(unknown_root.scoped_domain, None);
        assert!(unknown_root.violation.is_none());
        assert!(!unknown_root.platform_allowed(0));
        assert!(!unknown_root.human_only_allowed());

        // Unreadable /proc for an untracked peer also fails closed with no violation.
        let unreadable_unknown = mon.assess_peer(999);
        assert_eq!(unreadable_unknown.class, PrincipalClass::Agent);
        assert_eq!(unreadable_unknown.scoped_domain, None);
        assert!(unreadable_unknown.violation.is_none());
        assert!(!unreadable_unknown.platform_allowed(1000));
        assert!(!unreadable_unknown.human_only_allowed());

        // Escaped/root-escalated descendant: detected, classified as agent, denied.
        write_fake_proc(&proc_root, 201, 200, 2500, 0, 0, root_user_cg);
        // Another peer in the same Domain is also denied while a flagged sibling
        // remains unreported in the scan batch.
        let mut fresh = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        let sibling = fresh.assess_peer(200);
        assert_eq!(sibling.class, PrincipalClass::Agent);
        assert_eq!(sibling.scoped_domain, Some(dom));
        assert!(sibling.violation.is_none());
        assert!(!sibling.violations.is_empty());
        assert!(
            !sibling.platform_allowed(1000),
            "a Domain with unresolved violations must deny agent IPC"
        );
        assert!(!sibling.human_only_allowed());
        let escaped = mon.assess_peer(201);
        assert_eq!(escaped.class, PrincipalClass::Agent);
        assert_eq!(escaped.scoped_domain, Some(dom));
        assert!(escaped.violation.is_some());
        assert!(!escaped.platform_allowed(0));
        assert!(!escaped.human_only_allowed());
        assert!(escaped.violations.iter().any(|v| v.pid() == 201));

        // Tracked process whose /proc becomes unreadable: fail closed and denied.
        std::fs::write(dom_dir.join("cgroup.procs"), "300\n").unwrap();
        write_fake_proc(&proc_root, 300, 1, 3000, 1000, 1000, &dom_cg);
        let tracked_before = mon.assess_peer(300);
        assert!(tracked_before.violation.is_none());
        std::fs::remove_file(proc_root.join("300/stat")).unwrap();
        let unreadable_tracked = mon.assess_peer(300);
        assert_eq!(unreadable_tracked.class, PrincipalClass::Agent);
        assert!(matches!(
            unreadable_tracked.violation,
            Some(AgentViolation::ProcUnreadable { pid: 300, .. })
        ));
        assert!(!unreadable_tracked.platform_allowed(1000));
        assert!(!unreadable_tracked.human_only_allowed());
    }

    #[test]
    fn fork_edge_keeps_taint_when_child_reparents_to_pid1() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "quartz-monitor-fork-edge-{}-{}",
            std::process::id(),
            DomainId::new()
        ));
        let proc_root = dir.join("proc");
        let cg_root = dir.join("cg");
        std::fs::create_dir_all(&proc_root).unwrap();
        let dom = DomainId::new();
        let dom_dir = cg_root.join(format!("domain-{dom}"));
        std::fs::create_dir_all(&dom_dir).unwrap();
        let dom_cg = format!("0::/quartz.slice/domain-{dom}\n");

        // Parent lives in domain cgroup; child immediately reparents to PID 1 and escapes cgroup.
        std::fs::write(dom_dir.join("cgroup.procs"), "400\n").unwrap();
        write_fake_proc(&proc_root, 400, 1, 4000, 1000, 1000, &dom_cg);
        write_fake_proc(&proc_root, 401, 1, 4001, 1000, 1000, "0::/user.slice\n");

        let mut mon = AgentMonitor::with_roots(&proc_root, &cg_root, 9999);
        assert!(mon.scan_once().is_empty());
        assert!(mon.record_fork_edge(
            ProcessKey {
                pid: 400,
                starttime_ticks: 4000,
            },
            ProcessKey {
                pid: 401,
                starttime_ticks: 4001,
            },
            None,
        ));
        let violations = mon.scan_once();
        assert!(violations.iter().any(|v| matches!(
            v,
            AgentViolation::CgroupEscape { pid: 401, domain_id, .. } if *domain_id == dom
        )));
    }
}
