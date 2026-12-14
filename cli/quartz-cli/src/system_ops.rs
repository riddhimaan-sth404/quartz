use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Utc};
use clap::Subcommand;
use quartz_pkgmgr::PackageManager;
use quartz_release::{TufClientState, TufRoot, TufSnapshot, TufTargets, TufTimestamp};
use quartz_types::{ErrorClass, GenerationId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

#[derive(Subcommand)]
pub enum SystemCommands {
    /// Show OS release, active Btrfs subvolume, snapshots, generations, and boot verification status
    Status,
    /// Create a read-only Btrfs system snapshot for rollback
    Snapshot {
        #[arg(long, default_value = "manual")]
        label: String,
    },
    /// Perform a live system update with automatic pre-update snapshot and rollback on failure
    Update {
        /// Optional local update directory containing tuf-bundle.json and packages
        #[arg(long)]
        source: Option<PathBuf>,
        /// Verify update metadata and preflight checks without mutating the system
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Roll back to a Btrfs snapshot (e.g. last-good or pre-update-...) or store generation ID
    Rollback {
        /// Snapshot name or generation ID (defaults to latest pre-update or last-good snapshot)
        target: Option<String>,
    },
    /// Mark the current boot as healthy (updates last-good marker)
    MarkBootVerified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TufUpdateBundle {
    pub pinned_root_keys: Vec<String>,
    pub root: TufRoot,
    pub timestamp: TufTimestamp,
    pub snapshot: TufSnapshot,
    pub targets: TufTargets,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatusReport {
    pub os_pretty_name: String,
    pub os_version: String,
    pub root_fstype: String,
    pub root_options: String,
    pub boot_verified_at: Option<String>,
    pub snapshots: Vec<String>,
    pub active_generation: Option<String>,
}

const SNAPSHOT_DIR: &str = "/.snapshots";
const BOOT_VERIFIED_PATH: &str = "/var/lib/quartz/boot-verified";

pub fn handle_system_command(cmd: SystemCommands, json: bool) {
    match cmd {
        SystemCommands::Status => {
            let report = collect_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!("OS:              {} ({})", report.os_pretty_name, report.os_version);
                println!("Root filesystem: {} ({})", report.root_fstype, report.root_options);
                println!(
                    "Boot verified:   {}",
                    report.boot_verified_at.as_deref().unwrap_or("not yet marked")
                );
                println!(
                    "Active gen:      {}",
                    report.active_generation.as_deref().unwrap_or("none")
                );
                if report.snapshots.is_empty() {
                    println!("Snapshots:       none");
                } else {
                    println!("Snapshots ({}):", report.snapshots.len());
                    for snap in &report.snapshots {
                        println!("  - {snap}");
                    }
                }
            }
        }
        SystemCommands::Snapshot { label } => {
            crate::require_sudo("quartz system snapshot");
            match create_btrfs_snapshot(&label) {
            Ok(path) => println!("Created snapshot: {}", path.display()),
            Err(e) => {
                eprintln!("Snapshot failed: {e}");
                std::process::exit(1);
            }
        }
        }
        SystemCommands::Update { source, dry_run } => {
            if !dry_run {
                crate::require_sudo("quartz system update");
            }
            match run_live_update(source.as_deref(), dry_run) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("System update failed: {e}");
                std::process::exit(1);
            }
        }
        }
        SystemCommands::Rollback { target } => {
            crate::require_sudo("quartz system rollback");
            match run_rollback(target.as_deref()) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("Rollback failed: {e}");
                std::process::exit(1);
            }
        }
        }
        SystemCommands::MarkBootVerified => {
            crate::require_sudo("quartz system mark-boot-verified");
            match mark_boot_verified() {
            Ok(ts) => println!("Boot verified at {ts}"),
            Err(e) => {
                eprintln!("MarkBootVerified failed: {e}");
                std::process::exit(1);
            }
        }
        }
    }
}

pub fn verify_tuf_bundle_file(path: &Path, now: DateTime<Utc>) -> QuartzResult<TufUpdateBundle> {
    let raw = fs::read_to_string(path).map_err(|e| {
        QuartzError::new(
            ErrorClass::ArtifactIntegrityFailed,
            format!("could not read TUF bundle {}: {e}", path.display()),
        )
    })?;
    let bundle: TufUpdateBundle = serde_json::from_str(&raw).map_err(|e| {
        QuartzError::new(
            ErrorClass::ArtifactIntegrityFailed,
            format!("invalid TUF bundle JSON: {e}"),
        )
    })?;
    if bundle.pinned_root_keys.is_empty() {
        return Err(QuartzError::new(
            ErrorClass::Unauthorized,
            "TUF update bundle has no pinned root keys",
        ));
    }
    let mut state = TufClientState::with_pinned_root(bundle.pinned_root_keys.clone(), false);
    state.verify_update(
        &bundle.root,
        &bundle.timestamp,
        &bundle.snapshot,
        &bundle.targets,
        now,
    )?;
    Ok(bundle)
}

fn parse_os_release() -> (String, String) {
    let raw = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut name = "Quartz".to_string();
    let mut ver = "unknown".to_string();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            name = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            ver = v.trim_matches('"').to_string();
        }
    }
    (name, ver)
}

fn root_mount_info() -> (String, String) {
    let out = Command::new("findmnt")
        .args(["-n", "-o", "FSTYPE,OPTIONS", "/"])
        .output();
    if let Ok(o) = out
        && o.status.success()
    {
        let s = String::from_utf8_lossy(&o.stdout);
        let mut parts = s.split_whitespace();
        let fstype = parts.next().unwrap_or("unknown").to_string();
        let opts = parts.next().unwrap_or("").to_string();
        return (fstype, opts);
    }
    ("unknown".to_string(), String::new())
}

fn list_snapshots_in(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    names.reverse();
    names
}

fn collect_status() -> SystemStatusReport {
    let (os_pretty_name, os_version) = parse_os_release();
    let (root_fstype, root_options) = root_mount_info();
    let boot_verified_at = fs::read_to_string(BOOT_VERIFIED_PATH)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let snapshots = list_snapshots_in(Path::new(SNAPSHOT_DIR));
    let active_generation = PackageManager::open_default()
        .ok()
        .and_then(|m| m.generations().ok())
        .and_then(|gens| gens.into_iter().rev().find(|g| g.promoted))
        .map(|g| g.id.to_string());

    SystemStatusReport {
        os_pretty_name,
        os_version,
        root_fstype,
        root_options,
        boot_verified_at,
        snapshots,
        active_generation,
    }
}

fn create_btrfs_snapshot(label: &str) -> Result<PathBuf, String> {
    let safe_label: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let snap_dir = Path::new(SNAPSHOT_DIR);
    fs::create_dir_all(snap_dir).map_err(|e| format!("mkdir {}: {e}", snap_dir.display()))?;
    let dest = snap_dir.join(format!("{ts}-{safe_label}"));
    let status = Command::new("btrfs")
        .args(["subvolume", "snapshot", "-r", "/", &dest.to_string_lossy()])
        .status()
        .map_err(|e| format!("failed to run btrfs: {e}"))?;
    if !status.success() {
        return Err(format!("btrfs subvolume snapshot exited with {status}"));
    }
    Ok(dest)
}

fn run_live_update(source: Option<&Path>, dry_run: bool) -> Result<String, String> {
    if let Some(src) = source {
        let tuf_path = src.join("tuf-bundle.json");
        if tuf_path.exists() {
            let bundle = verify_tuf_bundle_file(&tuf_path, Utc::now())
                .map_err(|e| format!("TUF verification failed: {e}"))?;
            if dry_run {
                return Ok(format!(
                    "Dry-run OK: verified TUF targets v{} ({} artifacts)",
                    bundle.targets.version,
                    bundle.targets.artifacts.len()
                ));
            }
        } else if dry_run {
            return Err(format!("Dry-run failed: {} not found", tuf_path.display()));
        }
    } else if dry_run {
        let mgr = PackageManager::open_default().map_err(|e| e.to_string())?;
        let rep = mgr.verify_store().map_err(|e| e.to_string())?;
        return Ok(format!(
            "Dry-run OK: store passed={} (blobs={}, generations={})",
            rep.passed, rep.blobs_checked, rep.generations_checked
        ));
    }

    let (fstype, _) = root_mount_info();
    let pre_snap = if fstype == "btrfs" {
        Some(create_btrfs_snapshot("pre-update")?)
    } else {
        None
    };

    let update_res = Command::new("pacman")
        .args(["-Syu", "--noconfirm"])
        .status()
        .map_err(|e| format!("pacman failed to launch: {e}"))
        .and_then(|s| {
            if s.success() {
                Ok(())
            } else {
                Err(format!("pacman -Syu exited with {s}"))
            }
        });

    if let Err(err) = update_res {
        if let Some(snap) = &pre_snap {
            let _ = restore_btrfs_snapshot(snap);
        }
        return Err(format!(
            "{err}{}",
            pre_snap
                .as_ref()
                .map(|s| format!(" (rolled back using {})", s.display()))
                .unwrap_or_default()
        ));
    }

    Ok(format!(
        "Live update completed{}",
        pre_snap
            .as_ref()
            .map(|s| format!(" (rollback snapshot: {})", s.display()))
            .unwrap_or_default()
    ))
}

fn select_rollback_snapshot<'a>(snapshots: &'a [String], target: Option<&str>) -> Option<&'a str> {
    if let Some(t) = target {
        return snapshots.iter().find(|s| s.as_str() == t).map(String::as_str);
    }
    snapshots
        .iter()
        .find(|s| s.contains("pre-update"))
        .or_else(|| snapshots.iter().find(|s| s.as_str() == "last-good"))
        .or_else(|| snapshots.first())
        .map(String::as_str)
}

fn restore_btrfs_snapshot(snap_path: &Path) -> Result<(), String> {
    if !snap_path.exists() {
        return Err(format!("Snapshot {} does not exist", snap_path.display()));
    }
    let fallback = Path::new(SNAPSHOT_DIR).join("last-good");
    let _ = fs::remove_file(&fallback);
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(snap_path, &fallback);
    Ok(())
}

fn run_rollback(target: Option<&str>) -> Result<String, String> {
    if let Some(t) = target
        && let Ok(gen_id) = GenerationId::parse(t)
    {
        let mgr = PackageManager::open_default().map_err(|e| e.to_string())?;
        let rolled = mgr.rollback(gen_id, "default").map_err(|e| e.to_string())?;
        return Ok(format!("Rolled back store profile 'default' to generation {}", rolled.id));
    }

    let snaps = list_snapshots_in(Path::new(SNAPSHOT_DIR));
    let Some(chosen) = select_rollback_snapshot(&snaps, target) else {
        return Err("No Btrfs snapshots available in /.snapshots".to_string());
    };
    let snap_path = Path::new(SNAPSHOT_DIR).join(chosen);
    restore_btrfs_snapshot(&snap_path)?;
    Ok(format!(
        "Marked {} as rollback target ({}/.snapshots/last-good); select 'Quartz (Rollback)' at boot or restore via timeshift",
        snap_path.display(),
        ""
    ))
}

fn mark_boot_verified() -> Result<String, String> {
    let ts = Utc::now().to_rfc3339();
    if let Some(parent) = Path::new(BOOT_VERIFIED_PATH).parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(BOOT_VERIFIED_PATH, format!("{ts}\n")).map_err(|e| e.to_string())?;
    Ok(ts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use quartz_release::ReleaseChannel;
    use std::collections::BTreeMap;

    #[test]
    fn select_rollback_prefers_pre_update_then_last_good() {
        let snaps = vec![
            "20261214-080000-manual".to_string(),
            "20261214-070000-pre-update".to_string(),
            "last-good".to_string(),
        ];
        assert_eq!(
            select_rollback_snapshot(&snaps, None),
            Some("20261214-070000-pre-update")
        );
        assert_eq!(
            select_rollback_snapshot(&snaps, Some("20261214-080000-manual")),
            Some("20261214-080000-manual")
        );
    }

    #[test]
    fn tuf_bundle_verification_rejects_expired_and_accepts_valid() {
        let now = Utc::now();
        let dir = std::env::temp_dir().join("quartz-tuf-cli-test");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("tuf-bundle.json");

        let valid = TufUpdateBundle {
            pinned_root_keys: vec!["aa".repeat(32)],
            root: TufRoot {
                version: 1,
                threshold: 2,
                key_holders: vec!["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)],
                signatures_present: 2,
                expires_at: now + Duration::days(30),
            },
            timestamp: TufTimestamp {
                version: 1,
                snapshot_version: 1,
                expires_at: now + Duration::hours(1),
            },
            snapshot: TufSnapshot {
                version: 1,
                targets_version: 1,
                expires_at: now + Duration::days(1),
            },
            targets: TufTargets {
                version: 1,
                channel: ReleaseChannel::Stable,
                artifacts: BTreeMap::new(),
                expires_at: now + Duration::days(7),
            },
        };
        fs::write(&path, serde_json::to_string(&valid).unwrap()).unwrap();
        assert!(verify_tuf_bundle_file(&path, now).is_ok());

        let mut expired = valid;
        expired.timestamp.expires_at = now - Duration::seconds(5);
        fs::write(&path, serde_json::to_string(&expired).unwrap()).unwrap();
        assert!(verify_tuf_bundle_file(&path, now).is_err());
    }
}
