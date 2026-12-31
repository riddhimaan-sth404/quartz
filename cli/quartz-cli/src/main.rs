//! `quartz` CLI: platform diagnostics, capability probing, and audit inspection (§28.1, §30.3).

mod system_ops;

use system_ops::{SystemCommands, handle_system_command};

use clap::{Parser, Subcommand};
use quartz_audit::EventAuthority;
use quartz_backend::DomainBackend;
use quartz_linux_backend::LinuxDomainBackend;
use quartz_package::PackageLayer;
use quartz_pkgmgr::PackageManager;
use quartz_store::PlatformStore;
use quartz_types::{ApiVersion, GenerationId};

#[derive(Parser)]
#[command(
    name = "quartz",
    version,
    about = "Quartz platform CLI (v0.1 baseline)"
)]
struct Cli {
    /// Output machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Probe host Linux backend capabilities honestly (INV-11, INV-22)
    Probe,
    /// Show platform API version and status
    Status,
    /// Initialize T1 Ed25519 signing key and publish verifying key for T2 helper
    T1Init,
    /// Query the running diagnostic daemon over its local Unix socket.
    #[cfg(target_os = "linux")]
    DaemonStatus,
    /// Create or list projects owned by your local account.
    #[cfg(target_os = "linux")]
    Project {
        #[command(subcommand)]
        action: ProjectCommands,
    },
    /// Verify tamper-evident audit chain in a SQLite WAL store
    VerifyAudit {
        /// Path to the Quartz SQLite store
        #[arg(long, default_value = "/var/lib/quartz-platform/platform.db")]
        db: String,
    },
    /// Dynamically manage isolated security domains
    Domain {
        #[command(subcommand)]
        action: DomainCommands,
    },
    /// Run a command inside an isolated domain (auto-provisions an ephemeral domain if --domain is omitted)
    Run {
        /// Existing domain ID to reuse
        #[arg(long)]
        domain: Option<String>,
        /// Label for the dynamically created ephemeral domain
        #[arg(long, default_value = "dynamic-run")]
        label: String,
        /// Command and arguments to execute inside the domain
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Axon — unified Arch + AUR package manager backed by the immutable store
    Pkg {
        #[command(subcommand)]
        action: PkgCommands,
    },
    /// Show recent platform audit events
    Events {
        #[arg(long, default_value = "/var/lib/quartz-platform/platform.db")]
        db: String,
        /// Emit OCSF-compatible JSONL for SIEM ingestion
        #[arg(long, default_value_t = false)]
        ocsf: bool,
    },
    /// Live system updates, Btrfs snapshots, and built-in rollback
    System {
        #[command(subcommand)]
        action: SystemCommands,
    },
    /// Check host kernel readiness, Landlock/seccomp/cgroup support, and T1/T2 sockets
    Doctor,
    /// Validate or dry-test a Rego HTTPS egress policy file
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Emit Prometheus-compatible node metrics
    Metrics {
        #[arg(long, default_value = "/var/lib/quartz-platform/platform.db")]
        db: String,
    },
    /// Export a sanitized diagnostic support bundle JSON
    SupportBundle {
        #[arg(long, default_value = "/var/lib/quartz-platform/platform.db")]
        db: String,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Parse a Rego HTTPS egress policy and optionally test a single request
    Check {
        /// Path to the .rego policy file
        file: String,
        /// Optional host to test (e.g. api.openai.com)
        #[arg(long)]
        host: Option<String>,
        /// Port to test when --host is given
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// HTTP method to test when --host is given
        #[arg(long, default_value = "POST")]
        method: String,
        /// Request path to test when --host is given
        #[arg(long, default_value = "/")]
        path: String,
    },
    /// Write a commented starter Rego HTTPS egress policy
    Init {
        /// Output path for the starter policy
        #[arg(default_value = "policy.rego")]
        file: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
enum ProjectCommands {
    Create {
        name: String,
        /// Reuse the same UUID when retrying a creation whose outcome is unknown.
        #[arg(long)]
        request_id: Option<String>,
    },
    List,
}

#[derive(Subcommand)]
enum DomainCommands {
    /// List active and recorded security domains
    List,
    /// Create and provision a new isolated domain with in-domain canary verification
    Create {
        label: String,
        #[arg(long)]
        tier: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_degraded: bool,
    },
    /// Run in-domain isolation canary verification on a domain
    Canary { domain_id: String },
    /// Freeze (suspend) a domain
    Freeze { domain_id: String },
    /// Resume a suspended domain
    Resume { domain_id: String },
    /// Terminate and destroy a domain
    Terminate { domain_id: String },
    /// Inspect runtime state of a domain
    Inspect { domain_id: String },
    /// Collect live cgroup/resource metrics for a domain
    Metrics { domain_id: String },
    /// Quarantine (freeze and isolate) a domain
    Quarantine { domain_id: String },
    /// Snapshot a domain's state
    Snapshot {
        domain_id: String,
        #[arg(long, default_value = "manual")]
        label: String,
    },
    /// Restore a domain from a snapshot
    Restore {
        domain_id: String,
        #[arg(long, default_value = "clean")]
        label: String,
    },
}

#[derive(Subcommand)]
enum PkgCommands {
    /// Sync Arch repository databases via libalpm
    Sync {
        #[arg(long)]
        force: bool,
    },
    /// Search Arch repos (libalpm) and AUR (RPC v5)
    Search { query: String },
    /// Show package details from Arch repos or AUR
    Info { package: String },
    /// Install a package into an isolated profile (never mutates base OS)
    Install {
        package: String,
        #[arg(long, default_value = "default")]
        profile: String,
    },
    /// Remove a package from a profile and publish a new generation
    Remove {
        package: String,
        #[arg(long, default_value = "default")]
        profile: String,
    },
    /// List packages installed in a profile
    List {
        #[arg(long, default_value = "default")]
        profile: String,
    },
    /// List immutable store generations
    Generations,
    /// Roll back to a verified generation
    Rollback {
        generation_id: String,
        #[arg(long, default_value = "default")]
        profile: String,
    },
    /// Verify content-addressed blobs and generations in the immutable store
    Verify,
}

fn main() {
    // nosemgrep: rust.lang.security.args.args
    let mut args: Vec<String> = std::env::args().collect();
    let bin_name = args
        .first()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let cli = if bin_name == "axon" {
        let mut rewritten = Vec::with_capacity(args.len() + 1);
        rewritten.push(args.remove(0));
        rewritten.push("pkg".to_string());
        rewritten.extend(args);
        Cli::parse_from(rewritten)
    } else {
        Cli::parse()
    };

    match cli.command {
        Commands::Probe => {
            let backend = LinuxDomainBackend::new();
            match backend.probe_capabilities() {
                Ok(caps) => {
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&caps).unwrap());
                    } else {
                        println!("Backend: {}", caps.backend_name);
                        println!("  namespaces:         {:?}", caps.namespaces);
                        println!("  cgroups_v2:         {:?}", caps.cgroups_v2);
                        println!("  seccomp:            {:?}", caps.seccomp);
                        println!("  landlock:           {:?}", caps.landlock);
                        println!("  netns_egress_proxy: {:?}", caps.netns_egress_proxy);
                        println!("  rootless:           {:?}", caps.rootless);
                        println!("  pidfd:              {:?}", caps.pidfd);
                        println!("  supports_freeze:    {}", caps.supports_freeze);
                    }
                }
                Err(e) => {
                    eprintln!("Probe error: {e}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::DaemonStatus => {
            use std::io::Read;
            use std::os::unix::net::UnixStream;
            use std::time::Duration;
            let result = (|| -> Result<quartz_api::DaemonStatus, Box<dyn std::error::Error>> {
                let stream = UnixStream::connect(quartz_api::diagnostics_socket())?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut bytes = Vec::new();
                stream.take(65537).read_to_end(&mut bytes)?;
                if bytes.len() > 65536 {
                    return Err("oversized diagnostics response".into());
                }
                let report: quartz_api::DaemonStatus = serde_json::from_slice(&bytes)?;
                if !report.api_version.is_compatible_with(&ApiVersion::CURRENT) {
                    return Err("unsupported diagnostics version".into());
                }
                Ok(report)
            })();
            match result {
                Ok(report) if cli.json => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap())
                }
                Ok(report) => println!(
                    "quartzd {} ({}) authenticated uid {}",
                    report.api_version, report.backend.backend_name, report.peer_uid
                ),
                Err(err) => {
                    eprintln!("Daemon status unavailable: {err}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::Project { action } => {
            if let Err(err) = run_projects(action, cli.json) {
                report_error("Project request failed", err.as_ref());
                std::process::exit(1);
            }
        }
        Commands::T1Init => {
            use std::os::unix::fs::PermissionsExt;
            let to_hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            let from_hex_32 = |s: &str| -> Option<[u8; 32]> {
                let s = s.trim();
                if s.len() != 64 {
                    return None;
                }
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
                }
                Some(out)
            };
            let t1_dir = std::path::Path::new("/var/lib/quartz-t1");
            let etc_dir = std::path::Path::new("/etc/quartz");
            let _ = std::fs::create_dir_all(t1_dir);
            let _ = std::fs::create_dir_all(etc_dir);
            let key_path = t1_dir.join("signing.key");
            let pub_path = etc_dir.join("t1-verifying.key");
            let service = if key_path.exists()
                && let Ok(hex_bytes) = std::fs::read_to_string(&key_path)
                && let Some(arr) = from_hex_32(&hex_bytes)
            {
                quartz_policy::PolicyService::from_signing_key_bytes(&arr)
            } else {
                let svc = quartz_policy::PolicyService::new_software();
                let _ = std::fs::write(&key_path, to_hex(&svc.signing_key_bytes()));
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
                svc
            };
            let pub_hex = to_hex(&service.verifying_key().to_bytes());
            if let Err(e) = std::fs::write(&pub_path, &pub_hex) {
                eprintln!("Failed to write {}: {e}", pub_path.display());
                std::process::exit(1);
            }
            let _ = std::fs::set_permissions(&pub_path, std::fs::Permissions::from_mode(0o644));
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "t1_verifying_key": pub_hex,
                        "path": pub_path,
                    })
                );
            } else {
                println!("T1 verifying key published to {}", pub_path.display());
            }
        }
        Commands::Status => {
            let info = serde_json::json!({
                "api_version": ApiVersion::CURRENT.to_string(),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "privilege_tiers": ["T0 (quartzd)", "T1 (policy)", "T2 (privileged-helper)"],
            });
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&info).unwrap());
            } else {
                println!("Quartz Platform CLI");
                println!("  API version: {}", ApiVersion::CURRENT);
                println!(
                    "  Host OS/Arch: {}/{}",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
            }
        }
        Commands::VerifyAudit { db } => {
            if db == "/var/lib/quartz-platform/platform.db"
                && let Some(res) = call_platform_daemon(quartz_api::PlatformOperation::VerifyAudit)
            {
                match res {
                    Ok(quartz_api::ApiResponse::AuditStatus {
                        events,
                        head_hash,
                        verified,
                    }) => {
                        if verified {
                            println!("Audit chain verified: {events} events, head={head_hash}");
                            return;
                        }
                        eprintln!("Audit integrity check FAILED");
                        std::process::exit(2);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("Audit integrity check FAILED: {e}");
                        std::process::exit(2);
                    }
                }
            }
            if db == "/var/lib/quartz-platform/platform.db" {
                require_sudo("quartz verify-audit");
            }
            match PlatformStore::open_read_only(&db) {
                Ok(store) => match store.load_audit_chain(EventAuthority::PlatformAudit) {
                    Ok(chain) => {
                        println!(
                            "Audit chain verified: {} events, head={}",
                            chain.len(),
                            chain.head_hash()
                        );
                    }
                    Err(e) => {
                        eprintln!("Audit integrity check FAILED: {e}");
                        std::process::exit(2);
                    }
                },
                Err(e) => {
                    eprintln!("Failed to open store {db}: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Pkg { action } => handle_pkg(action, cli.json),
        Commands::Domain { action } => {
            if let Err(err) = handle_domain(action, cli.json) {
                report_error("Domain operation failed", err.as_ref());
                std::process::exit(1);
            }
        }
        Commands::Run {
            domain,
            label,
            command,
        } => {
            if let Err(err) = handle_dynamic_run(domain, label, command, cli.json) {
                report_error("Dynamic domain execution failed", err.as_ref());
                std::process::exit(1);
            }
        }
        Commands::Events { db, ocsf } => {
            if db == "/var/lib/quartz-platform/platform.db"
                && let Some(res) =
                    call_platform_daemon(quartz_api::PlatformOperation::ListEvents { limit: 25 })
            {
                match res {
                    Ok(quartz_api::ApiResponse::Events(events)) => {
                        if ocsf {
                            for ev in &events {
                                println!(
                                    "{}",
                                    serde_json::json!({
                                        "class_uid": 6003,
                                        "category_uid": 6,
                                        "activity_name": format!("{:?}", ev.event_type),
                                        "time": ev.timestamp.to_rfc3339(),
                                        "metadata": {
                                            "product": { "name": "Quartz", "version": env!("CARGO_PKG_VERSION") },
                                            "uid": ev.sequence.to_string(),
                                        }
                                    })
                                );
                            }
                        } else if cli.json {
                            println!("{}", serde_json::to_string_pretty(&events).unwrap());
                        } else {
                            for ev in &events {
                                println!("#{} {:?} {}", ev.sequence, ev.event_type, ev.timestamp);
                            }
                        }
                        return;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("Failed to load events: {e}");
                        std::process::exit(1);
                    }
                }
            }
            if db == "/var/lib/quartz-platform/platform.db" {
                require_sudo("quartz events");
            }
            match PlatformStore::open_read_only(&db) {
                Ok(store) => match store.load_audit_chain(EventAuthority::PlatformAudit) {
                    Ok(chain) => {
                        let events = chain.records();
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(events).unwrap());
                        } else {
                            for ev in events.iter().rev().take(25).rev() {
                                println!("#{} {:?} {}", ev.sequence, ev.event_type, ev.timestamp);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to load events: {e}");
                        std::process::exit(1);
                    }
                },
                Err(e) => {
                    eprintln!("Failed to open store {db}: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::System { action } => handle_system_command(action, cli.json),
        Commands::Doctor => {
            let caps = LinuxDomainBackend::new().probe_capabilities().ok();
            let cgroup_v2 = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
            let t1_up = std::path::Path::new("/run/quartz-t1/policy.sock").exists();
            let t2_up = std::path::Path::new("/run/quartz-t2/t2-helper.sock").exists();
            let report = serde_json::json!({
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "cgroup_v2": cgroup_v2,
                "t1_socket": t1_up,
                "t2_socket": t2_up,
                "capabilities": caps,
            });
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!("Quartz Doctor");
                println!(
                    "  cgroup v2:  {}",
                    if cgroup_v2 {
                        "OK"
                    } else {
                        "MISSING  -> enable cgroup v2 (systemd.unified_cgroup_hierarchy=1)"
                    }
                );
                println!(
                    "  T1 socket:  {}",
                    if t1_up {
                        "UP"
                    } else {
                        "DOWN     -> sudo systemctl enable --now quartz-t1-policy"
                    }
                );
                println!(
                    "  T2 socket:  {}",
                    if t2_up {
                        "UP"
                    } else {
                        "DOWN     -> sudo systemctl enable --now quartz-t2-helper"
                    }
                );
                if let Some(c) = caps {
                    println!("  backend:    {}", c.backend_name);
                    println!("  landlock:   {:?}", c.landlock);
                    println!("  seccomp:    {:?}", c.seccomp);
                }
            }
        }
        Commands::Policy { action } => match action {
            PolicyCommands::Init { file } => {
                let template = "\
package quartz.egress
default allow = false

allow {
    input.host == \"api.openai.com\"
    input.port == 443
    input.method == \"POST\"
    startswith(input.path, \"/v1/\")
}

allow {
    input.host == \"api.anthropic.com\"
    input.port == 443
    input.method == \"POST\"
    startswith(input.path, \"/v1/\")
}

allow {
    input.host == \"api.github.com\"
    input.port == 443
    input.method == \"GET\"
    startswith(input.path, \"/repos/\")
}
";
                if let Err(e) = std::fs::write(&file, template) {
                    eprintln!("failed to write {file}: {e}");
                    std::process::exit(1);
                }
                println!("wrote starter policy to {file}");
            }
            PolicyCommands::Check {
                file,
                host,
                port,
                method,
                path,
            } => {
                let src = match std::fs::read_to_string(&file) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to read policy {file}: {e}");
                        std::process::exit(1);
                    }
                };
                let rego = match quartz_backend::egress::RegoHttpsPolicy::parse(&src) {
                    Ok(p) => p,
                    Err(e) => {
                        report_error("invalid policy", &e);
                        std::process::exit(1);
                    }
                };
                let decision = host
                    .as_deref()
                    .map(|h| rego.evaluate(h, port, &method, &path));
                if cli.json {
                    let out = serde_json::json!({
                        "file": file,
                        "default_allow": rego.default_allow,
                        "allow_rules": rego.allow_rules.len(),
                        "deny_rules": rego.deny_rules.len(),
                        "decision": decision.as_ref().map(|r| match r {
                            Ok(()) => serde_json::json!({"allowed": true}),
                            Err(e) => serde_json::json!({"allowed": false, "reason": e.message}),
                        }),
                    });
                    println!("{}", serde_json::to_string_pretty(&out).unwrap());
                } else {
                    println!(
                        "policy ok: default_allow={} allow_rules={} deny_rules={}",
                        rego.default_allow,
                        rego.allow_rules.len(),
                        rego.deny_rules.len()
                    );
                    if let Some(res) = decision {
                        match res {
                            Ok(()) => {
                                println!("ALLOW {method} https://{}:{port}{path}", host.unwrap())
                            }
                            Err(e) => {
                                println!("DENY  {}", e.message);
                                std::process::exit(2);
                            }
                        }
                    }
                }
            }
        },
        Commands::Metrics { db } => {
            let cgroup_v2 =
                u8::from(std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists());
            let t1_up = u8::from(std::path::Path::new("/run/quartz-t1/policy.sock").exists());
            let t2_up = u8::from(std::path::Path::new("/run/quartz-t2/t2-helper.sock").exists());
            let domains = PlatformStore::open_read_only(&db)
                .and_then(|s| s.load_domains())
                .map(|d| d.len())
                .unwrap_or(0);
            println!(
                "# HELP quartz_cgroup_v2_available Whether cgroup v2 controllers are present."
            );
            println!("# TYPE quartz_cgroup_v2_available gauge");
            println!("quartz_cgroup_v2_available {cgroup_v2}");
            println!("# HELP quartz_t1_socket_up Whether T1 policy socket exists.");
            println!("# TYPE quartz_t1_socket_up gauge");
            println!("quartz_t1_socket_up {t1_up}");
            println!("# HELP quartz_t2_socket_up Whether T2 helper socket exists.");
            println!("# TYPE quartz_t2_socket_up gauge");
            println!("quartz_t2_socket_up {t2_up}");
            println!("# HELP quartz_domains_total Recorded domains in the platform store.");
            println!("# TYPE quartz_domains_total gauge");
            println!("quartz_domains_total {domains}");
        }
        Commands::SupportBundle { db } => {
            let caps = LinuxDomainBackend::new().probe_capabilities().ok();
            let audit_summary = PlatformStore::open_read_only(&db)
                .and_then(|s| s.load_audit_chain(EventAuthority::PlatformAudit))
                .map(|c| serde_json::json!({ "events": c.len(), "head_hash": c.head_hash() }))
                .unwrap_or_else(|_| serde_json::json!({ "events": 0, "status": "unavailable" }));
            let bundle = serde_json::json!({
                "api_version": ApiVersion::CURRENT.to_string(),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "capabilities": caps,
                "audit": audit_summary,
            });
            println!("{}", serde_json::to_string_pretty(&bundle).unwrap());
        }
    }
}

fn default_platform_db() -> String {
    std::env::var("QUARTZ_PLATFORM_DB")
        .unwrap_or_else(|_| "/var/lib/quartz-platform/platform.db".to_string())
}

/// Print an error plus an actionable hint when it is a platform error.
fn report_error(prefix: &str, error: &(dyn std::error::Error + 'static)) {
    eprintln!("{prefix}: {error}");
    if let Some(quartz) = error.downcast_ref::<quartz_types::QuartzError>() {
        let hint = quartz.class.hint();
        if !hint.is_empty() {
            eprintln!("  Try: {hint}");
        }
    }
}

#[cfg(target_os = "linux")]
fn call_platform_daemon(
    operation: quartz_api::PlatformOperation,
) -> Option<Result<quartz_api::ApiResponse, Box<dyn std::error::Error>>> {
    use quartz_api::{ApiResponse, PlatformClientEnvelope};
    use quartz_types::QuartzResult;
    use std::io::Read;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(quartz_api::platform_socket()).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let env = PlatformClientEnvelope {
        schema_version: ApiVersion::CURRENT,
        idempotency_key: None,
        operation,
        human_approved: true,
    };
    if let Err(e) = serde_json::to_writer(&mut stream, &env) {
        return Some(Err(e.into()));
    }
    let _ = stream.shutdown(Shutdown::Write);
    let mut bytes = Vec::new();
    if let Err(e) = stream.take(1_048_576).read_to_end(&mut bytes) {
        return Some(Err(e.into()));
    }
    let res: QuartzResult<ApiResponse> = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => return Some(Err(e.into())),
    };
    Some(res.map_err(|e| format!("{:?}: {}", e.class, e.message).into()))
}

fn handle_domain(action: DomainCommands, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    use quartz_audit::PlatformEventKind;
    use quartz_backend::{DomainSpec, NetworkMode};
    use quartz_domain::DomainManager;
    use quartz_resource::ResourceBudget;
    use quartz_types::{CorrelationId, DomainId, PrincipalId, SecurityTier, StateClass};

    #[cfg(target_os = "linux")]
    if quartz_api::platform_socket().exists() {
        use quartz_api::{ApiResponse, PlatformOperation};
        match &action {
            DomainCommands::List => {
                if let Some(res) = call_platform_daemon(PlatformOperation::ListDomains)
                    && let ApiResponse::Domains(list) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&list)?);
                    } else if list.is_empty() {
                        println!("No security domains configured.");
                    } else {
                        for d in list {
                            println!(
                                "{}  label={:<18} desired={:?} actual={:?} tier={:?}",
                                d.id,
                                d.spec.label,
                                d.desired_state,
                                d.actual_state,
                                d.spec.requested_tier
                            );
                        }
                    }
                    return Ok(());
                }
            }
            DomainCommands::Create {
                label,
                tier,
                allow_degraded,
            } => {
                let effective_tier = tier.clone().unwrap_or_else(|| {
                    std::fs::read_to_string("/etc/quartz/default-tier")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "standard".into())
                });
                let requested_tier = match effective_tier.to_lowercase().as_str() {
                    "strict" => SecurityTier::Strict,
                    "degraded" => SecurityTier::Degraded,
                    _ => SecurityTier::Standard,
                };
                let spec = DomainSpec {
                    owner: PrincipalId::parse("00000000-0000-0000-0000-000000000000")
                        .unwrap_or_else(|_| PrincipalId::new()),
                    label: label.clone(),
                    requested_tier,
                    allow_degraded: *allow_degraded,
                    budget: ResourceBudget::default(),
                    network_mode: NetworkMode::DefaultDeny,
                    writable_workspaces: Vec::new(),
                };
                if let Some(res) = call_platform_daemon(PlatformOperation::CreateDomain { spec })
                    && let ApiResponse::Domain(rec) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rec)?);
                    } else {
                        println!(
                            "Created & provisioned domain {} ({:?})",
                            rec.id, rec.actual_state
                        );
                    }
                    return Ok(());
                }
            }
            DomainCommands::Freeze { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(ApiResponse::Domains(list)) =
                    call_platform_daemon(PlatformOperation::ListDomains).transpose()?
                    && let Some(rec) = list.into_iter().find(|d| d.id == id)
                    && let Some(res) = call_platform_daemon(PlatformOperation::SuspendDomain {
                        domain_id: id,
                        expected_generation: rec.generation,
                    })
                    && let ApiResponse::Domain(updated) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!("Frozen domain {} ({:?})", updated.id, updated.actual_state);
                    }
                    return Ok(());
                }
            }
            DomainCommands::Resume { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(ApiResponse::Domains(list)) =
                    call_platform_daemon(PlatformOperation::ListDomains).transpose()?
                    && let Some(rec) = list.into_iter().find(|d| d.id == id)
                    && let Some(res) = call_platform_daemon(PlatformOperation::ResumeDomain {
                        domain_id: id,
                        expected_generation: rec.generation,
                    })
                    && let ApiResponse::Domain(updated) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!("Resumed domain {} ({:?})", updated.id, updated.actual_state);
                    }
                    return Ok(());
                }
            }
            DomainCommands::Terminate { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) = call_platform_daemon(PlatformOperation::DestroyDomain {
                    domain_id: id,
                    expected_generation: None,
                }) && let ApiResponse::Domain(updated) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!(
                            "Terminated domain {} ({:?})",
                            updated.id, updated.actual_state
                        );
                    }
                    return Ok(());
                }
            }
            DomainCommands::Canary { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) =
                    call_platform_daemon(PlatformOperation::ReconcileDomain { domain_id: id })
                    && let ApiResponse::Reconciled { domain, outcome } = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&domain)?);
                    } else {
                        println!("Reconciled {}: {:?}", domain.id, outcome);
                    }
                    return Ok(());
                }
            }
            DomainCommands::Inspect { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) =
                    call_platform_daemon(PlatformOperation::InspectDomain { domain_id: id })
                    && let ApiResponse::DomainObserved(obs) = res?
                {
                    println!("{}", serde_json::to_string_pretty(&obs)?);
                    return Ok(());
                }
            }
            DomainCommands::Metrics { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) =
                    call_platform_daemon(PlatformOperation::CollectMetrics { domain_id: id })
                    && let ApiResponse::Metrics(m) = res?
                {
                    println!("{}", serde_json::to_string_pretty(&m)?);
                    return Ok(());
                }
            }
            DomainCommands::Quarantine { domain_id } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) =
                    call_platform_daemon(PlatformOperation::QuarantineDomain { domain_id: id })
                    && let ApiResponse::Domain(updated) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!(
                            "Quarantined domain {} ({:?})",
                            updated.id, updated.actual_state
                        );
                    }
                    return Ok(());
                }
            }
            DomainCommands::Snapshot { domain_id, label } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) = call_platform_daemon(PlatformOperation::SnapshotDomain {
                    domain_id: id,
                    label: label.clone(),
                }) && let ApiResponse::Domain(updated) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!("Snapshotted domain {} ({})", updated.id, label);
                    }
                    return Ok(());
                }
            }
            DomainCommands::Restore { domain_id, label } => {
                let id = DomainId::parse(domain_id)?;
                if let Some(res) = call_platform_daemon(PlatformOperation::RestoreDomain {
                    domain_id: id,
                    label: label.clone(),
                }) && let ApiResponse::Domain(updated) = res?
                {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!(
                            "Restored domain {} from '{}' ({:?})",
                            updated.id, label, updated.actual_state
                        );
                    }
                    return Ok(());
                }
            }
        }
    }

    let db_path = default_platform_db();
    let mut store = PlatformStore::open(&db_path)?;
    let backend = LinuxDomainBackend::new();
    let mut mgr = DomainManager::from_records(store.load_domains()?);
    let mut audit = store.load_audit_chain(EventAuthority::PlatformAudit)?;

    let mut persist = |rec: &quartz_domain::DomainRecord,
                       kind: PlatformEventKind,
                       msg: &str|
     -> Result<(), Box<dyn std::error::Error>> {
        let ev = audit.append(
            kind,
            CorrelationId::new(),
            StateClass::Domain,
            serde_json::json!({ "domain_id": rec.id.to_string(), "label": rec.spec.label, "state": format!("{:?}", rec.actual_state), "msg": msg }),
        )?;
        store.commit_domain_and_event(rec, &ev)?;
        Ok(())
    };

    match action {
        DomainCommands::List => {
            let list: Vec<_> = mgr.list().into_iter().cloned().collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No security domains configured.");
            } else {
                for d in list {
                    println!(
                        "{}  label={:<18} desired={:?} actual={:?} tier={:?}",
                        d.id, d.spec.label, d.desired_state, d.actual_state, d.spec.requested_tier
                    );
                }
            }
        }
        DomainCommands::Create {
            label,
            tier,
            allow_degraded,
        } => {
            let effective_tier = tier.unwrap_or_else(|| {
                std::fs::read_to_string("/etc/quartz/default-tier")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "standard".into())
            });
            let requested_tier = match effective_tier.to_lowercase().as_str() {
                "strict" => SecurityTier::Strict,
                "degraded" => SecurityTier::Degraded,
                _ => SecurityTier::Standard,
            };
            let spec = DomainSpec {
                owner: PrincipalId::new(),
                label,
                requested_tier,
                allow_degraded,
                budget: ResourceBudget::default(),
                network_mode: NetworkMode::DefaultDeny,
                writable_workspaces: Vec::new(),
            };
            let rec = mgr.create_and_prepare(&backend, spec)?;
            persist(
                &rec,
                PlatformEventKind::DomainReady,
                "created and canary-verified",
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "Created & provisioned domain {} ({:?})",
                    rec.id, rec.actual_state
                );
            }
        }
        DomainCommands::Canary { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let _ = backend.create_domain(id, &existing.spec, existing.generation);
            let report = backend.prepare_domain(id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Canary {}: passed={} ({})",
                    report.domain_id, report.passed, report.details
                );
            }
        }
        DomainCommands::Freeze { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let obj_gen = mgr.get(id)?.generation;
            let existing = mgr.get(id)?.clone();
            let _ = backend.create_domain(id, &existing.spec, obj_gen);
            let rec = mgr.suspend_domain(&backend, id, obj_gen)?;
            persist(&rec, PlatformEventKind::DomainSuspended, "domain frozen")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("Frozen domain {} ({:?})", rec.id, rec.actual_state);
            }
        }
        DomainCommands::Resume { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let obj_gen = existing.generation;
            let _ = backend.create_domain(id, &existing.spec, obj_gen);
            let rec = mgr.resume_domain(&backend, id, obj_gen)?;
            persist(&rec, PlatformEventKind::DomainActivated, "domain resumed")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("Resumed domain {} ({:?})", rec.id, rec.actual_state);
            }
        }
        DomainCommands::Terminate { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let obj_gen = existing.generation;
            let _ = backend.create_domain(id, &existing.spec, obj_gen);
            let rec = mgr.destroy_domain(&backend, id, Some(obj_gen))?;
            persist(
                &rec,
                PlatformEventKind::DomainDestroyed,
                "domain terminated",
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("Terminated domain {} ({:?})", rec.id, rec.actual_state);
            }
        }
        DomainCommands::Inspect { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let _ = backend.create_domain(id, &existing.spec, existing.generation);
            let obs = backend.inspect_domain(id)?;
            println!("{}", serde_json::to_string_pretty(&obs)?);
        }
        DomainCommands::Metrics { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let _ = backend.create_domain(id, &existing.spec, existing.generation);
            let m = backend.collect_metrics(id)?;
            println!("{}", serde_json::to_string_pretty(&m)?);
        }
        DomainCommands::Quarantine { domain_id } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let _ = backend.create_domain(id, &existing.spec, existing.generation);
            let rec = mgr.quarantine_domain(&backend, id)?;
            persist(
                &rec,
                PlatformEventKind::DomainSuspended,
                "domain quarantined",
            )?;
            println!("Quarantined domain {} ({:?})", rec.id, rec.actual_state);
        }
        DomainCommands::Snapshot { domain_id, label } => {
            let id = DomainId::parse(&domain_id)?;
            let rec = mgr.get(id)?.clone();
            persist(
                &rec,
                PlatformEventKind::DomainReady,
                &format!("snapshot:{label}"),
            )?;
            println!("Recorded snapshot '{}' for domain {}", label, rec.id);
        }
        DomainCommands::Restore { domain_id, label } => {
            let id = DomainId::parse(&domain_id)?;
            let existing = mgr.get(id)?.clone();
            let _ = backend.create_domain(id, &existing.spec, existing.generation);
            let _ = mgr.quarantine_domain(&backend, id);
            let rec = mgr.complete_restore(&backend, id)?;
            persist(
                &rec,
                PlatformEventKind::DomainReady,
                &format!("restored:{label}"),
            )?;
            println!(
                "Restored domain {} from '{}' ({:?})",
                rec.id, label, rec.actual_state
            );
        }
    }
    Ok(())
}

fn handle_dynamic_run(
    domain: Option<String>,
    label: String,
    command: Vec<String>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use quartz_api::{ApiResponse, PlatformOperation};
    use quartz_backend::{DomainSpec, ExecutionSpec, NetworkMode};
    use quartz_resource::ResourceBudget;
    use quartz_types::{DomainId, ExecutionId, ObjectGeneration, PrincipalId, SecurityTier};

    let cmd = command.first().ok_or("missing command")?.clone();
    let args = command[1..].to_vec();
    let mut created_ephemeral = false;
    let (domain_id, expected_generation) = if let Some(ref d) = domain {
        let id = DomainId::parse(d)?;
        let obj_gen = if let Some(Ok(ApiResponse::DomainObserved(obs))) =
            call_platform_daemon(PlatformOperation::InspectDomain { domain_id: id })
        {
            obs.generation
        } else {
            ObjectGeneration::INITIAL
        };
        (id, obj_gen)
    } else {
        let spec = DomainSpec {
            owner: PrincipalId::parse("00000000-0000-0000-0000-000000000000")?,
            label,
            requested_tier: SecurityTier::Standard,
            allow_degraded: true,
            budget: ResourceBudget::default(),
            network_mode: NetworkMode::DefaultDeny,
            writable_workspaces: Vec::new(),
        };
        if let Some(res) = call_platform_daemon(PlatformOperation::CreateDomain { spec })
            && let ApiResponse::Domain(rec) = res?
        {
            created_ephemeral = true;
            (rec.id, rec.generation)
        } else {
            return Err("quartzd daemon is not running; cannot create dynamic domain".into());
        }
    };

    let exec_spec = ExecutionSpec {
        execution_id: ExecutionId::new(),
        command: cmd,
        args,
    };
    let start_res = call_platform_daemon(PlatformOperation::StartExecution {
        domain_id,
        expected_generation,
        exec_spec,
    });
    let output = match start_res {
        Some(Ok(ApiResponse::Domain(rec))) => rec,
        Some(Err(err)) => {
            if created_ephemeral {
                let _ = call_platform_daemon(PlatformOperation::DestroyDomain {
                    domain_id,
                    expected_generation: None,
                });
            }
            return Err(err);
        }
        _ => return Err("quartzd failed to start execution".into()),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "Executed in {} domain {} (gen {})",
            if created_ephemeral {
                "ephemeral"
            } else {
                "existing"
            },
            output.id,
            output.generation.0
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_projects(action: ProjectCommands, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use quartz_api::{ProjectOperation, ProjectRequest};
    use quartz_store::ProjectRecord;
    use quartz_types::{ProjectId, QuartzResult};

    let mut operation = match action {
        ProjectCommands::Create { name, request_id } => ProjectOperation::Create {
            request_id: match request_id {
                Some(id) => ProjectId::parse(id.strip_prefix("prj_").unwrap_or(&id))?,
                None => ProjectId::new(),
            },
            name,
        },
        ProjectCommands::List => ProjectOperation::List { after: None },
    };
    let mut projects = Vec::new();
    loop {
        let listing = matches!(operation, ProjectOperation::List { .. });
        let mut stream = UnixStream::connect(quartz_api::project_socket())?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        serde_json::to_writer(
            &mut stream,
            &ProjectRequest {
                api_version: ApiVersion::CURRENT,
                operation,
            },
        )?;
        stream.shutdown(Shutdown::Write)?;
        let mut bytes = Vec::new();
        stream.take(524_289).read_to_end(&mut bytes)?;
        if bytes.len() > 524_288 {
            return Err("oversized project response".into());
        }
        let page: Vec<ProjectRecord> = serde_json::from_slice::<QuartzResult<_>>(&bytes)??;
        let next = page.last().map(|project| project.id);
        let exhausted = page.is_empty();
        projects.extend(page);
        if !listing || exhausted {
            break;
        }
        operation = ProjectOperation::List { after: next };
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&projects)?);
    } else {
        for project in projects {
            println!("{}\t{}", project.id, project.name);
        }
    }
    Ok(())
}

pub(crate) fn is_effective_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    // Format: Uid:\t<real>\t<effective>\t<saved>\t<fs>
                    let mut fields = rest.split_whitespace();
                    let _real = fields.next();
                    if let Some(euid) = fields.next() {
                        return euid == "0";
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

pub(crate) fn require_sudo(cmd_name: &str) {
    if !is_effective_root() {
        eprintln!("{cmd_name} must be run with sudo (root privileges required).");
        std::process::exit(1);
    }
}

fn handle_pkg(action: PkgCommands, json: bool) {
    require_sudo("axon");
    let mgr = match PackageManager::open_default() {
        Ok(m) => m,
        Err(e) => {
            report_error("Package store unavailable", &e);
            std::process::exit(1);
        }
    };
    match action {
        PkgCommands::Sync { force } => {
            if let Err(e) = mgr.sync_arch_repos(force) {
                report_error("Sync failed", &e);
                std::process::exit(1);
            }
            println!("Synced Arch repositories into isolated store.");
        }
        PkgCommands::Search { query } => match mgr.search(&query) {
            Ok(hits) if json => println!("{}", serde_json::to_string_pretty(&hits).unwrap()),
            Ok(hits) => {
                for p in hits {
                    println!(
                        "[{}] {} {} - {}",
                        p.source_label(),
                        p.name(),
                        p.version(),
                        p.description()
                    );
                }
            }
            Err(e) => {
                report_error("Search failed", &e);
                std::process::exit(1);
            }
        },
        PkgCommands::Info { package } => match mgr.info(&package) {
            Ok(p) if json => println!("{}", serde_json::to_string_pretty(&p).unwrap()),
            Ok(p) => {
                println!("Name   : {}", p.name());
                println!("Version: {}", p.version());
                println!("Source : {}", p.source_label());
                println!("Desc   : {}", p.description());
                println!("Depends: {}", p.depends().join(", "));
            }
            Err(e) => {
                report_error("Info failed", &e);
                std::process::exit(1);
            }
        },
        PkgCommands::Install { package, profile } => {
            match mgr.install(&package, &profile, PackageLayer::UserApp) {
                Ok((pkg, generation)) if json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({ "package": pkg, "generation": generation })
                        )
                        .unwrap()
                    );
                }
                Ok((pkg, generation)) => {
                    println!(
                        "Installed {} {} ({}) into profile '{}' -> generation {}",
                        pkg.name, pkg.version, pkg.source, profile, generation.id
                    );
                }
                Err(e) => {
                    report_error("Install failed", &e);
                    std::process::exit(1);
                }
            }
        }
        PkgCommands::Remove { package, profile } => match mgr.remove(&package, &profile) {
            Ok(generation) => println!(
                "Removed {package} from '{profile}' -> generation {}",
                generation.id
            ),
            Err(e) => {
                report_error("Remove failed", &e);
                std::process::exit(1);
            }
        },
        PkgCommands::List { profile } => match mgr.list_profile(&profile) {
            Ok(state) if json => println!("{}", serde_json::to_string_pretty(&state).unwrap()),
            Ok(state) => {
                println!(
                    "Profile '{}' (layer {:?}, active gen {:?}):",
                    state.name, state.layer, state.active_generation
                );
                for pkg in state.packages.values() {
                    println!(
                        "  {} {} [{}] -> {}",
                        pkg.name,
                        pkg.version,
                        pkg.source,
                        pkg.store_path.display()
                    );
                }
            }
            Err(e) => {
                report_error("List failed", &e);
                std::process::exit(1);
            }
        },
        PkgCommands::Generations => match mgr.generations() {
            Ok(gens) if json => println!("{}", serde_json::to_string_pretty(&gens).unwrap()),
            Ok(gens) => {
                for g in gens {
                    println!(
                        "{} | verified={} promoted={} | {}",
                        g.id, g.verified, g.promoted, g.published_at
                    );
                }
            }
            Err(e) => {
                report_error("Generations failed", &e);
                std::process::exit(1);
            }
        },
        PkgCommands::Rollback {
            generation_id,
            profile,
        } => {
            let Ok(id) = GenerationId::parse(&generation_id) else {
                eprintln!("Invalid generation ID: {generation_id}");
                std::process::exit(1);
            };
            match mgr.rollback(id, &profile) {
                Ok(generation) => println!(
                    "Rolled back profile '{profile}' to generation {}",
                    generation.id
                ),
                Err(e) => {
                    report_error("Rollback failed", &e);
                    std::process::exit(1);
                }
            }
        }
        PkgCommands::Verify => match mgr.verify_store() {
            Ok(rep) if json => println!("{}", serde_json::to_string_pretty(&rep).unwrap()),
            Ok(rep) => {
                println!(
                    "Store verification: passed={} (blobs={}, generations={})",
                    rep.passed, rep.blobs_checked, rep.generations_checked
                );
                if !rep.passed {
                    for err in rep.errors {
                        eprintln!("  ERROR: {err}");
                    }
                    std::process::exit(2);
                }
            }
            Err(e) => {
                report_error("Verify failed", &e);
                std::process::exit(1);
            }
        },
    }
}
