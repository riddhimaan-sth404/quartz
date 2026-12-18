//! Runs the shared isolation probe inside a real Quartz Linux Domain.
//!
//! Used by `benchmarks/run-benchmark.sh`: the harness copies `probe.sh` to a
//! private scratch directory beforehand and reads the Domain's output file
//! afterwards. Paths come from `QUARTZ_BENCH_PROBE` / `QUARTZ_BENCH_OUT` (with
//! temp-dir defaults); the Domain gets a cleared environment, so both paths are
//! embedded in the command string.

use std::time::{Duration, Instant};

use quartz_backend::{DomainBackend, DomainSpec, ExecutionSpec, NetworkMode};
use quartz_linux_backend::LinuxDomainBackend;
use quartz_resource::ResourceBudget;
use quartz_types::{
    DomainId, ExecutionId, ObjectGeneration, PrincipalId, SecurityTier,
};

#[test]
fn quartz_domain_isolation_probe() {
    let scratch = std::env::temp_dir();
    let probe = std::env::var("QUARTZ_BENCH_PROBE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| scratch.join("quartz-bench-probe.sh"));
    let out = std::env::var("QUARTZ_BENCH_OUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| scratch.join("quartz-bench-quartz.out"));
    let (probe, out) = (probe.to_string_lossy().into_owned(), out.to_string_lossy().into_owned());
    if !std::path::Path::new(&probe).exists() {
        // The harness copies the probe into place before invoking this test.
        // Plain `cargo test --workspace` must not fail just because it is absent.
        eprintln!("benchmark probe {probe} not found; skipping the Quartz benchmark leg");
        return;
    }
    let _ = std::fs::remove_file(&out);

    let backend = LinuxDomainBackend::new();
    let id = DomainId::new();
    let spec = DomainSpec {
        owner: PrincipalId::new(),
        label: "benchmark".into(),
        requested_tier: SecurityTier::Standard,
        allow_degraded: true,
        budget: ResourceBudget::default(),
        network_mode: NetworkMode::DefaultDeny,
        writable_workspaces: Vec::new(),
    };

    let start = Instant::now();
    backend
        .create_domain(id, &spec, ObjectGeneration::INITIAL)
        .expect("create benchmark Domain");
    let canary = backend.prepare_domain(id).expect("benchmark canary");
    assert!(canary.passed, "Domain canary failed: {}", canary.details);
    let command = format!("sh {probe} > {out} 2>&1");
    backend
        .start_execution(
            id,
            &ExecutionSpec {
                execution_id: ExecutionId::new(),
                command: "/bin/sh".into(),
                args: vec!["-c".into(), command],
            },
        )
        .expect("start probe execution");

    let mut finished = false;
    for _ in 0..400 {
        if std::fs::read_to_string(&out)
            .map(|text| text.contains("Finished the safety check"))
            .unwrap_or(false)
        {
            finished = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let elapsed_ms = start.elapsed().as_millis();
    assert!(finished, "probe did not finish inside the Domain");

    let report = std::fs::read_to_string(&out).unwrap_or_default();
    print!("{report}");
    let cgroup_present = backend
        .cgroup_root()
        .join(format!("domain-{id}"))
        .join("cgroup.procs")
        .exists();
    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(&out) {
        use std::io::Write;
        let _ = writeln!(file, "Sandbox startup time = {elapsed_ms} ms");
        let _ = writeln!(
            file,
            "Resource limits active = {}",
            if cgroup_present { "yes" } else { "no" }
        );
    }
    let _ = backend.destroy_domain(id);
}
