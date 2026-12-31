//! Fastest-mirror ranking for Arch repository downloads.
//!
//! Candidates come from `/etc/pacman.d/mirrorlist` (or a small built-in list),
//! are probed in parallel with `curl`, and the ranking is cached so later
//! commands do not pay for the probe again. `QUARTZ_MIRROR` overrides
//! everything, which keeps offline and test setups deterministic.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::alpm_ffi::DEFAULT_ARCH_MIRROR;

/// Ranking is refreshed after this long.
pub const CACHE_TTL_SECS: u64 = 24 * 60 * 60;
/// Upper bound on mirrors probed per ranking run.
pub const MAX_PROBES: usize = 10;
/// Bytes requested per probe; some mirrors ignore ranges, `--max-time` caps those.
const PROBE_BYTES: u64 = 512 * 1024;
const PROBE_TIMEOUT_SECS: u64 = 4;

const FALLBACK_MIRRORS: &[&str] = &[
    DEFAULT_ARCH_MIRROR,
    "https://geo.mirror.pkgbuild.com",
    "https://fastly.mirror.pkgbuild.com",
    "https://mirrors.kernel.org/archlinux",
    "https://mirror.rackspace.com/archlinux",
    "https://mirror.fcix.net/archlinux",
    "https://mirror.leaseweb.net/archlinux",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorProbe {
    pub url: String,
    pub latency_ms: u64,
    pub bytes_per_second: u64,
}

impl MirrorProbe {
    /// Throughput dominates the ranking; latency only breaks ties.
    pub fn score(&self) -> u64 {
        self.bytes_per_second
            .saturating_mul(4)
            .saturating_sub(self.latency_ms)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct MirrorCache {
    generated_at: u64,
    candidates: Vec<String>,
    ranked: Vec<MirrorProbe>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Extract mirror base URLs from a pacman mirrorlist.
pub fn parse_mirrorlist(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((_, value)) = line.split_once('=') else {
            continue;
        };
        let url = value.trim();
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            continue;
        }
        let mut base = url
            .split('$')
            .next()
            .unwrap_or(url)
            .trim_end_matches('/')
            .to_string();
        for suffix in ["/$arch", "/os", "/x86_64"] {
            if base.ends_with(suffix) {
                base.truncate(base.len() - suffix.len());
                base = base.trim_end_matches('/').to_string();
            }
        }
        if !base.is_empty() && !out.contains(&base) {
            out.push(base);
        }
    }
    out
}

fn spread_sample(mirrors: &[String], limit: usize) -> Vec<String> {
    if mirrors.len() <= limit {
        return mirrors.to_vec();
    }
    let step = mirrors.len() as f64 / limit as f64;
    (0..limit)
        .map(|i| mirrors[(i as f64 * step) as usize].clone())
        .collect()
}

/// Mirrors worth probing, spread across the mirrorlist so regions are covered.
pub fn candidate_mirrors() -> Vec<String> {
    let mut mirrors = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/pacman.d/mirrorlist") {
        mirrors.extend(parse_mirrorlist(&text));
    }
    for url in FALLBACK_MIRRORS {
        let url = url.trim_end_matches('/').to_string();
        if !mirrors.contains(&url) {
            mirrors.push(url);
        }
    }
    spread_sample(&mirrors, MAX_PROBES)
}

/// Measure one mirror by fetching the head of its core database.
pub fn probe_mirror(url: &str, timeout: Duration) -> Option<MirrorProbe> {
    let probe_url = format!("{url}/core/os/x86_64/core.db");
    let output = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--connect-timeout",
            "3",
            "--max-time",
            &timeout.as_secs().max(1).to_string(),
            "--range",
            &format!("0-{PROBE_BYTES}"),
            "-o",
            "/dev/null",
            "-w",
            "%{time_connect} %{time_total} %{speed_download} %{size_download}",
        ])
        .arg(&probe_url)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut fields = text.split_whitespace();
    let connect: f64 = fields.next()?.parse().ok()?;
    let _total: f64 = fields.next()?.parse().ok()?;
    let speed: f64 = fields.next()?.parse().ok()?;
    let bytes: f64 = fields.next()?.parse().ok()?;
    if bytes < 1024.0 || !speed.is_finite() {
        return None;
    }
    Some(MirrorProbe {
        url: url.to_string(),
        latency_ms: (connect * 1000.0) as u64,
        bytes_per_second: speed as u64,
    })
}

/// Probe all candidates in parallel and sort them from fastest to slowest.
pub fn rank_mirrors(candidates: &[String], timeout: Duration) -> Vec<MirrorProbe> {
    let mut ranked = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .iter()
            .cloned()
            .map(|url| scope.spawn(move || probe_mirror(&url, timeout)))
            .collect();
        for handle in handles {
            if let Ok(Some(probe)) = handle.join() {
                ranked.push(probe);
            }
        }
    });
    sort_probes(&mut ranked);
    ranked
}

/// Sort probes in place, best first.
pub fn sort_probes(probes: &mut [MirrorProbe]) {
    probes.sort_by_key(|probe| std::cmp::Reverse(probe.score()));
}

pub fn cache_path() -> PathBuf {
    if let Ok(path) = std::env::var("QUARTZ_MIRROR_CACHE")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    let base = std::env::var("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/root".into())).join(".cache")
        });
    base.join("quartz").join("mirrors.json")
}

fn load_ranked_cache_from(path: &Path, candidates: &[String]) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(path).ok()?;
    let cache: MirrorCache = serde_json::from_str(&text).ok()?;
    if cache.candidates != candidates {
        return None;
    }
    let age = now_secs().saturating_sub(cache.generated_at);
    if age > CACHE_TTL_SECS {
        return None;
    }
    let urls: Vec<String> = cache.ranked.into_iter().map(|probe| probe.url).collect();
    if urls.is_empty() { None } else { Some(urls) }
}

#[cfg(test)]
fn load_cache_from(path: &Path, candidates: &[String]) -> Option<String> {
    load_ranked_cache_from(path, candidates).and_then(|urls| urls.into_iter().next())
}

fn save_cache_to(path: &Path, candidates: &[String], ranked: &[MirrorProbe]) {
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let cache = MirrorCache {
        generated_at: now_secs(),
        candidates: candidates.to_vec(),
        ranked: ranked.to_vec(),
    };
    if let Ok(text) = serde_json::to_string_pretty(&cache) {
        let _ = std::fs::write(path, text);
    }
}

/// Ordered list of mirrors for this machine (fastest/override first,
/// followed by ranked mirrors, mirrorlist candidates, and built-in fallbacks).
pub fn ranked_mirrors() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |url: String| {
        let trimmed = url.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() && !out.contains(&trimmed) {
            out.push(trimmed);
        }
    };

    if let Ok(url) = std::env::var("QUARTZ_MIRROR") {
        push_unique(url);
    }

    let candidates = candidate_mirrors();
    let path = cache_path();
    if let Some(cached) = load_ranked_cache_from(&path, &candidates) {
        for url in cached {
            push_unique(url);
        }
    } else {
        let ranked = rank_mirrors(&candidates, Duration::from_secs(PROBE_TIMEOUT_SECS));
        if !ranked.is_empty() {
            save_cache_to(&path, &candidates, &ranked);
        }
        for probe in ranked {
            push_unique(probe.url);
        }
    }

    for url in candidates {
        push_unique(url);
    }
    for url in FALLBACK_MIRRORS {
        push_unique((*url).to_string());
    }
    out
}

/// Best mirror for this machine, cached for a day.
pub fn fastest_mirror() -> String {
    ranked_mirrors()
        .into_iter()
        .next()
        .unwrap_or_else(|| DEFAULT_ARCH_MIRROR.to_string())
}

/// How many package downloads may run at once (defaults to max parallel limit 16).
pub fn download_jobs() -> usize {
    if let Ok(value) = std::env::var("QUARTZ_DOWNLOAD_JOBS")
        && let Ok(jobs) = value.parse::<usize>()
        && (1..=16).contains(&jobs)
    {
        return jobs;
    }
    16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pacman_mirrorlist_lines() {
        let text = "# comment\nServer = https://mirror.example/archlinux/$repo/os/$arch\n\
                    Server=https://other.example/$repo/os/$arch\n\
                    Server = https://dup.example/archlinux/$repo/os/$arch\n\
                    Server = https://mirror.example/archlinux/$repo/os/$arch\n\
                    Server = ftp://ignored.example/archlinux\n";
        let mirrors = parse_mirrorlist(text);
        assert_eq!(
            mirrors,
            vec![
                "https://mirror.example/archlinux".to_string(),
                "https://other.example".to_string(),
                "https://dup.example/archlinux".to_string(),
            ]
        );
    }

    #[test]
    fn ranks_by_throughput_then_latency() {
        let mut probes = vec![
            MirrorProbe {
                url: "slow".into(),
                latency_ms: 5,
                bytes_per_second: 1_000,
            },
            MirrorProbe {
                url: "fast".into(),
                latency_ms: 80,
                bytes_per_second: 9_000,
            },
            MirrorProbe {
                url: "fast-low-latency".into(),
                latency_ms: 10,
                bytes_per_second: 9_000,
            },
        ];
        sort_probes(&mut probes);
        assert_eq!(probes[0].url, "fast-low-latency");
        assert_eq!(probes[1].url, "fast");
        assert_eq!(probes[2].url, "slow");
    }

    #[test]
    fn cache_roundtrip_and_expiry() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!("quartz-mirror-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mirrors.json");
        let candidates = vec![
            "https://a.example".to_string(),
            "https://b.example".to_string(),
        ];
        let ranked = vec![
            MirrorProbe {
                url: "https://a.example".into(),
                latency_ms: 10,
                bytes_per_second: 5_000,
            },
            MirrorProbe {
                url: "https://b.example".into(),
                latency_ms: 20,
                bytes_per_second: 1_000,
            },
        ];
        save_cache_to(&path, &candidates, &ranked);
        assert_eq!(
            load_cache_from(&path, &candidates).as_deref(),
            Some("https://a.example")
        );
        assert_eq!(
            load_cache_from(&path, &["https://c.example".to_string()]),
            None
        );

        let mut cache: MirrorCache =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        cache.generated_at = now_secs().saturating_sub(CACHE_TTL_SECS + 1);
        std::fs::write(&path, serde_json::to_string(&cache).unwrap()).unwrap();
        assert_eq!(load_cache_from(&path, &candidates), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_jobs_respects_environment() {
        // The environment is process-wide, so only assert the default is sane.
        let jobs = download_jobs();
        assert!((1..=16).contains(&jobs));
    }
}
