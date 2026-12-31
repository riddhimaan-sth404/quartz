//! AUR (Arch User Repository) RPC v5 client and `.SRCINFO` parser.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use quartz_types::{ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

pub const AUR_BASE_URL: &str = "https://aur.archlinux.org";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AurPackageMeta {
    pub name: String,
    pub package_base: String,
    pub version: String,
    pub description: String,
    pub url_path: String,
    pub maintainer: Option<String>,
    pub num_votes: u64,
    pub depends: Vec<String>,
    pub make_depends: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SrcInfo {
    pub pkgbase: String,
    pub pkgnames: Vec<String>,
    pub pkgver: String,
    pub pkgrel: String,
    pub depends: Vec<String>,
    pub makedepends: Vec<String>,
    pub sources: Vec<String>,
    pub sha256sums: Vec<String>,
}

#[derive(Deserialize)]
struct AurRpcResponse {
    #[serde(rename = "type")]
    resp_type: String,
    results: Vec<AurRpcEntry>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct AurRpcEntry {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "PackageBase")]
    package_base: String,
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "URLPath")]
    url_path: Option<String>,
    #[serde(rename = "Maintainer")]
    maintainer: Option<String>,
    #[serde(rename = "NumVotes")]
    num_votes: Option<u64>,
    #[serde(rename = "Depends", default)]
    depends: Vec<String>,
    #[serde(rename = "MakeDepends", default)]
    make_depends: Vec<String>,
}

pub fn parse_aur_rpc_json(json_str: &str) -> QuartzResult<Vec<AurPackageMeta>> {
    let parsed: AurRpcResponse = serde_json::from_str(json_str).map_err(|e| {
        QuartzError::new(
            ErrorClass::ResourceUnavailable,
            format!("invalid AUR RPC response: {e}"),
        )
    })?;
    if parsed.resp_type == "error" {
        return Err(QuartzError::new(
            ErrorClass::ResourceUnavailable,
            parsed.error.unwrap_or_else(|| "AUR RPC error".into()),
        ));
    }
    Ok(parsed
        .results
        .into_iter()
        .map(|e| AurPackageMeta {
            name: e.name,
            package_base: e.package_base,
            version: e.version,
            description: e.description.unwrap_or_default(),
            url_path: e.url_path.unwrap_or_default(),
            maintainer: e.maintainer,
            num_votes: e.num_votes.unwrap_or(0),
            depends: e.depends.into_iter().map(|d| strip_dep_ver(&d)).collect(),
            make_depends: e
                .make_depends
                .into_iter()
                .map(|d| strip_dep_ver(&d))
                .collect(),
        })
        .collect())
}

pub fn parse_srcinfo(text: &str) -> SrcInfo {
    let mut info = SrcInfo::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "pkgbase" => info.pkgbase = val.to_string(),
            "pkgname" => info.pkgnames.push(val.to_string()),
            "pkgver" => info.pkgver = val.to_string(),
            "pkgrel" => info.pkgrel = val.to_string(),
            "depends" => info.depends.push(strip_dep_ver(val)),
            "makedepends" => info.makedepends.push(strip_dep_ver(val)),
            "source" => info.sources.push(val.to_string()),
            "sha256sums" => info.sha256sums.push(val.to_string()),
            _ => {}
        }
    }
    info
}

pub fn strip_dep_ver(dep: &str) -> String {
    dep.split(&['>', '<', '=', ':'][..])
        .next()
        .unwrap_or(dep)
        .trim()
        .to_string()
}

pub fn search_aur(query: &str) -> QuartzResult<Vec<AurPackageMeta>> {
    let url = format!("{AUR_BASE_URL}/rpc/v5/search/{query}");
    let body = fetch_text(&url)?;
    parse_aur_rpc_json(&body)
}

pub fn info_aur(pkg: &str) -> QuartzResult<Option<AurPackageMeta>> {
    let url = format!("{AUR_BASE_URL}/rpc/v5/info?arg[]={pkg}");
    let body = fetch_text(&url)?;
    Ok(parse_aur_rpc_json(&body)?.into_iter().next())
}

/// Download an AUR snapshot tarball into an isolated source directory (never touching base OS).
pub fn fetch_aur_snapshot(meta: &AurPackageMeta, dest_root: &Path) -> QuartzResult<PathBuf> {
    if meta.url_path.is_empty() {
        return Err(QuartzError::new(
            ErrorClass::ObjectNotFound,
            format!("AUR package {} has no snapshot URLPath", meta.name),
        ));
    }
    // Remote metadata is untrusted: never let it choose a path outside the store.
    if !safe_aur_identifier(&meta.package_base) {
        return Err(QuartzError::new(
            ErrorClass::Unauthorized,
            format!("unsafe AUR package base {:?}", meta.package_base),
        ));
    }
    if !meta.url_path.starts_with('/')
        || meta.url_path.contains("..")
        || meta
            .url_path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(QuartzError::new(
            ErrorClass::Unauthorized,
            format!("unsafe AUR snapshot URL path {:?}", meta.url_path),
        ));
    }
    std::fs::create_dir_all(dest_root)
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("aur root: {e}")))?;
    let canonical_root = std::fs::canonicalize(dest_root)
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("aur root: {e}")))?;
    let pkg_dir = canonical_root.join(&meta.package_base);
    std::fs::create_dir_all(&pkg_dir)
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("aur dir: {e}")))?;
    let tarball = pkg_dir.join(format!("{}.tar.gz", meta.package_base));
    let url = format!("{AUR_BASE_URL}{}", meta.url_path);
    download_file(&url, &tarball)?;

    let out = Command::new("tar")
        .args([
            "--no-same-owner",
            "--no-same-permissions",
            "--delay-directory-restore",
            "-xf",
        ])
        .arg(&tarball)
        .arg("-C")
        .arg(&canonical_root)
        .output()
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("tar: {e}")))?;
    if !out.status.success() {
        return Err(QuartzError::new(
            ErrorClass::ArtifactIntegrityFailed,
            format!(
                "failed to extract AUR snapshot: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
        ));
    }
    let canonical_pkg = std::fs::canonicalize(&pkg_dir).map_err(|e| {
        QuartzError::new(
            ErrorClass::ArtifactIntegrityFailed,
            format!("aur snapshot: {e}"),
        )
    })?;
    if !canonical_pkg.starts_with(&canonical_root) {
        return Err(QuartzError::new(
            ErrorClass::Unauthorized,
            "AUR snapshot escaped the source directory",
        ));
    }
    Ok(pkg_dir)
}

/// AUR package/base names are restricted to the character set the AUR itself
/// permits; anything else is rejected before it reaches a path join.
fn safe_aur_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '+' | '-'))
}

fn fetch_text(url: &str) -> QuartzResult<String> {
    let out = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location", url])
        .output()
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("curl: {e}")))?;
    if !out.status.success() {
        return Err(QuartzError::new(
            ErrorClass::ResourceUnavailable,
            format!(
                "curl failed for {url}: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
        ));
    }
    String::from_utf8(out.stdout)
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("utf8 error: {e}")))
}

pub fn parse_curl_progress_percent(chunk: &str) -> Option<u16> {
    for tok in chunk.split_whitespace().rev() {
        if let Some(num) = tok.strip_suffix('%')
            && let Ok(val) = num.parse::<f64>()
            && val.is_finite()
        {
            return Some(val.round().clamp(0.0, 100.0) as u16);
        }
    }
    None
}

pub fn download_file(url: &str, dest: &Path) -> QuartzResult<()> {
    download_file_with_progress(url, dest, |_| {})
}

pub fn download_file_with_progress<F>(url: &str, dest: &Path, mut on_percent: F) -> QuartzResult<()>
where
    F: FnMut(u16),
{
    let show_progress = std::env::var_os("QUARTZ_PROGRESS").is_some();
    if !show_progress {
        let out = Command::new("curl")
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--connect-timeout",
                "15",
                "--speed-time",
                "20",
                "--speed-limit",
                "1024",
                "--retry",
                "3",
                "--retry-delay",
                "2",
                "-o",
            ])
            .arg(dest)
            .arg(url)
            .output()
            .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("curl: {e}")))?;
        if !out.status.success() {
            return Err(QuartzError::new(
                ErrorClass::ResourceUnavailable,
                format!(
                    "download failed for {url}: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            ));
        }
        return Ok(());
    }

    let mut child = Command::new("curl")
        .args([
            "--fail",
            "--show-error",
            "--location",
            "--progress-bar",
            "--connect-timeout",
            "15",
            "--speed-time",
            "20",
            "--speed-limit",
            "1024",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| QuartzError::new(ErrorClass::ResourceUnavailable, format!("curl: {e}")))?;

    let mut last_err = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let mut buf = [0u8; 256];
        let mut line = String::new();
        while let Ok(n) = stderr.read(&mut buf) {
            if n == 0 {
                break;
            }
            let s = String::from_utf8_lossy(&buf[..n]);
            for ch in s.chars() {
                if ch == '\r' || ch == '\n' {
                    let trimmed = line.trim();
                    if let Some(pct) = parse_curl_progress_percent(trimmed) {
                        on_percent(pct);
                    } else if !trimmed.is_empty() {
                        last_err = trimmed.to_string();
                    }
                    line.clear();
                } else {
                    line.push(ch);
                }
            }
        }
    }

    let status = child.wait().map_err(|e| {
        QuartzError::new(ErrorClass::ResourceUnavailable, format!("curl wait: {e}"))
    })?;
    if !status.success() {
        return Err(QuartzError::new(
            ErrorClass::ResourceUnavailable,
            format!("download failed for {url}: {last_err}"),
        ));
    }
    on_percent(100);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_curl_progress_percent() {
        assert_eq!(parse_curl_progress_percent("######## 42.7%"), Some(43));
        assert_eq!(parse_curl_progress_percent("100.0%"), Some(100));
        assert_eq!(parse_curl_progress_percent("0.0%"), Some(0));
        assert_eq!(parse_curl_progress_percent("curl: (7) error"), None);
    }

    #[test]
    fn parses_aur_rpc_v5_json() {
        let json = r#"{
            "version": 5,
            "type": "search",
            "resultcount": 1,
            "results": [{
                "Name": "yay",
                "PackageBase": "yay",
                "Version": "12.4.2-1",
                "Description": "Yet another yogurt",
                "URLPath": "/cgit/aur.git/snapshot/yay.tar.gz",
                "Maintainer": "jguer",
                "NumVotes": 2500,
                "Depends": ["pacman>=6.1", "git"],
                "MakeDepends": ["go>=1.21"]
            }]
        }"#;
        let pkgs = parse_aur_rpc_json(json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "yay");
        assert_eq!(pkgs[0].depends, vec!["pacman", "git"]);
        assert_eq!(pkgs[0].make_depends, vec!["go"]);
    }

    #[test]
    fn parses_srcinfo_fields() {
        let srcinfo = "\
pkgbase = ripgrep-git
\tpkgver = 14.1.0
\tpkgrel = 1
\tdepends = gcc-libs
\tdepends = pcre2>=10.42
\tmakedepends = cargo
\tsource = git+https://github.com/BurntSushi/ripgrep.git
\tsha256sums = SKIP
pkgname = ripgrep-git
";
        let parsed = parse_srcinfo(srcinfo);
        assert_eq!(parsed.pkgbase, "ripgrep-git");
        assert_eq!(parsed.pkgnames, vec!["ripgrep-git"]);
        assert_eq!(parsed.depends, vec!["gcc-libs", "pcre2"]);
        assert_eq!(parsed.makedepends, vec!["cargo"]);
    }
}
