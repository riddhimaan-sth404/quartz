//! Unified Quartz Package Manager wrapping `libalpm` (Arch repos) + AUR
//! into the canonical content-addressed immutable store (§13.1–13.3, §46).

pub mod alpm_ffi;
pub mod aur;
pub mod mirror;
pub mod store;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use alpm_ffi::{AlpmClient, ArchPackageMeta, DEFAULT_ARCH_MIRROR};
use aur::{AurPackageMeta, download_file_with_progress, fetch_aur_snapshot, info_aur, search_aur};
use mirror::{download_jobs, ranked_mirrors};
use quartz_generation::Generation;
use quartz_package::PackageLayer;
use quartz_types::{ErrorClass, GenerationId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use store::{
    DEFAULT_PLATFORM_DB, DEFAULT_STORE_ROOT, ImmutableStore, ProfileState, StoreVerificationReport,
    StoredPackage,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnifiedPackage {
    Arch(ArchPackageMeta),
    Aur(AurPackageMeta),
}

impl UnifiedPackage {
    pub fn name(&self) -> &str {
        match self {
            Self::Arch(a) => &a.name,
            Self::Aur(a) => &a.name,
        }
    }

    pub fn version(&self) -> &str {
        match self {
            Self::Arch(a) => &a.version,
            Self::Aur(a) => &a.version,
        }
    }

    pub fn description(&self) -> &str {
        match self {
            Self::Arch(a) => &a.description,
            Self::Aur(a) => &a.description,
        }
    }

    pub fn source_label(&self) -> String {
        match self {
            Self::Arch(a) => format!("arch:{}", a.repo),
            Self::Aur(_) => "aur".to_string(),
        }
    }

    pub fn depends(&self) -> &[String] {
        match self {
            Self::Arch(a) => &a.depends,
            Self::Aur(a) => &a.depends,
        }
    }
}

pub struct PackageManager {
    store: ImmutableStore,
    mirror: String,
    repos: Vec<String>,
}

impl PackageManager {
    pub fn open_default() -> QuartzResult<Self> {
        let store =
            std::env::var("QUARTZ_STORE_ROOT").unwrap_or_else(|_| DEFAULT_STORE_ROOT.to_string());
        let db =
            std::env::var("QUARTZ_PLATFORM_DB").unwrap_or_else(|_| DEFAULT_PLATFORM_DB.to_string());
        Self::open(store, db)
    }

    pub fn open(store_root: impl AsRef<Path>, db_path: impl AsRef<Path>) -> QuartzResult<Self> {
        let store = ImmutableStore::open(store_root, db_path)?;
        Ok(Self {
            store,
            mirror: DEFAULT_ARCH_MIRROR.to_string(),
            repos: vec!["core".into(), "extra".into(), "multilib".into()],
        })
    }

    pub fn store(&self) -> &ImmutableStore {
        &self.store
    }

    fn open_alpm(&self) -> QuartzResult<AlpmClient> {
        self.open_alpm_with(&self.mirror)
    }

    fn open_alpm_with(&self, mirror: &str) -> QuartzResult<AlpmClient> {
        let dbpath = self.store.alpm_db_path();
        let mut client = AlpmClient::open(
            &self.store.root().to_string_lossy(),
            &dbpath.to_string_lossy(),
        )?;
        for repo in &self.repos {
            client.register_syncdb(repo, mirror)?;
        }
        Ok(client)
    }

    /// Ordered list of mirrors: ranked/override first, followed by fallbacks.
    fn mirror_list(&self) -> Vec<String> {
        let mut mirrors = ranked_mirrors();
        let primary = self.mirror.trim_end_matches('/').to_string();
        if !primary.is_empty() && !mirrors.contains(&primary) {
            mirrors.push(primary);
        }
        mirrors
    }

    pub fn sync_arch_repos(&self, force: bool) -> QuartzResult<()> {
        let mirrors = self.mirror_list();
        let show_progress = std::env::var_os("QUARTZ_PROGRESS").is_some();
        let mut last_err = None;
        for (idx, mirror) in mirrors.iter().enumerate() {
            if show_progress {
                if idx == 0 {
                    eprintln!("Syncing repositories from {mirror}");
                } else {
                    eprintln!("QUARTZ_WARN fallback sync from {mirror}");
                }
            }
            match self.open_alpm_with(mirror).and_then(|mut c| c.sync(force)) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            QuartzError::new(
                ErrorClass::ResourceUnavailable,
                "no package mirrors available",
            )
        }))
    }

    pub fn search(&self, query: &str) -> QuartzResult<Vec<UnifiedPackage>> {
        let mut out = Vec::new();
        if let Ok(client) = self.open_alpm()
            && let Ok(arch_hits) = client.search(query)
        {
            out.extend(arch_hits.into_iter().map(UnifiedPackage::Arch));
        }
        if let Ok(aur_hits) = search_aur(query) {
            out.extend(aur_hits.into_iter().map(UnifiedPackage::Aur));
        }
        Ok(out)
    }

    pub fn info(&self, pkg_name: &str) -> QuartzResult<UnifiedPackage> {
        if let Ok(client) = self.open_alpm() {
            if let Ok(Some(pkg)) = client.get_pkg(pkg_name) {
                return Ok(UnifiedPackage::Arch(pkg));
            }
            if let Ok(Some(pkg)) = client.find_satisfier(pkg_name) {
                return Ok(UnifiedPackage::Arch(pkg));
            }
        }
        if let Some(aur_pkg) = info_aur(pkg_name)? {
            return Ok(UnifiedPackage::Aur(aur_pkg));
        }
        Err(QuartzError::new(
            ErrorClass::ObjectNotFound,
            format!("package {pkg_name} not found in Arch repos or AUR"),
        ))
    }

    /// Resolve dependencies across both Arch repos and AUR in topological order.
    pub fn resolve_dependencies<F>(
        &self,
        root_pkg: &str,
        mut lookup: F,
    ) -> QuartzResult<Vec<UnifiedPackage>>
    where
        F: FnMut(&str) -> QuartzResult<UnifiedPackage>,
    {
        let mut visited_queries = HashSet::new();
        let mut seen_packages = HashSet::new();
        let mut order = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back(root_pkg.to_string());

        while let Some(name) = queue.pop_front() {
            if !visited_queries.insert(name.clone()) {
                continue;
            }
            let pkg = lookup(&name)?;
            if !seen_packages.insert(pkg.name().to_string()) {
                continue;
            }
            for dep in pkg.depends() {
                if !visited_queries.contains(dep) {
                    queue.push_back(dep.clone());
                }
            }
            order.push(pkg);
        }
        order.reverse();
        Ok(order)
    }

    /// Install a package and its dependencies (from Arch repo or AUR) into an isolated profile.
    pub fn install(
        &self,
        pkg_name: &str,
        profile_name: &str,
        layer: PackageLayer,
    ) -> QuartzResult<(StoredPackage, Generation)> {
        ImmutableStore::ensure_mutable_layer(layer)?;
        let show_progress = std::env::var_os("QUARTZ_PROGRESS").is_some();
        let mirrors = self.mirror_list();
        let primary_mirror = mirrors
            .first()
            .cloned()
            .unwrap_or_else(|| self.mirror.clone());
        if show_progress {
            eprintln!("Using fastest mirror: {primary_mirror}");
        }
        let client = mirrors.iter().find_map(|m| self.open_alpm_with(m).ok());
        let existing = self.store.load_or_init_profile(profile_name, layer)?;
        let plan = self.resolve_dependencies(pkg_name, |dep| {
            if let Some(ref c) = client {
                if let Ok(Some(p)) = c.get_pkg(dep) {
                    return Ok(UnifiedPackage::Arch(p));
                }
                if let Ok(Some(p)) = c.find_satisfier(dep) {
                    return Ok(UnifiedPackage::Arch(p));
                }
            }
            self.info(dep)
        })?;

        let total = plan.len();
        // Network transfers run concurrently; store writes stay serialised.
        let mut prefetched = self.prefetch_arch(&plan, &existing, &mirrors, total)?;
        let mut last_result = None;
        for (idx, pkg) in plan.into_iter().enumerate() {
            if let Some(already) = existing.packages.get(pkg.name()) {
                if show_progress {
                    eprintln!(
                        "QUARTZ_DL {}/{} {} {} 100",
                        idx + 1,
                        total,
                        pkg.name(),
                        pkg.version()
                    );
                }
                if last_result.is_none() {
                    let gens = self.generations()?;
                    if let Some(g) = gens.last().cloned() {
                        last_result = Some((already.clone(), g));
                    }
                }
                continue;
            }
            last_result = Some(match pkg {
                UnifiedPackage::Arch(arch) => {
                    if arch.sha256sum.trim().is_empty() {
                        return Err(QuartzError::new(
                            ErrorClass::ArtifactIntegrityFailed,
                            format!(
                                "package {} has no checksum in the repository database; refusing to install it",
                                arch.name
                            ),
                        ));
                    }
                    let path = prefetched.remove(&idx).ok_or_else(|| {
                        QuartzError::new(
                            ErrorClass::ResourceUnavailable,
                            format!("download for {} was not prepared", arch.name),
                        )
                    })?;
                    let bytes = std::fs::read(&path).map_err(|e| {
                        QuartzError::new(
                            ErrorClass::ResourceUnavailable,
                            format!("read {}: {e}", path.display()),
                        )
                    })?;
                    let _ = std::fs::remove_file(&path);
                    self.store.install_to_profile(
                        profile_name,
                        layer,
                        &arch.name,
                        &arch.version,
                        &format!("arch:{}", arch.repo),
                        &bytes,
                        Some(&arch.sha256sum),
                        arch.depends,
                    )?
                }
                UnifiedPackage::Aur(aur_pkg) => {
                    let snap_dir = fetch_aur_snapshot(&aur_pkg, &self.store.aur_src_dir())?;
                    let srcinfo_path = snap_dir.join(".SRCINFO");
                    let payload = if srcinfo_path.exists() {
                        std::fs::read(&srcinfo_path).map_err(|e| {
                            QuartzError::new(ErrorClass::ResourceUnavailable, format!("{e}"))
                        })?
                    } else {
                        serde_json::to_vec_pretty(&aur_pkg).unwrap()
                    };
                    self.store.install_to_profile(
                        profile_name,
                        layer,
                        &aur_pkg.name,
                        &aur_pkg.version,
                        "aur",
                        &payload,
                        None,
                        aur_pkg.depends,
                    )?
                }
            });
        }
        last_result.ok_or_else(|| {
            QuartzError::new(
                ErrorClass::ObjectNotFound,
                format!("no packages resolved for {pkg_name}"),
            )
        })
    }

    /// Download every missing Arch package concurrently before installing,
    /// falling back across alternative mirrors per package on failure.
    fn prefetch_arch(
        &self,
        plan: &[UnifiedPackage],
        existing: &ProfileState,
        mirrors: &[String],
        total: usize,
    ) -> QuartzResult<HashMap<usize, PathBuf>> {
        let jobs: Vec<(usize, ArchPackageMeta)> = plan
            .iter()
            .enumerate()
            .filter_map(|(idx, pkg)| match pkg {
                UnifiedPackage::Arch(arch) if !existing.packages.contains_key(&arch.name) => {
                    Some((idx, arch.clone()))
                }
                _ => None,
            })
            .collect();
        if jobs.is_empty() {
            return Ok(HashMap::new());
        }
        let show_progress = std::env::var_os("QUARTZ_PROGRESS").is_some();
        let tmp_dir = self.store.root().join("alpm/cache");
        let _ = std::fs::create_dir_all(&tmp_dir);
        let workers = download_jobs().min(jobs.len());
        let queue = Mutex::new(jobs);
        let done: Mutex<HashMap<usize, PathBuf>> = Mutex::new(HashMap::new());
        let errors: Mutex<Vec<QuartzError>> = Mutex::new(Vec::new());

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        let Some((idx, arch)) = queue.lock().unwrap().pop() else {
                            break;
                        };
                        let tmp_file = tmp_dir.join(format!("{}.part", arch.filename));
                        if show_progress {
                            eprintln!(
                                "QUARTZ_DL {}/{} {} {} 0",
                                idx + 1,
                                total,
                                arch.name,
                                arch.version
                            );
                        }
                        let mut last_err = None;
                        let mut succeeded = false;
                        for (m_idx, mirror) in mirrors.iter().enumerate() {
                            let url = format!("{mirror}/{}/os/x86_64/{}", arch.repo, arch.filename);
                            let _ = std::fs::remove_file(&tmp_file);
                            if show_progress && m_idx > 0 {
                                eprintln!(
                                    "QUARTZ_WARN retrying {} {} from fallback mirror {mirror}",
                                    arch.name, arch.version
                                );
                            }
                            let mut last_pct: Option<u16> = None;
                            match download_file_with_progress(&url, &tmp_file, |pct| {
                                if show_progress
                                    && last_pct.is_none_or(|p| pct == 100 || pct >= p + 2)
                                {
                                    last_pct = Some(pct);
                                    eprintln!(
                                        "QUARTZ_DL {}/{} {} {} {pct}",
                                        idx + 1,
                                        total,
                                        arch.name,
                                        arch.version
                                    );
                                }
                            }) {
                                Ok(()) => {
                                    succeeded = true;
                                    break;
                                }
                                Err(error) => {
                                    let _ = std::fs::remove_file(&tmp_file);
                                    last_err = Some(error);
                                }
                            }
                        }
                        if succeeded {
                            done.lock().unwrap().insert(idx, tmp_file);
                        } else if let Some(error) = last_err {
                            errors.lock().unwrap().push(error);
                        }
                    }
                });
            }
        });

        if let Some(error) = errors.into_inner().unwrap().into_iter().next() {
            return Err(error);
        }
        Ok(done.into_inner().unwrap())
    }

    pub fn remove(&self, pkg_name: &str, profile_name: &str) -> QuartzResult<Generation> {
        self.store.remove_from_profile(profile_name, pkg_name)
    }

    pub fn list_profile(&self, profile_name: &str) -> QuartzResult<ProfileState> {
        self.store
            .load_or_init_profile(profile_name, PackageLayer::UserApp)
    }

    pub fn generations(&self) -> QuartzResult<Vec<Generation>> {
        self.store.list_generations()
    }

    pub fn rollback(&self, gen_id: GenerationId, profile_name: &str) -> QuartzResult<Generation> {
        self.store.rollback(gen_id, profile_name)
    }

    pub fn verify_store(&self) -> QuartzResult<StoreVerificationReport> {
        self.store.verify_store()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_dependency_resolution_spans_arch_and_aur() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmp = std::env::temp_dir().join(format!("quartz-pkgmgr-test-{}", uuid::Uuid::now_v7()));
        let mgr = PackageManager::open(tmp.join("store"), tmp.join("platform.db")).unwrap();

        let resolved = mgr
            .resolve_dependencies("yay", |name| match name {
                "yay" => Ok(UnifiedPackage::Aur(AurPackageMeta {
                    name: "yay".into(),
                    package_base: "yay".into(),
                    version: "12.4.2-1".into(),
                    description: "AUR helper".into(),
                    url_path: "/cgit/aur.git/snapshot/yay.tar.gz".into(),
                    maintainer: None,
                    num_votes: 100,
                    depends: vec!["git".into()],
                    make_depends: vec![],
                })),
                "git" => Ok(UnifiedPackage::Arch(ArchPackageMeta {
                    repo: "extra".into(),
                    name: "git".into(),
                    version: "2.48.1-1".into(),
                    description: "SCM".into(),
                    filename: "git-2.48.1-1-x86_64.pkg.tar.zst".into(),
                    sha256sum: String::new(),
                    depends: vec![],
                })),
                other => Err(QuartzError::new(
                    ErrorClass::ObjectNotFound,
                    format!("missing {other}"),
                )),
            })
            .unwrap();

        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].name(), "git");
        assert_eq!(resolved[0].source_label(), "arch:extra");
        assert_eq!(resolved[1].name(), "yay");
        assert_eq!(resolved[1].source_label(), "aur");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
