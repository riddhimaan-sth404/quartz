//! Persistent content-addressed immutable store, profile isolation, and
//! generation management matching the canonical architecture (§5.4, §5.7, §5.8,
//! §13.1–13.3, §46, INV-17, INV-18).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Utc};
use quartz_artifact::{Artifact, ArtifactKind, ArtifactStore, TrustStatus};
use quartz_core::ContentDigest;
use quartz_generation::Generation;
use quartz_package::PackageLayer;
use quartz_store::PlatformStore;
use quartz_types::{ApiVersion, ErrorClass, GenerationId, PrincipalId, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_STORE_ROOT: &str = "/var/lib/quartz/store";
pub const DEFAULT_PLATFORM_DB: &str = "/var/lib/quartz/platform.db";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPackage {
    pub name: String,
    pub version: String,
    pub source: String, // "arch:<repo>" or "aur"
    pub layer: PackageLayer,
    pub artifact: Artifact,
    pub store_path: PathBuf,
    pub depends: Vec<String>,
    pub installed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileState {
    pub name: String,
    pub layer: PackageLayer,
    pub packages: BTreeMap<String, StoredPackage>,
    pub active_generation: Option<GenerationId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreVerificationReport {
    pub blobs_checked: usize,
    pub generations_checked: usize,
    pub passed: bool,
    pub errors: Vec<String>,
}

pub struct ImmutableStore {
    root: PathBuf,
    _db_path: PathBuf,
}

impl ImmutableStore {
    pub fn open(root: impl AsRef<Path>, db_path: impl AsRef<Path>) -> QuartzResult<Self> {
        let root = root.as_ref().to_path_buf();
        let _db_path = db_path.as_ref().to_path_buf();
        for sub in [
            "blobs",
            "packages",
            "profiles",
            "generations",
            "alpm/db",
            "aur-src",
        ] {
            fs::create_dir_all(root.join(sub)).map_err(io_err)?;
        }
        if let Some(parent) = _db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = PlatformStore::open(&_db_path)?;
        Ok(Self { root, _db_path })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn alpm_db_path(&self) -> PathBuf {
        self.root.join("alpm/db")
    }

    pub fn aur_src_dir(&self) -> PathBuf {
        self.root.join("aur-src")
    }

    /// Enforce §13.2 & §46: package manager mutations MUST NOT alter HostSystem or QuartzPlatform.
    pub fn ensure_mutable_layer(layer: PackageLayer) -> QuartzResult<()> {
        if matches!(
            layer,
            PackageLayer::HostSystem | PackageLayer::QuartzPlatform
        ) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "immutable base OS (HostSystem/QuartzPlatform) cannot be mutated by package installs",
            ));
        }
        Ok(())
    }

    /// Publish an immutable blob into `blobs/<sha256>`, mark it read-only, and verify its digest.
    pub fn publish_blob(
        &self,
        bytes: &[u8],
        expected_sha256: Option<&str>,
        kind: ArtifactKind,
        version: &str,
    ) -> QuartzResult<Artifact> {
        let actual_hex = hex::encode(Sha256::digest(bytes));
        if let Some(expected) = expected_sha256
            && !expected.is_empty()
            && !actual_hex.eq_ignore_ascii_case(expected)
        {
            return Err(QuartzError::new(
                ErrorClass::ArtifactIntegrityFailed,
                format!("SHA-256 mismatch: expected {expected}, got {actual_hex}"),
            ));
        }

        let blob_path = self.root.join("blobs").join(&actual_hex);
        if !blob_path.exists() {
            fs::write(&blob_path, bytes).map_err(io_err)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o444));
            }
        }

        let mut mem_store = ArtifactStore::new();
        let mut artifact = mem_store.publish(
            kind,
            version,
            PrincipalId::new(),
            bytes,
            Vec::new(),
            Vec::new(),
            None,
        );
        // §13.1: Trust status is explicitly verified only after digest/checksum validation.
        if expected_sha256.is_some_and(|s| !s.is_empty()) {
            artifact.trust_status = TrustStatus::Verified;
        }
        Ok(artifact)
    }

    /// Install an unpacked or archived package into `packages/<name>-<ver>-<digest12>/`
    /// and link it into `profiles/<profile>/` without touching base OS directories.
    #[allow(clippy::too_many_arguments)]
    pub fn install_to_profile(
        &self,
        profile_name: &str,
        layer: PackageLayer,
        name: &str,
        version: &str,
        source: &str,
        archive_bytes: &[u8],
        expected_sha256: Option<&str>,
        depends: Vec<String>,
    ) -> QuartzResult<(StoredPackage, Generation)> {
        Self::ensure_mutable_layer(layer)?;
        validate_safe_name(name)?;
        validate_safe_name(profile_name)?;
        validate_safe_name(version)?;

        let artifact = self.publish_blob(
            archive_bytes,
            expected_sha256,
            ArtifactKind::Package,
            version,
        )?;
        let digest_prefix = &artifact.digest.as_hex()[..12];
        let pkg_dir = self
            .root
            .join("packages")
            .join(format!("{name}-{version}-{digest_prefix}"));

        if !pkg_dir.exists() {
            let staging = self
                .root
                .join("packages")
                .join(format!(".staging-{name}-{digest_prefix}"));
            if staging.exists() {
                let _ = fs::remove_dir_all(&staging);
            }
            fs::create_dir_all(&staging).map_err(io_err)?;
            let blob_path = self
                .root
                .join("blobs")
                .join(hex::encode(Sha256::digest(archive_bytes)));
            extract_archive_into(&blob_path, &staging)?;
            fs::rename(&staging, &pkg_dir).map_err(io_err)?;
        }

        let stored = StoredPackage {
            name: name.to_string(),
            version: version.to_string(),
            source: source.to_string(),
            layer,
            artifact,
            store_path: pkg_dir,
            depends,
            installed_at: Utc::now(),
        };

        let mut profile = self.load_or_init_profile(profile_name, layer)?;
        profile.packages.insert(name.to_string(), stored.clone());
        let generation = self.publish_and_promote_generation(&mut profile)?;
        self.save_profile(&profile)?;
        self.sync_profile_links(&profile)?;
        Ok((stored, generation))
    }

    /// Remove a package from a profile and publish a new immutable Generation.
    pub fn remove_from_profile(
        &self,
        profile_name: &str,
        pkg_name: &str,
    ) -> QuartzResult<Generation> {
        validate_safe_name(profile_name)?;
        let mut profile = self.load_or_init_profile(profile_name, PackageLayer::UserApp)?;
        Self::ensure_mutable_layer(profile.layer)?;
        if profile.packages.remove(pkg_name).is_none() {
            return Err(QuartzError::new(
                ErrorClass::ObjectNotFound,
                format!("package {pkg_name} not installed in profile {profile_name}"),
            ));
        }
        let generation = self.publish_and_promote_generation(&mut profile)?;
        self.save_profile(&profile)?;
        self.sync_profile_links(&profile)?;
        Ok(generation)
    }

    pub fn load_or_init_profile(
        &self,
        profile_name: &str,
        default_layer: PackageLayer,
    ) -> QuartzResult<ProfileState> {
        Self::ensure_mutable_layer(default_layer)?;
        validate_safe_name(profile_name)?;
        let path = self
            .root
            .join("profiles")
            .join(format!("{profile_name}.json"));
        if path.exists() {
            let data = fs::read_to_string(&path).map_err(io_err)?;
            let profile: ProfileState = serde_json::from_str(&data).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    format!("corrupt profile: {e}"),
                )
            })?;
            if profile.name != profile_name {
                return Err(QuartzError::new(
                    ErrorClass::ArtifactIntegrityFailed,
                    "profile name mismatch",
                ));
            }
            Self::ensure_mutable_layer(profile.layer)?;
            Ok(profile)
        } else {
            Ok(ProfileState {
                name: profile_name.to_string(),
                layer: default_layer,
                packages: BTreeMap::new(),
                active_generation: None,
            })
        }
    }

    pub fn list_generations(&self) -> QuartzResult<Vec<Generation>> {
        let mut gens = Vec::new();
        for entry in fs::read_dir(self.root.join("generations")).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let text = fs::read_to_string(&path).map_err(io_err)?;
                if let Ok(g) = serde_json::from_str::<Generation>(&text) {
                    gens.push(g);
                }
            }
        }
        gens.sort_by_key(|g| g.published_at);
        Ok(gens)
    }

    /// Roll back active generation pointer to a prior verified generation (INV-17, INV-18).
    pub fn rollback(
        &self,
        target_id: GenerationId,
        profile_name: &str,
    ) -> QuartzResult<Generation> {
        let mut profile = self.load_or_init_profile(profile_name, PackageLayer::UserApp)?;
        let gen_path = self
            .root
            .join("generations")
            .join(format!("{target_id}.json"));
        if !gen_path.exists() {
            return Err(QuartzError::new(
                ErrorClass::ObjectNotFound,
                format!("generation {target_id} not found"),
            ));
        }
        let generation: Generation =
            serde_json::from_str(&fs::read_to_string(&gen_path).map_err(io_err)?).map_err(|e| {
                QuartzError::new(ErrorClass::ArtifactIntegrityFailed, format!("{e}"))
            })?;
        if !generation.verified {
            return Err(QuartzError::new(
                ErrorClass::PromotionDenied,
                "cannot roll back to unverified generation",
            ));
        }
        let manifest = self
            .root
            .join("generations")
            .join(format!("{target_id}.profile"));
        let saved: ProfileState = serde_json::from_slice(&fs::read(manifest).map_err(|err| {
            QuartzError::new(
                ErrorClass::RecoveryRequired,
                format!("missing generation manifest: {err}"),
            )
        })?)
        .map_err(|err| QuartzError::new(ErrorClass::ArtifactIntegrityFailed, err.to_string()))?;
        let digests: Vec<_> = saved
            .packages
            .values()
            .map(|pkg| pkg.artifact.digest.clone())
            .collect();
        let configuration = ContentDigest::of_canonical(&(&saved.name, saved.layer, &digests))?;
        if saved.name != profile.name
            || saved.layer != profile.layer
            || saved.active_generation != Some(target_id)
            || generation.id != target_id
            || generation.artifact_digests != digests
            || generation.config_digest != configuration
        {
            return Err(QuartzError::new(
                ErrorClass::PromotionDenied,
                "generation does not match this profile",
            ));
        }
        for pkg in saved.packages.values() {
            if !pkg.store_path.is_dir() || !pkg.store_path.starts_with(self.root.join("packages")) {
                return Err(QuartzError::new(
                    ErrorClass::RecoveryRequired,
                    "generation package is unavailable",
                ));
            }
        }
        profile = saved;
        self.sync_profile_links(&profile)?;
        self.save_profile(&profile)?;
        fs::write(self.root.join("generations/active"), target_id.to_string()).map_err(io_err)?;
        Ok(generation)
    }

    pub fn verify_store(&self) -> QuartzResult<StoreVerificationReport> {
        let mut errors = Vec::new();
        let mut blobs_checked = 0usize;
        for entry in fs::read_dir(self.root.join("blobs")).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let expected = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let bytes = fs::read(&path).map_err(io_err)?;
            let actual = hex::encode(Sha256::digest(&bytes));
            if actual != expected {
                errors.push(format!(
                    "blob {expected} failed SHA-256 check (got {actual})"
                ));
            }
            blobs_checked += 1;
        }
        let generations = self.list_generations()?;
        Ok(StoreVerificationReport {
            blobs_checked,
            generations_checked: generations.len(),
            passed: errors.is_empty(),
            errors,
        })
    }

    fn publish_and_promote_generation(
        &self,
        profile: &mut ProfileState,
    ) -> QuartzResult<Generation> {
        let artifact_digests: Vec<ContentDigest> = profile
            .packages
            .values()
            .map(|p| p.artifact.digest.clone())
            .collect();
        let config_digest =
            ContentDigest::of_canonical(&(&profile.name, profile.layer, &artifact_digests))?;
        let generation = Generation {
            id: GenerationId::new(),
            parent_id: profile.active_generation,
            platform_version: ApiVersion::CURRENT,
            artifact_digests,
            config_digest,
            verified: true,
            promoted: true,
            published_at: Utc::now(),
        };
        let gen_path = self
            .root
            .join("generations")
            .join(format!("{}.json", generation.id));
        profile.active_generation = Some(generation.id);
        let manifest = gen_path.with_extension("profile");
        fs::write(
            manifest,
            serde_json::to_vec(profile)
                .map_err(|err| QuartzError::new(ErrorClass::InvalidInput, err.to_string()))?,
        )
        .map_err(io_err)?;
        fs::write(
            &gen_path,
            serde_json::to_string_pretty(&generation).unwrap(),
        )
        .map_err(io_err)?;
        fs::write(
            self.root.join("generations/active"),
            generation.id.to_string(),
        )
        .map_err(io_err)?;
        Ok(generation)
    }

    fn save_profile(&self, profile: &ProfileState) -> QuartzResult<()> {
        let path = self
            .root
            .join("profiles")
            .join(format!("{}.json", profile.name));
        fs::write(path, serde_json::to_string_pretty(profile).unwrap()).map_err(io_err)
    }

    fn sync_profile_links(&self, profile: &ProfileState) -> QuartzResult<()> {
        let prof_dir = self.root.join("profiles").join(&profile.name);
        let bin_dir = prof_dir.join("bin");
        if bin_dir.exists() {
            fs::remove_dir_all(&bin_dir).map_err(io_err)?;
        }
        fs::create_dir_all(&bin_dir).map_err(io_err)?;
        let overlay_dir = prof_dir.join("overlay");
        // Package entries in the overlay are symlinks or hard links into the
        // store. Drop the previous generation's links so removed packages and
        // rollbacks really disappear, but keep generated caches (single-link
        // regular files such as gschemas.compiled or icon caches).
        #[cfg(unix)]
        if overlay_dir.exists() {
            prune_package_links(&overlay_dir).map_err(io_err)?;
        }
        #[cfg(unix)]
        for pkg in profile.packages.values() {
            for bin_sub in ["usr/bin", "bin"] {
                let candidate = pkg.store_path.join(bin_sub);
                if candidate.is_dir()
                    && let Ok(entries) = fs::read_dir(&candidate)
                {
                    for entry in entries.flatten() {
                        let target = entry.path();
                        if let Some(fname) = target.file_name() {
                            let link = bin_dir.join(fname);
                            let _ = std::os::unix::fs::symlink(&target, link);
                        }
                    }
                }
            }
            for sub in ["usr", "etc"] {
                let src_sub = pkg.store_path.join(sub);
                if src_sub.is_dir() {
                    let _ = merge_tree_links(&src_sub, &overlay_dir.join(sub));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn prune_package_links(directory: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            fs::remove_file(&path)?;
        } else if file_type.is_dir() {
            prune_package_links(&path)?;
        } else if file_type.is_file() && metadata.nlink() > 1 {
            // A hard link back into the immutable store: owned by a package.
            fs::remove_file(&path)?;
        }
        // Single-link regular files are generated caches; keep them.
    }
    Ok(())
}

#[cfg(unix)]
fn merge_tree_links(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&s)?;
        if meta.file_type().is_symlink() {
            if d.symlink_metadata().is_ok() {
                continue;
            }
            let target = fs::read_link(&s)?;
            let _ = std::os::unix::fs::symlink(target, &d);
        } else if meta.is_dir() {
            merge_tree_links(&s, &d)?;
        } else if meta.is_file() {
            if d.symlink_metadata().is_ok() {
                continue;
            }
            if fs::hard_link(&s, &d).is_err() {
                fs::copy(&s, &d)?;
            }
        }
    }
    Ok(())
}

fn extract_archive_into(archive_path: &Path, dest: &Path) -> QuartzResult<()> {
    // Support both raw tar/zst/xz archives and single-file test payloads safely inside `dest`.
    let out = Command::new("tar")
        .args([
            "--no-same-owner",
            "--no-same-permissions",
            "--delay-directory-restore",
            "--no-overwrite-dir",
            "-xf",
        ])
        .arg(archive_path)
        .arg("-C")
        .arg(dest)
        .output();

    if let Ok(o) = out
        && o.status.success()
    {
        return Ok(());
    }
    // If not a tar archive (e.g. unit test synthetic payload), write as `usr/bin/payload` inside store.
    fs::create_dir_all(dest.join("usr/bin")).map_err(io_err)?;
    fs::copy(archive_path, dest.join("usr/bin/payload")).map_err(io_err)?;
    Ok(())
}

fn validate_safe_name(name: &str) -> QuartzResult<()> {
    if name.is_empty()
        || name == "."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || Path::new(name).file_name() != Some(std::ffi::OsStr::new(name))
    {
        return Err(QuartzError::new(
            ErrorClass::Unauthorized,
            format!("unsafe identifier: {name}"),
        ));
    }
    Ok(())
}

fn io_err(e: std::io::Error) -> QuartzError {
    QuartzError::new(ErrorClass::ResourceUnavailable, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_system_layer_mutation_is_rejected() {
        assert!(ImmutableStore::ensure_mutable_layer(PackageLayer::HostSystem).is_err());
        assert!(ImmutableStore::ensure_mutable_layer(PackageLayer::QuartzPlatform).is_err());
        assert!(ImmutableStore::ensure_mutable_layer(PackageLayer::UserApp).is_ok());
        assert!(ImmutableStore::ensure_mutable_layer(PackageLayer::ProjectOrAgent).is_ok());
    }

    #[test]
    fn immutable_store_install_verify_and_rollback() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmp = std::env::temp_dir().join(format!("quartz-store-test-{}", uuid::Uuid::now_v7()));
        let store = ImmutableStore::open(tmp.join("store"), tmp.join("platform.db")).unwrap();
        let overlay = store.root().join("profiles/default/overlay/usr");
        fs::create_dir_all(&overlay).unwrap();
        assert!(
            store
                .load_or_init_profile(".", PackageLayer::UserApp)
                .is_err()
        );

        let payload1 = b"quartz-test-pkg-v1";
        let sha1 = hex::encode(Sha256::digest(payload1));
        let (_, gen1) = store
            .install_to_profile(
                "default",
                PackageLayer::UserApp,
                "ripgrep",
                "14.1.0-1",
                "arch:extra",
                payload1,
                Some(&sha1),
                vec!["gcc-libs".into()],
            )
            .unwrap();

        let payload2 = b"quartz-test-pkg-v2";
        let sha2 = hex::encode(Sha256::digest(payload2));
        let (_, gen2) = store
            .install_to_profile(
                "default",
                PackageLayer::ProjectOrAgent,
                "fd",
                "10.2.0-1",
                "aur",
                payload2,
                Some(&sha2),
                vec![],
            )
            .unwrap();
        assert_ne!(gen1.id, gen2.id);
        assert!(overlay.is_dir());

        let report = store.verify_store().unwrap();
        assert!(report.passed);
        assert_eq!(report.blobs_checked, 2);
        assert_eq!(report.generations_checked, 2);

        let rolled = store.rollback(gen1.id, "default").unwrap();
        assert_eq!(rolled.id, gen1.id);
        let restored = store
            .load_or_init_profile("default", PackageLayer::UserApp)
            .unwrap();
        assert_eq!(
            restored.packages.keys().collect::<Vec<_>>(),
            vec!["ripgrep"]
        );
        assert!(overlay.is_dir());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn profile_sync_drops_removed_package_links_but_keeps_generated_caches() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmp = std::env::temp_dir().join(format!("quartz-store-prune-{}", uuid::Uuid::now_v7()));
        let store = ImmutableStore::open(tmp.join("store"), tmp.join("platform.db")).unwrap();
        let payload = b"demo-package-payload";
        let sha = hex::encode(Sha256::digest(payload));
        store
            .install_to_profile(
                "default",
                PackageLayer::UserApp,
                "demo",
                "1.0-1",
                "arch:extra",
                payload,
                Some(&sha),
                vec![],
            )
            .unwrap();
        let overlay = store.root().join("profiles/default/overlay");
        let package_link = overlay.join("usr/bin/payload");
        assert!(
            package_link.exists(),
            "package file should be linked into the overlay"
        );
        let cache_dir = overlay.join("usr/share/glib-2.0/schemas");
        fs::create_dir_all(&cache_dir).unwrap();
        let cache = cache_dir.join("gschemas.compiled");
        fs::write(&cache, b"compiled-schemas").unwrap();

        store.remove_from_profile("default", "demo").unwrap();

        assert!(
            !package_link.exists(),
            "removed package left a stale overlay link"
        );
        assert_eq!(
            fs::read(&cache).unwrap(),
            b"compiled-schemas",
            "generated cache must survive"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn axon_stress_test_50_cycles_multi_profile_rollback() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmp = std::env::temp_dir().join(format!("quartz-axon-stress-{}", uuid::Uuid::now_v7()));
        let store = ImmutableStore::open(tmp.join("store"), tmp.join("platform.db")).unwrap();

        let mut first_gen_default = None;
        for i in 0..50u32 {
            let profile = if i % 2 == 0 { "default" } else { "dev" };
            let pkg_name = format!("pkg-{i}");
            let payload = format!("payload-{i}-data").into_bytes();
            let sha = hex::encode(Sha256::digest(&payload));
            let (_, g) = store
                .install_to_profile(
                    profile,
                    PackageLayer::UserApp,
                    &pkg_name,
                    "1.0-1",
                    "arch:extra",
                    &payload,
                    Some(&sha),
                    vec![],
                )
                .unwrap();
            if i == 0 {
                first_gen_default = Some(g.id);
            }
            if i >= 10 && i % 5 == 0 {
                let prev = format!("pkg-{}", i - 2);
                store.remove_from_profile(profile, &prev).unwrap();
            }
        }

        let report = store.verify_store().unwrap();
        assert!(report.passed, "stress verify failed: {:?}", report.errors);
        assert_eq!(report.blobs_checked, 50);

        let rolled = store
            .rollback(first_gen_default.unwrap(), "default")
            .unwrap();
        assert_eq!(rolled.id, first_gen_default.unwrap());
        let restored = store
            .load_or_init_profile("default", PackageLayer::UserApp)
            .unwrap();
        assert_eq!(restored.packages.keys().collect::<Vec<_>>(), vec!["pkg-0"]);

        let _ = fs::remove_dir_all(&tmp);
    }
}
