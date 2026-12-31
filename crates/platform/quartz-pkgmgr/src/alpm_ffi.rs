//! Dynamic C FFI wrapper around `libalpm` (Arch Linux Package Management library).
//!
//! Uses `dlopen` at runtime on Linux so workspace builds remain portable across
//! hosts while binding directly to `libalpm.so.13` / `libalpm.so` when present.

use quartz_types::{ErrorClass, QuartzError, QuartzResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchPackageMeta {
    pub repo: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub filename: String,
    pub sha256sum: String,
    pub depends: Vec<String>,
}

pub const DEFAULT_ARCH_MIRROR: &str = "https://geo.mirror.pkgbuild.com";

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::ptr;

    #[repr(C)]
    pub struct AlpmList {
        pub data: *mut c_void,
        pub prev: *mut AlpmList,
        pub next: *mut AlpmList,
    }

    #[repr(C)]
    struct AlpmDepend {
        name: *const c_char,
    }

    type FnInitialize =
        unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
    type FnRelease = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnStrerror = unsafe extern "C" fn(c_int) -> *const c_char;
    type FnRegisterSyncdb = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> *mut c_void;
    type FnDbAddServer = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type FnDbUpdate = unsafe extern "C" fn(*mut c_void, *mut AlpmList, c_int) -> c_int;
    type FnDbGetPkg = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
    type FnFindDbsSatisfier =
        unsafe extern "C" fn(*mut c_void, *mut AlpmList, *const c_char) -> *mut c_void;
    type FnPkgGetDb = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type FnDbGetName = unsafe extern "C" fn(*mut c_void) -> *const c_char;
    type FnDbSearch =
        unsafe extern "C" fn(*mut c_void, *const AlpmList, *mut *mut AlpmList) -> c_int;
    type FnPkgStr = unsafe extern "C" fn(*mut c_void) -> *const c_char;
    type FnPkgDepends = unsafe extern "C" fn(*mut c_void) -> *mut AlpmList;
    type FnListAdd = unsafe extern "C" fn(*mut AlpmList, *mut c_void) -> *mut AlpmList;
    type FnListFree = unsafe extern "C" fn(*mut AlpmList);

    struct AlpmVtable {
        _lib: *mut c_void,
        initialize: FnInitialize,
        release: FnRelease,
        strerror: FnStrerror,
        register_syncdb: FnRegisterSyncdb,
        db_add_server: FnDbAddServer,
        db_update: FnDbUpdate,
        db_get_pkg: FnDbGetPkg,
        find_dbs_satisfier: FnFindDbsSatisfier,
        pkg_get_db: FnPkgGetDb,
        db_get_name: FnDbGetName,
        db_search: FnDbSearch,
        pkg_get_name: FnPkgStr,
        pkg_get_version: FnPkgStr,
        pkg_get_desc: FnPkgStr,
        pkg_get_filename: FnPkgStr,
        pkg_get_sha256sum: FnPkgStr,
        pkg_get_depends: FnPkgDepends,
        list_add: FnListAdd,
        list_free: FnListFree,
    }

    unsafe fn sym<T>(lib: *mut c_void, name: &[u8]) -> QuartzResult<T> {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ptr = unsafe { libc::dlsym(lib, name.as_ptr().cast()) };
        if ptr.is_null() {
            return Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                format!("missing libalpm symbol {}", String::from_utf8_lossy(name)),
            ));
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        Ok(unsafe { std::mem::transmute_copy(&ptr) })
    }

    impl AlpmVtable {
        fn load() -> QuartzResult<Self> {
            let candidates = [
                b"libalpm.so.13\0".as_slice(),
                b"libalpm.so.14\0",
                b"libalpm.so\0",
            ];
            let mut lib = ptr::null_mut();
            for cand in candidates {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                lib = unsafe { libc::dlopen(cand.as_ptr().cast(), libc::RTLD_NOW) };
                if !lib.is_null() {
                    break;
                }
            }
            if lib.is_null() {
                return Err(QuartzError::new(
                    ErrorClass::UnsupportedBackendCapability,
                    "libalpm.so not found on host; install libalpm13t64 / pacman",
                ));
            }
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                Ok(Self {
                    _lib: lib,
                    initialize: sym(lib, b"alpm_initialize\0")?,
                    release: sym(lib, b"alpm_release\0")?,
                    strerror: sym(lib, b"alpm_strerror\0")?,
                    register_syncdb: sym(lib, b"alpm_register_syncdb\0")?,
                    db_add_server: sym(lib, b"alpm_db_add_server\0")?,
                    db_update: sym(lib, b"alpm_db_update\0")?,
                    db_get_pkg: sym(lib, b"alpm_db_get_pkg\0")?,
                    find_dbs_satisfier: sym(lib, b"alpm_find_dbs_satisfier\0")?,
                    pkg_get_db: sym(lib, b"alpm_pkg_get_db\0")?,
                    db_get_name: sym(lib, b"alpm_db_get_name\0")?,
                    db_search: sym(lib, b"alpm_db_search\0")?,
                    pkg_get_name: sym(lib, b"alpm_pkg_get_name\0")?,
                    pkg_get_version: sym(lib, b"alpm_pkg_get_version\0")?,
                    pkg_get_desc: sym(lib, b"alpm_pkg_get_desc\0")?,
                    pkg_get_filename: sym(lib, b"alpm_pkg_get_filename\0")?,
                    pkg_get_sha256sum: sym(lib, b"alpm_pkg_get_sha256sum\0")?,
                    pkg_get_depends: sym(lib, b"alpm_pkg_get_depends\0")?,
                    list_add: sym(lib, b"alpm_list_add\0")?,
                    list_free: sym(lib, b"alpm_list_free\0")?,
                })
            }
        }
    }

    pub struct AlpmClient {
        vt: AlpmVtable,
        handle: *mut c_void,
        dbs: Vec<(String, *mut c_void)>,
    }

    impl AlpmClient {
        pub fn open(root: &str, dbpath: &str) -> QuartzResult<Self> {
            std::fs::create_dir_all(dbpath).map_err(|e| {
                QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("dbpath {dbpath}: {e}"),
                )
            })?;
            let vt = AlpmVtable::load()?;
            let c_root = CString::new(root).map_err(|_| bad_cstr())?;
            let c_db = CString::new(dbpath).map_err(|_| bad_cstr())?;
            let mut errno: c_int = 0;
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let handle = unsafe { (vt.initialize)(c_root.as_ptr(), c_db.as_ptr(), &mut errno) };
            if handle.is_null() {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let msg = unsafe { cstr_to_string((vt.strerror)(errno)) };
                return Err(QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("alpm_initialize failed: {msg}"),
                ));
            }
            Ok(Self {
                vt,
                handle,
                dbs: Vec::new(),
            })
        }

        pub fn register_syncdb(&mut self, repo: &str, mirror_base: &str) -> QuartzResult<()> {
            let c_repo = CString::new(repo).map_err(|_| bad_cstr())?;
            // ALPM_SIG_USE_DEFAULT = 1 << 30
            let siglevel: c_int = 1 << 30;
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let db = unsafe { (self.vt.register_syncdb)(self.handle, c_repo.as_ptr(), siglevel) };
            if db.is_null() {
                return Err(QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to register syncdb {repo}"),
                ));
            }
            let url = format!("{mirror_base}/{repo}/os/x86_64");
            let c_url = CString::new(url).map_err(|_| bad_cstr())?;
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe { (self.vt.db_add_server)(db, c_url.as_ptr()) };
            if rc != 0 {
                return Err(QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    format!("failed to add mirror for {repo}"),
                ));
            }
            self.dbs.push((repo.to_string(), db));
            Ok(())
        }

        pub fn sync(&mut self, force: bool) -> QuartzResult<()> {
            let mut list: *mut AlpmList = ptr::null_mut();
            for (_, db) in &self.dbs {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                list = unsafe { (self.vt.list_add)(list, *db) };
            }
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe { (self.vt.db_update)(self.handle, list, if force { 1 } else { 0 }) };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { (self.vt.list_free)(list) };
            if rc < 0 {
                return Err(QuartzError::new(
                    ErrorClass::ResourceUnavailable,
                    "alpm_db_update failed (check network/mirrors)",
                ));
            }
            Ok(())
        }

        pub fn get_pkg(&self, name: &str) -> QuartzResult<Option<ArchPackageMeta>> {
            let c_name = CString::new(name).map_err(|_| bad_cstr())?;
            for (repo, db) in &self.dbs {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let pkg = unsafe { (self.vt.db_get_pkg)(*db, c_name.as_ptr()) };
                if !pkg.is_null() {
                    return Ok(Some(self.extract_pkg(repo, pkg)));
                }
            }
            Ok(None)
        }

        pub fn find_satisfier(&self, depstring: &str) -> QuartzResult<Option<ArchPackageMeta>> {
            let c_dep = CString::new(depstring).map_err(|_| bad_cstr())?;
            let mut list: *mut AlpmList = ptr::null_mut();
            for (_, db) in &self.dbs {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                list = unsafe { (self.vt.list_add)(list, *db) };
            }
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let pkg = unsafe { (self.vt.find_dbs_satisfier)(self.handle, list, c_dep.as_ptr()) };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { (self.vt.list_free)(list) };
            if pkg.is_null() {
                return Ok(None);
            }
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let db = unsafe { (self.vt.pkg_get_db)(pkg) };
            let repo = if db.is_null() {
                "unknown".to_string()
            } else {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { cstr_to_string((self.vt.db_get_name)(db)) }
            };
            Ok(Some(self.extract_pkg(&repo, pkg)))
        }

        pub fn search(&self, query: &str) -> QuartzResult<Vec<ArchPackageMeta>> {
            let c_q = CString::new(query).map_err(|_| bad_cstr())?;
            let needles = {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { (self.vt.list_add)(ptr::null_mut(), c_q.as_ptr() as *mut c_void) }
            };
            let mut results = Vec::new();
            for (repo, db) in &self.dbs {
                let mut ret: *mut AlpmList = ptr::null_mut();
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let rc = unsafe { (self.vt.db_search)(*db, needles, &mut ret) };
                if rc == 0 {
                    let mut cur = ret;
                    while !cur.is_null() {
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        let pkg = unsafe { (*cur).data };
                        if !pkg.is_null() {
                            results.push(self.extract_pkg(repo, pkg));
                        }
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        cur = unsafe { (*cur).next };
                    }
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { (self.vt.list_free)(ret) };
                }
            }
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { (self.vt.list_free)(needles) };
            Ok(results)
        }

        fn extract_pkg(&self, repo: &str, pkg: *mut c_void) -> ArchPackageMeta {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let name = cstr_to_string((self.vt.pkg_get_name)(pkg));
                let version = cstr_to_string((self.vt.pkg_get_version)(pkg));
                let description = cstr_to_string((self.vt.pkg_get_desc)(pkg));
                let filename = cstr_to_string((self.vt.pkg_get_filename)(pkg));
                let sha256sum = cstr_to_string((self.vt.pkg_get_sha256sum)(pkg));
                let mut depends = Vec::new();
                let mut dep_node = (self.vt.pkg_get_depends)(pkg);
                while !dep_node.is_null() {
                    let dep = (*dep_node).data as *const AlpmDepend;
                    if !dep.is_null() && !(*dep).name.is_null() {
                        depends.push(cstr_to_string((*dep).name));
                    }
                    dep_node = (*dep_node).next;
                }
                ArchPackageMeta {
                    repo: repo.to_string(),
                    name,
                    version,
                    description,
                    filename,
                    sha256sum,
                    depends,
                }
            }
        }
    }

    impl Drop for AlpmClient {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { (self.vt.release)(self.handle) };
            }
        }
    }

    unsafe fn cstr_to_string(ptr: *const c_char) -> String {
        if ptr.is_null() {
            String::new()
        } else {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() }
        }
    }

    fn bad_cstr() -> QuartzError {
        QuartzError::new(
            ErrorClass::PolicyCompilationFailed,
            "invalid NUL byte in string",
        )
    }
}

#[cfg(not(target_os = "linux"))]
mod non_linux {
    use super::*;

    pub struct AlpmClient;

    impl AlpmClient {
        pub fn open(_root: &str, _dbpath: &str) -> QuartzResult<Self> {
            Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                "libalpm requires Linux",
            ))
        }

        pub fn register_syncdb(&mut self, _repo: &str, _mirror_base: &str) -> QuartzResult<()> {
            Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                "libalpm requires Linux",
            ))
        }

        pub fn sync(&mut self, _force: bool) -> QuartzResult<()> {
            Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                "libalpm requires Linux",
            ))
        }

        pub fn get_pkg(&self, _name: &str) -> QuartzResult<Option<ArchPackageMeta>> {
            Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                "libalpm requires Linux",
            ))
        }

        pub fn find_satisfier(&self, _depstring: &str) -> QuartzResult<Option<ArchPackageMeta>> {
            Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                "libalpm requires Linux",
            ))
        }

        pub fn search(&self, _query: &str) -> QuartzResult<Vec<ArchPackageMeta>> {
            Err(QuartzError::new(
                ErrorClass::UnsupportedBackendCapability,
                "libalpm requires Linux",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::AlpmClient;
#[cfg(not(target_os = "linux"))]
pub use non_linux::AlpmClient;
