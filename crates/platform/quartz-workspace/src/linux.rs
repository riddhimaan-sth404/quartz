use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};

use crate::Workspace;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

fn open_root(workspace: &Workspace) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&workspace.root_path)
}

fn open_beneath(
    root: &File,
    name: &CString,
    flags: i32,
    mode: u64,
    symlinks: bool,
) -> io::Result<File> {
    let mut resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS;
    if !symlinks {
        resolve |= RESOLVE_NO_SYMLINKS;
    }
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode,
        resolve,
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(libc::EXDEV | libc::ELOOP)) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, error));
        }
        return Err(error);
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn relative_path(relative: &str) -> io::Result<&Path> {
    let path = Path::new(relative);
    if path.components().any(|component| {
        matches!(
            component,
            Component::RootDir | Component::ParentDir | Component::Prefix(_)
        )
    }) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workspace path escapes root",
        ));
    }
    Ok(path)
}

fn regular_file(file: &File) -> io::Result<std::fs::Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workspace operations require a regular file with one link",
        ));
    }
    Ok(metadata)
}

fn read_bounded(file: File, quota: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = quota.saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > quota {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "workspace file exceeds quota",
        ));
    }
    Ok(bytes)
}

pub fn read(workspace: &Workspace, relative: &str) -> io::Result<Vec<u8>> {
    relative_path(relative)?;
    let root = open_root(workspace)?;
    let file = open_beneath(
        &root,
        &CString::new(relative)?,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
        workspace.allow_symlinks,
    )?;
    regular_file(&file)?;
    read_bounded(file, workspace.quota_bytes)
}

fn io_error(error: io::Error) -> quartz_types::QuartzError {
    use quartz_types::{ErrorClass, QuartzError};
    let class = match error.kind() {
        io::ErrorKind::PermissionDenied => ErrorClass::Unauthorized,
        io::ErrorKind::InvalidInput => ErrorClass::InvalidInput,
        _ => ErrorClass::BackendUnavailable,
    };
    QuartzError::new(class, format!("workspace write: {error}"))
}

pub fn write(
    workspace: &Workspace,
    relative: &str,
    contents: &[u8],
) -> quartz_types::QuartzResult<Option<quartz_core::ContentDigest>> {
    use quartz_types::{ErrorClass, QuartzError};
    let path = relative_path(relative).map_err(io_error)?;
    let leaf = path
        .file_name()
        .ok_or_else(|| QuartzError::new(ErrorClass::InvalidInput, "file name required"))?;
    let leaf = CString::new(leaf.as_bytes()).map_err(|err| io_error(err.into()))?;
    let root = open_root(workspace).map_err(io_error)?;
    // Serializes quota accounting across cooperating workspace writers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    let mut directory = root.try_clone().map_err(io_error)?;
    for component in path.parent().into_iter().flat_map(Path::components) {
        let Component::Normal(part) = component else {
            continue;
        };
        let part = CString::new(part.as_bytes()).map_err(|err| io_error(err.into()))?;
        let flags = libc::O_DIRECTORY | libc::O_RDONLY;
        directory = match open_beneath(&directory, &part, flags, 0, false) {
            Ok(child) => child,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                if unsafe { libc::mkdirat(directory.as_raw_fd(), part.as_ptr(), 0o755) } != 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::AlreadyExists {
                        return Err(io_error(err));
                    }
                }
                open_beneath(&directory, &part, flags, 0, false).map_err(io_error)?
            }
            Err(err) => return Err(io_error(err)),
        };
    }
    let (length, mode, digest) = match open_beneath(
        &directory,
        &leaf,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
        false,
    ) {
        Ok(file) => {
            let metadata = regular_file(&file).map_err(io_error)?;
            let bytes = read_bounded(file, workspace.quota_bytes).map_err(io_error)?;
            (
                metadata.len(),
                metadata.mode() & 0o777,
                Some(quartz_core::ContentDigest::from_bytes(&bytes)),
            )
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (0, 0o644, None),
        Err(err) => return Err(io_error(err)),
    };
    let projected = size(&root)
        .map_err(io_error)?
        .saturating_sub(length)
        .saturating_add(contents.len() as u64);
    if projected > workspace.quota_bytes {
        return Err(QuartzError::new(
            ErrorClass::QuotaExceeded,
            "workspace quota exceeded",
        ));
    }
    let temp = CString::new(format!(".quartz-write-{}", uuid::Uuid::now_v7())).unwrap();
    let mut file = open_beneath(
        &directory,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        mode as u64,
        false,
    )
    .map_err(io_error)?;
    let result = file
        .write_all(contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            let fd = directory.as_raw_fd();
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::renameat(fd, temp.as_ptr(), fd, leaf.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    if let Err(error) = result {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::unlinkat(directory.as_raw_fd(), temp.as_ptr(), 0) };
        return Err(io_error(error));
    }
    directory.sync_all().map_err(|err| {
        QuartzError::new(
            ErrorClass::OperationPartiallyCompleted,
            format!("file replaced but directory sync failed: {err}"),
        )
    })?;
    Ok(digest)
}

fn size(directory: &File) -> io::Result<u64> {
    size_at(directory, 0)
}

fn size_at(directory: &File, depth: u32) -> io::Result<u64> {
    if depth > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace tree exceeds the supported depth",
        ));
    }
    let mut total = 0u64;
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let name = CString::new(entry?.file_name().as_bytes())?;
        let child = open_beneath(directory, &name, libc::O_PATH | libc::O_NOFOLLOW, 0, false)?;
        let metadata = child.metadata()?;
        if metadata.is_file() {
            total = total.saturating_add(metadata.len());
        } else if metadata.is_dir() {
            let child = open_beneath(
                directory,
                &name,
                libc::O_DIRECTORY | libc::O_RDONLY,
                0,
                false,
            )?;
            total = total.saturating_add(size_at(&child, depth + 1)?);
        }
    }
    Ok(total)
}
