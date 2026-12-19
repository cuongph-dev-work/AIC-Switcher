pub use crate::platform::types::format_size_label;
use crate::platform::types::{
    normalize_lexical_path, AuthFileLockError, DirScanStats, ORPHAN_IN_USE_WINDOW,
};
use anyhow::{Context, Result};
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

fn map_symlink_io_error(err: io::Error) -> io::Error {
    if err.raw_os_error() == Some(libc::ELOOP) {
        io::Error::new(ErrorKind::PermissionDenied, "Refusing to follow symlink")
    } else {
        err
    }
}

fn cstr_from_os(s: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "Path contains NUL byte"))
}

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut curr = Some(path);
    while let Some(dir) = curr {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !dir.is_dir() {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            "Directory ancestor is a broken or non-dir symlink",
                        ));
                    }
                    break;
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        "Path exists and is not a directory",
                    ));
                }
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.push(dir.to_path_buf());
                curr = dir.parent();
            }
            Err(e) => return Err(e),
        }
    }

    for dir in missing.into_iter().rev() {
        if !dir.as_os_str().is_empty() {
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            let fd = open_dir_no_follow(&dir)?;
            if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    let fd = open_dir_no_follow(path)?;
    if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn prepare_private_file(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_private_dir(parent)?;
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(map_symlink_io_error)?;

    let fd = file.as_raw_fd();
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Invalid private file type",
        ));
    }
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn create_private_new_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_private_dir(parent)?;
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(map_symlink_io_error)?;

    let fd = file.as_raw_fd();
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Invalid private file type",
        ));
    }
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

pub fn atomic_write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_bytes(path, bytes)
}

pub fn open_private_append_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(map_symlink_io_error)?;
    let fd = file.as_raw_fd();
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Invalid private log file type",
        ));
    }
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

pub fn read_file_bytes_retry(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(map_symlink_io_error(e))
                .with_context(|| format!("Failed to read '{}'", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("Failed to stat '{}'", path.display()))?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("Path '{}' is not a regular file", path.display()),
        ))
        .with_context(|| format!("Failed to read '{}'", path.display()));
    }
    let mut buf = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
    file.read_to_end(&mut buf)
        .with_context(|| format!("Failed to read '{}'", path.display()))?;
    Ok(Some(buf))
}

pub fn read_file_bytes_bounded(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(map_symlink_io_error(e))
                .with_context(|| format!("Failed to read '{}'", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("Failed to stat '{}'", path.display()))?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("Path '{}' is not a regular file", path.display()),
        ))
        .with_context(|| format!("Failed to read '{}'", path.display()));
    }
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed to read '{}'", path.display()))?;
    if buf.len() > max_bytes {
        anyhow::bail!("File '{}' exceeds {} byte limit", path.display(), max_bytes);
    }
    Ok(Some(buf))
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
}

pub fn atomic_move_file(src: &Path, dst: &Path) -> Result<()> {
    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("Failed to inspect '{}'", src.display()))?;
    if src_meta.file_type().is_symlink() {
        anyhow::bail!("Refusing to move symlink '{}'", src.display());
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if dst_meta.file_type().is_symlink() {
            anyhow::bail!("Refusing to overwrite symlink '{}'", dst.display());
        }
    }
    fs::rename(src, dst)
        .with_context(|| format!("Failed moving '{}' to '{}'", src.display(), dst.display()))?;
    sync_parent_dir(dst);
    Ok(())
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("Target path has no parent directory")?;
    ensure_private_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("Refusing to write to symlink '{}'", path.display()),
            ))
            .with_context(|| format!("Refusing to write '{}'", path.display()));
        }
        if meta.is_dir() {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                format!("Target '{}' is a directory", path.display()),
            ))
            .with_context(|| format!("Failed to write '{}'", path.display()));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("temp");
    let tmp_path = parent.join(format!("{file_name}.{}.tmp", Uuid::new_v4()));

    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
            .map_err(map_symlink_io_error)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        sync_parent_dir(path);
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

pub struct AuthFileLockGuard {
    file: Option<File>,
}

impl AuthFileLockGuard {
    pub fn acquire_sync(config_dir: &Path) -> Result<Self, AuthFileLockError> {
        let dir_meta = fs::symlink_metadata(config_dir).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                AuthFileLockError::MissingDir
            } else {
                AuthFileLockError::Io
            }
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(AuthFileLockError::MissingDir);
        }

        let lock_path = config_dir.join("auth.json.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .map_err(|e| {
                if e.kind() == ErrorKind::NotFound {
                    AuthFileLockError::MissingDir
                } else {
                    AuthFileLockError::Io
                }
            })?;

        for attempt in 0..40 {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file: Some(file) }),
                Err(TryLockError::WouldBlock) if attempt < 39 => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return Err(AuthFileLockError::Io),
            }
        }
        Err(AuthFileLockError::Io)
    }
}

impl Drop for AuthFileLockGuard {
    fn drop(&mut self) {
        // Keep the lock file inode stable on POSIX; do NOT unlink `auth.json.lock`.
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
    }
}

pub fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    let norm_a = normalize_lexical_path(a);
    let norm_b = normalize_lexical_path(b);
    if norm_a == norm_b {
        return true;
    }
    if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
        if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
            return true;
        }
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub fn canonical_path_starts_with(path: &Path, prefix: &Path) -> bool {
    path.starts_with(prefix)
}

pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
    Ok(fs::symlink_metadata(path)?.file_type().is_symlink())
}

pub fn create_directory_junction(link_path: &Path, target_dir: &Path) -> io::Result<()> {
    let target_meta = fs::symlink_metadata(target_dir)?;
    if target_meta.file_type().is_symlink() || !target_meta.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Symlink target must be a real directory",
        ));
    }
    let canonical = fs::canonicalize(target_dir)?;
    if let Some(parent) = link_path.parent() {
        ensure_private_dir(parent)?;
    }
    std::os::unix::fs::symlink(&canonical, link_path)
}

pub fn remove_reparse_point(path: &Path) -> io::Result<()> {
    if !is_reparse_point(path)? {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Path is not a symlink",
        ));
    }
    fs::remove_file(path)
}

fn default_codex_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.home_dir().join(".codex"))
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

fn open_dir_no_follow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = cstr_from_os(path.as_os_str())?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(map_symlink_io_error(io::Error::last_os_error()))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn openat_dir_no_follow(parent_fd: i32, name: &CStr) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(map_symlink_io_error(io::Error::last_os_error()))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn fstat_fd(fd: i32) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn fstatat_no_follow(dir_fd: i32, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn stat_mtime(st: &libc::stat) -> Option<SystemTime> {
    if st.st_mtime < 0 {
        return None;
    }
    let secs = st.st_mtime as u64;
    let nanos = u32::try_from(st.st_mtime_nsec.max(0)).unwrap_or(0);
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

fn file_id(st: &libc::stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino)
}

fn protected_file_id(protected: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(protected).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

fn dir_entries(dir_fd: i32) -> io::Result<Vec<CString>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }
    let _stream = DirStream(dir_ptr);
    let mut entries = Vec::new();
    loop {
        let entry_ptr = unsafe { libc::readdir(dir_ptr) };
        if entry_ptr.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry_ptr).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entries.push(name.to_owned());
    }
    Ok(entries)
}

fn remove_dir_children_fd(dir_fd: i32, protected_id: Option<(u64, u64)>) -> io::Result<()> {
    let st = fstat_fd(dir_fd)?;
    if let Some(pid) = protected_id {
        if file_id(&st) == pid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Refusing to remove protected .codex directory",
            ));
        }
    }
    if (st.st_mode & 0o700) != 0o700 {
        let _ = unsafe { libc::fchmod(dir_fd, (st.st_mode & 0o7777) | 0o700) };
    }

    let entries = dir_entries(dir_fd)?;
    for name in entries {
        let child_st = match fstatat_no_follow(dir_fd, &name) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let kind = child_st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::NotFound {
                    return Err(err);
                }
            }
            continue;
        }
        if kind == libc::S_IFDIR {
            if let Some(pid) = protected_id {
                if file_id(&child_st) == pid {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "Refusing to remove protected .codex directory",
                    ));
                }
            }
            let child_fd = match openat_dir_no_follow(dir_fd, &name) {
                Ok(fd) => fd,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let latest_st = fstat_fd(child_fd.as_raw_fd())?;
            if let Some(pid) = protected_id {
                if file_id(&latest_st) == pid {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "Refusing to remove protected .codex directory",
                    ));
                }
            }
            remove_dir_children_fd(child_fd.as_raw_fd(), protected_id)?;
            drop(child_fd);
            if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::NotFound {
                    return Err(err);
                }
            }
        } else if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::NotFound {
                return Err(err);
            }
        }
    }
    Ok(())
}

pub fn safe_remove_dir_tree(root: &Path) -> io::Result<()> {
    let protected = default_codex_dir();
    safe_remove_dir_tree_guarded(root, protected.as_deref())
}

pub fn safe_remove_dir_tree_guarded(
    root: &Path,
    protected_root: Option<&Path>,
) -> io::Result<()> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    // Unlink symlinks BEFORE canonicalizing or comparing against protected targets so a
    // symlink targeting ~/.codex is cleanly detached without altering ~/.codex.
    if meta.file_type().is_symlink() {
        return match fs::remove_file(root) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
    }

    if let Some(protected) = protected_root {
        if paths_refer_to_same_dir(root, protected) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Refusing to remove protected .codex directory",
            ));
        }
    }

    if meta.is_dir() {
        let protected_id = protected_root.and_then(protected_file_id);
        let dir_fd = match open_dir_no_follow(root) {
            Ok(fd) => fd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        remove_dir_children_fd(dir_fd.as_raw_fd(), protected_id)?;
        drop(dir_fd);
        match fs::remove_dir(root) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        match fs::remove_file(root) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn max_time(current: Option<SystemTime>, candidate: Option<SystemTime>) -> Option<SystemTime> {
    match (current, candidate) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn scan_dir_fd_no_follow(
    dir_fd: i32,
    size_bytes: &mut u64,
    latest_mtime: &mut Option<SystemTime>,
) -> io::Result<()> {
    let entries = dir_entries(dir_fd)?;
    for name in entries {
        let st = match fstatat_no_follow(dir_fd, &name) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            continue;
        }
        *latest_mtime = max_time(*latest_mtime, stat_mtime(&st));
        if kind == libc::S_IFDIR {
            let child_fd = match openat_dir_no_follow(dir_fd, &name) {
                Ok(fd) => fd,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            scan_dir_fd_no_follow(child_fd.as_raw_fd(), size_bytes, latest_mtime)?;
        } else if kind == libc::S_IFREG && st.st_size > 0 {
            *size_bytes = size_bytes.saturating_add(st.st_size as u64);
        }
    }
    Ok(())
}

pub fn scan_dir_stats_no_follow(
    root: &Path,
    now: Option<SystemTime>,
) -> io::Result<DirScanStats> {
    let root_meta = fs::symlink_metadata(root)?;
    let mut latest_mtime = root_meta.modified().ok();
    let mut size_bytes = 0u64;

    if !root_meta.file_type().is_symlink() && root_meta.is_dir() {
        let root_fd = open_dir_no_follow(root)?;
        let st = fstat_fd(root_fd.as_raw_fd())?;
        latest_mtime = max_time(latest_mtime, stat_mtime(&st));
        scan_dir_fd_no_follow(root_fd.as_raw_fd(), &mut size_bytes, &mut latest_mtime)?;
    } else if !root_meta.file_type().is_symlink() && root_meta.is_file() {
        size_bytes = root_meta.len();
    }

    let reference_now = now.unwrap_or_else(SystemTime::now);
    let in_use = latest_mtime.is_some_and(|mtime| {
        reference_now
            .duration_since(mtime)
            .map(|elapsed| elapsed < ORPHAN_IN_USE_WINDOW)
            .unwrap_or(true)
    });

    Ok(DirScanStats {
        size_bytes,
        latest_mtime,
        in_use,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aisw-mac-fs-{tag}-{}", Uuid::new_v4()));
        ensure_private_dir(&dir).unwrap();
        dir
    }

    fn set_path_mtime(path: &Path, mtime: SystemTime) {
        let file_times = fs::FileTimes::new().set_modified(mtime);
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(file_times).unwrap();
    }

    fn set_dir_mtime(path: &Path, mtime: SystemTime) {
        let unix = mtime.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        let c_path = cstr_from_os(path.as_os_str()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: unix.as_secs() as libc::time_t,
                tv_nsec: unix.subsec_nanos() as libc::c_long,
            },
            libc::timespec {
                tv_sec: unix.as_secs() as libc::time_t,
                tv_nsec: unix.subsec_nanos() as libc::c_long,
            },
        ];
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed for {path:?}");
    }

    #[test]
    fn atomic_write_sets_0600_mode_rejects_symlinks_and_preserves_target_on_error() {
        let root = temp_dir("atomic");
        assert_eq!(fs::metadata(&root).unwrap().permissions().mode() & 0o777, 0o700);

        let target = root.join("state.json");
        atomic_write_bytes(&target, b"{\"v\":1}").unwrap();
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":1}");

        // Overwriting via symlink must be refused and original file left untouched.
        let real = root.join("real.txt");
        fs::write(&real, b"keep").unwrap();
        let link = root.join("link.txt");
        symlink(&real, &link).unwrap();
        assert!(atomic_write_bytes(&link, b"evil").is_err());
        assert_eq!(fs::read(&real).unwrap(), b"keep");

        // Writing when target is an existing directory must fail cleanly without leaving tmp files.
        let dir_target = root.join("dir_target");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(atomic_write_bytes(&dir_target, b"payload").is_err());
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auth_file_lock_preserves_stable_inode_and_blocks_concurrent_holder() {
        let root = temp_dir("auth-lock");
        let guard1 = AuthFileLockGuard::acquire_sync(&root).unwrap();
        let lock_path = root.join("auth.json.lock");
        let ino1 = fs::metadata(&lock_path).unwrap().ino();
        assert_eq!(fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777, 0o600);

        let root_clone = root.clone();
        let handle = std::thread::spawn(move || AuthFileLockGuard::acquire_sync(&root_clone));
        std::thread::sleep(Duration::from_millis(80));
        drop(guard1);

        // Lock file inode stays intact after Drop!
        assert!(lock_path.exists());
        assert_eq!(fs::metadata(&lock_path).unwrap().ino(), ino1);

        let guard2 = handle.join().unwrap().unwrap();
        assert_eq!(fs::metadata(&lock_path).unwrap().ino(), ino1);
        drop(guard2);
        assert_eq!(fs::metadata(&lock_path).unwrap().ino(), ino1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn symlink_deletion_and_orphan_scan_never_escape_profile_and_protect_default_codex() {
        let root = temp_dir("symlink-safe");
        let protected = root.join(".codex");
        ensure_private_dir(&protected).unwrap();
        let sentinel = protected.join("auth.json");
        fs::write(&sentinel, b"do-not-touch").unwrap();

        let profile = root.join("cdx_deadbeef");
        ensure_private_dir(&profile.join("nested")).unwrap();
        fs::write(profile.join("nested/data.bin"), b"12345").unwrap();
        let link = profile.join("sessions");
        create_directory_junction(&link, &protected).unwrap();
        assert!(is_reparse_point(&link).unwrap());

        // Orphan scan must ignore symlink to protected directory.
        let now = SystemTime::now();
        let old = now - Duration::from_secs(30 * 60);
        set_path_mtime(&sentinel, now);
        set_path_mtime(&profile.join("nested/data.bin"), old);
        set_dir_mtime(&profile.join("nested"), old);
        set_dir_mtime(&profile, old);

        let stats = scan_dir_stats_no_follow(&profile, Some(now)).unwrap();
        assert_eq!(stats.size_bytes, 5);
        assert!(!stats.in_use);

        // Deleting profile unlinks symlink and leaves protected ~/.codex intact.
        safe_remove_dir_tree_guarded(&profile, Some(&protected)).unwrap();
        assert!(fs::symlink_metadata(&profile).is_err());
        assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");

        // Direct symlink pointing to protected dir unlinks cleanly without deleting target.
        let direct_link = root.join("direct_link");
        create_directory_junction(&direct_link, &protected).unwrap();
        safe_remove_dir_tree_guarded(&direct_link, Some(&protected)).unwrap();
        assert!(fs::symlink_metadata(&direct_link).is_err());
        assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");

        // Direct removal of protected dir (or via ..) is denied.
        let err = safe_remove_dir_tree_guarded(&protected.join("../.codex"), Some(&protected))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");

        // Bounded read rejects symlinks and oversized files before buffering into memory.
        let oversize = root.join("oversize.bin");
        fs::write(&oversize, vec![b'a'; 128]).unwrap();
        assert!(read_file_bytes_bounded(&oversize, 64).is_err());
        assert_eq!(read_file_bytes_bounded(&oversize, 128).unwrap().unwrap().len(), 128);
        let sym = root.join("sym.bin");
        symlink(&oversize, &sym).unwrap();
        assert!(read_file_bytes_bounded(&sym, 1024).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
