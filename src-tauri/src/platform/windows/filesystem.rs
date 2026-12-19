pub use crate::platform::types::format_size_label;
use crate::platform::types::{AuthFileLockError, DirScanStats, ORPHAN_IN_USE_WINDOW};
use anyhow::{Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::time::{Duration, SystemTime};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, FILETIME,
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    MoveFileExW, RemoveDirectoryW, SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, CREATE_NEW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_ALWAYS,
    OPEN_EXISTING, WRITE_DAC,
};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::IO::DeviceIoControl;

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

pub fn open_private_append_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

pub fn read_file_bytes_retry(path: &Path) -> Result<Option<Vec<u8>>> {
    for attempt in 0..=3 {
        match fs::read(path) {
            Ok(bytes) => return Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 3 => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read '{}'", path.display()));
            }
        }
    }
    unreachable!()
}

pub fn read_file_bytes_bounded(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    for attempt in 0..=3 {
        match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => {
                let hmeta = inspect_handle_meta(file.as_raw_handle() as HANDLE)
                    .with_context(|| format!("Failed to inspect '{}'", path.display()))?;
                if hmeta.is_reparse() || hmeta.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "Refusing reparse point or non-regular file '{}'",
                            path.display()
                        ),
                    ))
                    .with_context(|| format!("Failed to read '{}'", path.display()));
                }
                let limit = (max_bytes as u64).saturating_add(1);
                let mut buf = Vec::with_capacity(hmeta.size_bytes.min(max_bytes as u64) as usize);
                file.take(limit)
                    .read_to_end(&mut buf)
                    .with_context(|| format!("Failed to read '{}'", path.display()))?;
                if buf.len() > max_bytes {
                    anyhow::bail!("File '{}' exceeds {} byte limit", path.display(), max_bytes);
                }
                return Ok(Some(buf));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 3 => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read '{}'", path.display()));
            }
        }
    }
    unreachable!()
}

pub fn to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn atomic_move_file(src: &Path, dst: &Path) -> Result<()> {
    let src_w = to_wide_null(src);
    let dst_w = to_wide_null(dst);
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    for attempt in 0..=3 {
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_SHARING_VIOLATION && attempt < 3 {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        return Err(io::Error::from_raw_os_error(err as i32)).with_context(|| {
            format!(
                "MoveFileExW failed moving '{}' to '{}' (win32 error {})",
                src.display(),
                dst.display(),
                err
            )
        });
    }
    unreachable!()
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("Target path has no parent directory")?;
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("temp");
    let tmp_path = parent.join(format!("{file_name}.{}.tmp", Uuid::new_v4()));

    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        atomic_move_file(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

pub struct AuthFileLockGuard {
    file: Option<File>,
    path: PathBuf,
}

impl AuthFileLockGuard {
    pub fn acquire_sync(config_dir: &Path) -> Result<Self, AuthFileLockError> {
        if !config_dir.is_dir() {
            return Err(AuthFileLockError::MissingDir);
        }
        let lock_path = config_dir.join("auth.json.lock");
        for attempt in 0..40 {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&lock_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        path: lock_path,
                    });
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(AuthFileLockError::MissingDir);
                }
                Err(e)
                    if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 39 =>
                {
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
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

pub fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    let norm_a = a.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let norm_b = b.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if norm_a.trim_end_matches('\\') == norm_b.trim_end_matches('\\') {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub fn canonical_path_starts_with(path: &Path, prefix: &Path) -> bool {
    let p_norm = path.to_string_lossy().to_ascii_lowercase();
    let prefix_norm = prefix.to_string_lossy().to_ascii_lowercase();
    Path::new(&p_norm).starts_with(Path::new(&prefix_norm))
}

struct HandleGuard(HANDLE);

impl HandleGuard {
    fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct HandleMeta {
    attributes: u32,
    reparse_tag: u32,
    volume_serial: u32,
    file_index_high: u32,
    file_index_low: u32,
    size_bytes: u64,
    modified: Option<SystemTime>,
}

impl HandleMeta {
    fn is_reparse(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || self.reparse_tag != 0
    }

    fn is_dir(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    }

    fn same_file_id(&self, other: &Self) -> bool {
        self.volume_serial != 0
            && self.volume_serial == other.volume_serial
            && self.file_index_high == other.file_index_high
            && self.file_index_low == other.file_index_low
    }
}

fn filetime_to_system_time(ft: FILETIME) -> Option<SystemTime> {
    const TICKS_PER_SEC: u64 = 10_000_000;
    const EPOCH_DIFF_TICKS: u64 = 116_444_736_000_000_000;
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    if ticks == 0 {
        return None;
    }
    if ticks >= EPOCH_DIFF_TICKS {
        let since_unix = ticks - EPOCH_DIFF_TICKS;
        let secs = since_unix / TICKS_PER_SEC;
        let nanos = ((since_unix % TICKS_PER_SEC) * 100) as u32;
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    } else {
        let before_unix = EPOCH_DIFF_TICKS - ticks;
        let secs = before_unix / TICKS_PER_SEC;
        let nanos = ((before_unix % TICKS_PER_SEC) * 100) as u32;
        SystemTime::UNIX_EPOCH.checked_sub(Duration::new(secs, nanos))
    }
}

fn open_no_follow_handle(path: &Path) -> io::Result<HandleGuard> {
    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(HandleGuard(handle))
    }
}

fn inspect_handle_meta(handle: HANDLE) -> io::Result<HandleMeta> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    let tag_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            &mut tag_info as *mut _ as *mut _,
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    let (attributes, reparse_tag) = if tag_ok != 0 {
        (
            info.dwFileAttributes | tag_info.FileAttributes,
            tag_info.ReparseTag,
        )
    } else {
        (info.dwFileAttributes, 0)
    };
    let size_bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok(HandleMeta {
        attributes,
        reparse_tag,
        volume_serial: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
        size_bytes,
        modified: filetime_to_system_time(info.ftLastWriteTime),
    })
}

fn inspect_no_follow_handle(path: &Path) -> io::Result<HandleMeta> {
    let guard = open_no_follow_handle(path)?;
    inspect_handle_meta(guard.0)
}

fn remove_dir_win32_retry(path: &Path) -> io::Result<()> {
    let wide = to_wide_null(path);
    for attempt in 0..=3 {
        let ok = unsafe { RemoveDirectoryW(wide.as_ptr()) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_SHARING_VIOLATION && attempt < 3 {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    unreachable!()
}

fn remove_reparse_file_win_retry(path: &Path) -> io::Result<()> {
    for attempt in 0..=3 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 3 => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn remove_file_win_retry(path: &Path) -> io::Result<()> {
    let mut cleared_readonly = false;
    let mut sharing_attempts = 0u32;
    let wide = to_wide_null(path);

    loop {
        let meta = match inspect_no_follow_handle(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if meta.is_reparse() {
            if meta.is_dir() {
                return remove_dir_win32_retry(path);
            }
            return remove_reparse_file_win_retry(path);
        }
        if meta.is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Expected regular file, found directory",
            ));
        }

        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e)
                if !cleared_readonly
                    && e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) =>
            {
                let latest = match inspect_no_follow_handle(path) {
                    Ok(m) => m,
                    Err(ne) if ne.kind() == ErrorKind::NotFound => return Ok(()),
                    Err(_) => return Err(e),
                };
                if latest.is_reparse() {
                    if latest.is_dir() {
                        return remove_dir_win32_retry(path);
                    }
                    return remove_reparse_file_win_retry(path);
                }
                if !latest.is_dir() && (latest.attributes & FILE_ATTRIBUTE_READONLY) != 0 {
                    let mut new_attrs = latest.attributes & !FILE_ATTRIBUTE_READONLY;
                    if new_attrs == 0 {
                        new_attrs = FILE_ATTRIBUTE_NORMAL;
                    }
                    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), new_attrs) };
                    if ok != 0 {
                        cleared_readonly = true;
                        continue;
                    }
                }
                return Err(e);
            }
            Err(e)
                if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                    && sharing_attempts < 3 =>
            {
                sharing_attempts += 1;
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
    Ok(inspect_no_follow_handle(path)?.is_reparse())
}

fn encode_utf16_le_bytes(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

pub fn create_directory_junction(link_path: &Path, target_dir: &Path) -> io::Result<()> {
    if !target_dir.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "Junction target directory does not exist",
        ));
    }
    let canonical = fs::canonicalize(target_dir)?;
    let canonical_str = canonical.to_string_lossy();
    let clean_target = canonical_str
        .strip_prefix(r"\\?\")
        .unwrap_or(canonical_str.as_ref());
    if clean_target.starts_with(r"UNC\") || clean_target.starts_with(r"\\") {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "NTFS junction target cannot be a UNC path",
        ));
    }

    let subst_name = format!(r"\??\{clean_target}");
    let print_name = clean_target;
    let subst_bytes = encode_utf16_le_bytes(&subst_name);
    let print_bytes = encode_utf16_le_bytes(print_name);

    let subst_len = u16::try_from(subst_bytes.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "Target path too long"))?;
    let print_len = u16::try_from(print_bytes.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "Target path too long"))?;
    let path_buf_len = subst_bytes.len() + 2 + print_bytes.len() + 2;
    let reparse_data_len = u16::try_from(8 + path_buf_len)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "Reparse buffer too large"))?;

    let total_bytes = 8 + reparse_data_len as usize;
    let mut reparse_buf = vec![0u32; total_bytes.div_ceil(4)];
    {
        let dst = unsafe {
            std::slice::from_raw_parts_mut(reparse_buf.as_mut_ptr() as *mut u8, total_bytes)
        };
        let mut cursor = 0usize;
        let mut write_part = |src: &[u8]| {
            dst[cursor..cursor + src.len()].copy_from_slice(src);
            cursor += src.len();
        };
        write_part(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        write_part(&reparse_data_len.to_le_bytes());
        write_part(&0u16.to_le_bytes());
        write_part(&0u16.to_le_bytes());
        write_part(&subst_len.to_le_bytes());
        write_part(&(subst_len + 2).to_le_bytes());
        write_part(&print_len.to_le_bytes());
        write_part(&subst_bytes);
        write_part(&[0u8, 0u8]);
        write_part(&print_bytes);
        write_part(&[0u8, 0u8]);
        debug_assert_eq!(cursor, total_bytes);
    }

    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(link_path)?;

    let wide = to_wide_null(link_path);
    let ioctl_result = {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            let _guard = HandleGuard(handle);
            let mut bytes_returned: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_SET_REPARSE_POINT,
                    reparse_buf.as_ptr() as *const _,
                    total_bytes as u32,
                    ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    };

    if ioctl_result.is_err() {
        let _ = fs::remove_dir(link_path);
    }
    ioctl_result
}

pub fn remove_reparse_point(path: &Path) -> io::Result<()> {
    if !is_reparse_point(path)? {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Path is not a reparse point",
        ));
    }
    remove_dir_win32_retry(path)
}

fn default_codex_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|| directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf()))
        .map(|h| h.join(".codex"))
}

fn normalize_lexical_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw.as_ref());
    let mut out = PathBuf::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    let normalized = out.to_string_lossy().replace('/', "\\");
    let trimmed = if normalized.len() > 3 {
        normalized.trim_end_matches('\\')
    } else {
        normalized.as_str()
    };
    trimmed.to_ascii_lowercase()
}

fn lexical_paths_match_case_insensitive(a: &Path, b: &Path) -> bool {
    normalize_lexical_win_path(a) == normalize_lexical_win_path(b)
}

fn paths_match_case_insensitive(a: &Path, b: &Path) -> bool {
    if lexical_paths_match_case_insensitive(a, b) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn is_protected_non_reparse_target(
    path: &Path,
    meta: &HandleMeta,
    protected: &Path,
) -> bool {
    if paths_match_case_insensitive(path, protected) {
        return true;
    }
    if let Ok(prot_meta) = inspect_no_follow_handle(protected) {
        if meta.same_file_id(&prot_meta) {
            return true;
        }
    }
    false
}

pub fn safe_remove_dir_tree(root: &Path) -> io::Result<()> {
    let protected = default_codex_dir();
    safe_remove_dir_tree_guarded(root, protected.as_deref())
}

pub fn safe_remove_dir_tree_guarded(
    root: &Path,
    protected_root: Option<&Path>,
) -> io::Result<()> {
    if let Some(protected) = protected_root {
        if lexical_paths_match_case_insensitive(root, protected) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Refusing to remove protected .codex directory",
            ));
        }
    }

    let guard = match open_no_follow_handle(root) {
        Ok(g) => g,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let meta = inspect_handle_meta(guard.0)?;

    if meta.is_reparse() {
        drop(guard);
        if meta.is_dir() {
            return remove_dir_win32_retry(root);
        }
        return remove_reparse_file_win_retry(root);
    }

    if let Some(protected) = protected_root {
        if is_protected_non_reparse_target(root, &meta, protected) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Refusing to remove protected .codex directory",
            ));
        }
    }

    if meta.is_dir() {
        let mut children = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            children.push(entry.path());
        }
        drop(guard);
        for child in children {
            safe_remove_dir_tree_guarded(&child, protected_root)?;
        }
        remove_dir_win32_retry(root)
    } else {
        drop(guard);
        remove_file_win_retry(root)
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

pub fn scan_dir_stats_no_follow(
    root: &Path,
    now: Option<SystemTime>,
) -> io::Result<DirScanStats> {
    let root_guard = open_no_follow_handle(root)?;
    let root_meta = inspect_handle_meta(root_guard.0)?;
    let mut latest_mtime = root_meta.modified;
    let mut size_bytes = 0u64;

    if !root_meta.is_reparse() && root_meta.is_dir() {
        let mut stack = vec![root.to_path_buf()];
        drop(root_guard);
        while let Some(dir) = stack.pop() {
            let dir_guard = match open_no_follow_handle(&dir) {
                Ok(g) => g,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let dir_meta = inspect_handle_meta(dir_guard.0)?;
            if dir_meta.is_reparse() || !dir_meta.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let meta = match inspect_no_follow_handle(&path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if meta.is_reparse() {
                    continue;
                }
                latest_mtime = max_time(latest_mtime, meta.modified);
                if meta.is_dir() {
                    stack.push(path);
                } else {
                    size_bytes = size_bytes.saturating_add(meta.size_bytes);
                }
            }
        }
    } else if !root_meta.is_reparse() {
        size_bytes = root_meta.size_bytes;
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

struct Descriptor(*mut std::ffi::c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn open_and_protect_private_handle(
    path: &Path,
    creation_disposition: u32,
    share_mode: u32,
) -> io::Result<HandleGuard> {
    if creation_disposition == OPEN_ALWAYS {
        match is_reparse_point(path) {
            Ok(false) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(true) => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "Invalid private file",
                ))
            }
        }
    }
    // OW is the object's owner; SYSTEM retains access for OS maintenance.
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = Descriptor(ptr::null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | WRITE_DAC,
            share_mode,
            &attributes,
            creation_disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = HandleGuard(handle);
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    if unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileAttributeTagInfo,
            &mut tag as *mut _ as *mut _,
            std::mem::size_of_val(&tag) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Invalid private file",
        ));
    }
    let (mut present, mut defaulted, mut dacl) = (0, 0, ptr::null_mut());
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
        == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    let result = unsafe {
        SetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(handle)
}

pub fn prepare_private_file(path: &Path) -> io::Result<()> {
    open_and_protect_private_handle(
        path,
        OPEN_ALWAYS,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
    .map(|_| ())
}

/// Atomically creates a brand-new private-ACL regular file (`CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`)
/// and returns its already-open `File` handle so callers write without a reopen TOCTOU gap.
pub fn create_private_new_file(path: &Path) -> io::Result<File> {
    let handle = open_and_protect_private_handle(path, CREATE_NEW, 0)?;
    Ok(unsafe { File::from_raw_handle(handle.into_raw() as RawHandle) })
}

/// Atomically writes secret bytes via a private-ACL temp file created once with
/// `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` (`create_private_new_file`), eliminating
/// reopen TOCTOU while guarding both parent and destination against reparse points.
pub fn atomic_write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("Target path has no parent directory")?;
    match fs::symlink_metadata(parent) {
        Ok(parent_meta) => {
            if !parent_meta.file_type().is_dir()
                || (parent_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                anyhow::bail!("Refusing private write under non-directory or reparse-point parent");
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            let parent_meta = fs::symlink_metadata(parent)?;
            if !parent_meta.file_type().is_dir()
                || (parent_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                anyhow::bail!("Refusing private write under non-directory or reparse-point parent");
            }
        }
        Err(err) => return Err(err.into()),
    }

    match fs::symlink_metadata(path) {
        Ok(dest_meta) => {
            if !dest_meta.file_type().is_file()
                || (dest_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                anyhow::bail!("Refusing to overwrite non-file or reparse-point destination");
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp_path = parent.join(format!("{file_name}.{}.tmp", Uuid::new_v4()));

    let write_result = (|| -> Result<()> {
        let mut file = create_private_new_file(&tmp_path)
            .context("Failed to create private-ACL temporary file")?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        atomic_move_file(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{SetFileTime, FILE_WRITE_ATTRIBUTES};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aisw-junc-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn set_path_mtime(path: &Path, mtime: SystemTime) {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE, "open failed for {path:?}");
        let unix_ns = mtime
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ticks = (unix_ns / 100) + 116_444_736_000_000_000u128;
        let ft = FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: ((ticks >> 32) & 0xFFFF_FFFF) as u32,
        };
        let ok = unsafe { SetFileTime(handle, ptr::null(), ptr::null(), &ft) };
        unsafe { CloseHandle(handle) };
        assert_ne!(ok, 0, "SetFileTime failed for {path:?}");
    }

    #[test]
    fn junction_deletion_never_deletes_target_files_and_protects_default_codex() {
        let root = temp_dir("safe-remove");
        let target = root.join("user_codex_sessions");
        fs::create_dir_all(&target).unwrap();
        let sentinel = target.join("keep.txt");
        fs::write(&sentinel, b"do not delete me").unwrap();

        let profile = root.join("orphan_profile");
        fs::create_dir_all(profile.join("nested")).unwrap();
        fs::write(profile.join("nested").join("temp.dat"), b"1234").unwrap();
        let junction_path = profile.join("sessions");

        create_directory_junction(&junction_path, &target).unwrap();
        assert!(is_reparse_point(&junction_path).unwrap());
        assert!(!is_reparse_point(&target).unwrap());
        assert!(junction_path.join("keep.txt").exists());

        let direct_junction = profile.join("rules");
        create_directory_junction(&direct_junction, &target).unwrap();
        assert!(is_reparse_point(&direct_junction).unwrap());
        remove_reparse_point(&direct_junction).unwrap();
        assert!(fs::symlink_metadata(&direct_junction).is_err());
        assert!(sentinel.exists());

        safe_remove_dir_tree(&profile).unwrap();
        assert!(fs::symlink_metadata(&profile).is_err());
        assert!(sentinel.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"do not delete me");

        let err = safe_remove_dir_tree_guarded(&target, Some(&target)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(sentinel.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_dir_stats_no_follow_ignores_junction_and_checks_root_mtime() {
        let root = temp_dir("scan");
        let target = root.join("target_sessions");
        fs::create_dir_all(&target).unwrap();
        let fresh_target_file = target.join("recent.jsonl");
        fs::write(&fresh_target_file, b"recent activity").unwrap();

        let orphan = root.join("cdx_orphan");
        fs::create_dir_all(&orphan).unwrap();
        let old_file = orphan.join("auth.json");
        fs::write(&old_file, b"12345").unwrap();
        let junction = orphan.join("sessions");
        create_directory_junction(&junction, &target).unwrap();

        let now = SystemTime::now();
        let old_time = now - Duration::from_secs(30 * 60);
        set_path_mtime(&fresh_target_file, now);
        set_path_mtime(&old_file, old_time);
        set_path_mtime(&orphan, old_time);

        let stats = scan_dir_stats_no_follow(&orphan, Some(now)).unwrap();
        assert_eq!(stats.size_bytes, 5);
        assert!(!stats.in_use);

        set_path_mtime(&orphan, now);
        let touched = scan_dir_stats_no_follow(&orphan, Some(now)).unwrap();
        assert!(touched.in_use);

        let _ = safe_remove_dir_tree(&orphan);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn safe_remove_deletes_readonly_files_and_unlinks_junction_targeting_protected_dir() {
        let root = temp_dir("readonly-and-protected-junction");
        let protected = root.join("protected_codex");
        fs::create_dir_all(&protected).unwrap();
        let sentinel = protected.join("auth.json");
        fs::write(&sentinel, b"protected-auth").unwrap();

        let direct_junction = root.join("junction_to_protected");
        create_directory_junction(&direct_junction, &protected).unwrap();
        assert!(is_reparse_point(&direct_junction).unwrap());
        safe_remove_dir_tree_guarded(&direct_junction, Some(&protected)).unwrap();
        assert!(fs::symlink_metadata(&direct_junction).is_err());
        assert!(sentinel.exists());

        let tree = root.join("profile_with_readonly");
        let nested_dir = tree.join("sub");
        fs::create_dir_all(&nested_dir).unwrap();
        let ro_file = nested_dir.join("locked_config.toml");
        fs::write(&ro_file, b"readonly-data").unwrap();
        let ro_wide = to_wide_null(&ro_file);
        assert_ne!(
            unsafe { SetFileAttributesW(ro_wide.as_ptr(), FILE_ATTRIBUTE_READONLY) },
            0
        );
        let nested_junc = tree.join("sessions");
        create_directory_junction(&nested_junc, &protected).unwrap();

        safe_remove_dir_tree_guarded(&tree, Some(&protected)).unwrap();
        assert!(fs::symlink_metadata(&tree).is_err());
        assert!(sentinel.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"protected-auth");

        let lexical_variant = protected.join("..").join("protected_codex");
        let err = safe_remove_dir_tree_guarded(&lexical_variant, Some(&protected)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(sentinel.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
