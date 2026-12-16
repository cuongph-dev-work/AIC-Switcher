use std::fs;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::time::{Duration, SystemTime};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, FILETIME,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    RemoveDirectoryW, SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::IO::DeviceIoControl;

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const ORPHAN_IN_USE_WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirScanStats {
    pub size_bytes: u64,
    pub latest_mtime: Option<SystemTime>,
    pub in_use: bool,
}

pub fn format_size_label(size_bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    if size_bytes == 0 {
        "0 B".to_string()
    } else if (size_bytes as f64) < KB {
        format!("{size_bytes} B")
    } else if (size_bytes as f64) < MB {
        format!("{:.1} KB", size_bytes as f64 / KB)
    } else if (size_bytes as f64) < GB {
        format!("{:.1} MB", size_bytes as f64 / MB)
    } else {
        format!("{:.1} GB", size_bytes as f64 / GB)
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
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
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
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
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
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
                io::ErrorKind::InvalidInput,
                "Expected regular file, found directory",
            ));
        }

        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e)
                if !cleared_readonly
                    && e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) =>
            {
                // Re-verify non-reparse regular file on handle before clearing FILE_ATTRIBUTE_READONLY.
                let latest = match inspect_no_follow_handle(path) {
                    Ok(m) => m,
                    Err(ne) if ne.kind() == io::ErrorKind::NotFound => return Ok(()),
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
            io::ErrorKind::NotFound,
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
            io::ErrorKind::InvalidInput,
            "NTFS junction target cannot be a UNC path",
        ));
    }

    let subst_name = format!(r"\??\{clean_target}");
    let print_name = clean_target;
    let subst_bytes = encode_utf16_le_bytes(&subst_name);
    let print_bytes = encode_utf16_le_bytes(print_name);

    let subst_len = u16::try_from(subst_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Target path too long"))?;
    let print_len = u16::try_from(print_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Target path too long"))?;
    let path_buf_len = subst_bytes.len() + 2 + print_bytes.len() + 2;
    let reparse_data_len = u16::try_from(8 + path_buf_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Reparse buffer too large"))?;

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
            io::ErrorKind::InvalidInput,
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
                io::ErrorKind::PermissionDenied,
                "Refusing to remove protected .codex directory",
            ));
        }
    }

    let guard = match open_no_follow_handle(root) {
        Ok(g) => g,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let meta = inspect_handle_meta(guard.0)?;

    // Check reparse point status BEFORE canonicalize / protected target comparison so a junction
    // pointing to the protected directory is unlinked safely without touching the target.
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
                io::ErrorKind::PermissionDenied,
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
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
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
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if meta.is_reparse() {
                    // Never follow NTFS junctions or symlinks when scanning orphan dirs.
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
        // Windows FILETIME epoch: 1601-01-01, 100ns ticks; Unix epoch offset = 11644473600s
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

        // Direct remove_reparse_point must detach the junction while leaving target files intact.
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

        // Protected default root must never be deleted.
        let err = safe_remove_dir_tree_guarded(&target, Some(&target)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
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
        // Make target file very fresh (< 15m) while orphan file and orphan root are old (> 15m).
        set_path_mtime(&fresh_target_file, now);
        set_path_mtime(&old_file, old_time);
        set_path_mtime(&orphan, old_time);

        let stats = scan_dir_stats_no_follow(&orphan, Some(now)).unwrap();
        assert_eq!(stats.size_bytes, 5);
        assert!(
            !stats.in_use,
            "must not follow junction into fresh target directory"
        );

        // Touching the orphan root itself marks it in_use == true.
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

        // Direct junction targeting the protected directory must unlink cleanly without touching target.
        let direct_junction = root.join("junction_to_protected");
        create_directory_junction(&direct_junction, &protected).unwrap();
        assert!(is_reparse_point(&direct_junction).unwrap());
        safe_remove_dir_tree_guarded(&direct_junction, Some(&protected)).unwrap();
        assert!(fs::symlink_metadata(&direct_junction).is_err());
        assert!(sentinel.exists());

        // Tree containing read-only files and nested junction targeting protected dir must remove cleanly.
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

        // Protected directory itself (even via lexical '..' variant) must still be refused.
        let lexical_variant = protected.join("..").join("protected_codex");
        let err = safe_remove_dir_tree_guarded(&lexical_variant, Some(&protected)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(sentinel.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
