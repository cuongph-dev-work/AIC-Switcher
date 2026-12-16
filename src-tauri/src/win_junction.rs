use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, SystemTime};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_SHARING_VIOLATION, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, RemoveDirectoryW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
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

fn remove_file_win_retry(path: &Path) -> io::Result<()> {
    for attempt in 0..=3 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    if let Ok(meta) = fs::symlink_metadata(path) {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            // Windows requires clearing FILE_ATTRIBUTE_READONLY before deleting a file.
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(path, perms);
                        }
                    }
                }
                if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 3 {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                return Err(e);
            }
        }
    }
    unreachable!()
}

pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    let wide = to_wide_null(path);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    Ok((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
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

    let mut reparse_buf = Vec::with_capacity(8 + reparse_data_len as usize);
    reparse_buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    reparse_buf.extend_from_slice(&reparse_data_len.to_le_bytes());
    reparse_buf.extend_from_slice(&0u16.to_le_bytes());
    reparse_buf.extend_from_slice(&0u16.to_le_bytes());
    reparse_buf.extend_from_slice(&subst_len.to_le_bytes());
    reparse_buf.extend_from_slice(&(subst_len + 2).to_le_bytes());
    reparse_buf.extend_from_slice(&print_len.to_le_bytes());
    reparse_buf.extend_from_slice(&subst_bytes);
    reparse_buf.extend_from_slice(&[0u8, 0u8]);
    reparse_buf.extend_from_slice(&print_bytes);
    reparse_buf.extend_from_slice(&[0u8, 0u8]);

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
                    reparse_buf.as_ptr() as _,
                    reparse_buf.len() as u32,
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

fn paths_match_case_insensitive(a: &Path, b: &Path) -> bool {
    if a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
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
        if paths_match_case_insensitive(root, protected) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing to remove protected .codex directory",
            ));
        }
    }

    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    let is_reparse =
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || meta.file_type().is_symlink();
    if is_reparse {
        if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 || meta.is_dir() {
            return remove_dir_win32_retry(root);
        }
        return remove_file_win_retry(root);
    }

    if meta.is_dir() {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            safe_remove_dir_tree_guarded(&entry.path(), protected_root)?;
        }
        remove_dir_win32_retry(root)
    } else {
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
    let root_meta = fs::symlink_metadata(root)?;
    let mut latest_mtime = root_meta.modified().ok();
    let mut size_bytes = 0u64;

    let root_is_reparse = (root_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || root_meta.file_type().is_symlink();
    if !root_is_reparse && root_meta.is_dir() {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || meta.file_type().is_symlink()
                {
                    // Never follow NTFS junctions or symlinks when scanning orphan dirs.
                    continue;
                }
                latest_mtime = max_time(latest_mtime, meta.modified().ok());
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() {
                    size_bytes = size_bytes.saturating_add(meta.len());
                }
            }
        }
    } else if !root_is_reparse && root_meta.is_file() {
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
}
