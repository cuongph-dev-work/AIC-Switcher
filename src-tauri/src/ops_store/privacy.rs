use std::io;
use std::path::Path;

/// Keep journals private before SQLite can put telemetry in them.
pub(super) fn prepare_private_file(path: &Path) -> io::Result<()> {
    crate::platform::filesystem::prepare_private_file(path)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    struct Descriptor(*mut std::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    #[test]
    fn ops_store_private_database_and_sidecar_acls() {
        let root = std::env::temp_dir().join(format!("aisw-ops-acl-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        for name in ["ops.db", "ops.db-wal", "ops.db-shm", "ops.backup"] {
            let path = root.join(name);
            prepare_private_file(&path).unwrap();
            prepare_private_file(&path).unwrap();
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut descriptor = Descriptor(ptr::null_mut());
            assert_eq!(
                unsafe {
                    GetNamedSecurityInfoW(
                        wide.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut descriptor.0,
                    )
                },
                0
            );
            let mut output = ptr::null_mut();
            let mut length = 0;
            assert_ne!(
                unsafe {
                    ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        descriptor.0,
                        SDDL_REVISION_1,
                        DACL_SECURITY_INFORMATION,
                        &mut output,
                        &mut length,
                    )
                },
                0
            );
            let output_guard = Descriptor(output as *mut _);
            let sddl = String::from_utf16(unsafe {
                std::slice::from_raw_parts(output, (length - 1) as usize)
            })
            .unwrap();
            let sddl = sddl.trim_end_matches('\0');
            let (flags, aces) = sddl.split_once('(').unwrap();
            assert!(flags.starts_with("D:") && flags.contains('P'));
            assert_eq!(aces, "A;;FA;;;OW)(A;;FA;;;SY)");
            drop(output_guard);
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn ops_store_private_database_and_sidecars_enforce_0600_and_reject_symlinks() {
        let root = std::env::temp_dir().join(format!("aisw-ops-perm-{}", uuid::Uuid::new_v4()));
        crate::platform::filesystem::ensure_private_dir(&root).unwrap();
        for name in ["ops.db", "ops.db-wal", "ops.db-shm", "ops.backup"] {
            let path = root.join(name);
            prepare_private_file(&path).unwrap();
            prepare_private_file(&path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let target = root.join("outside.txt");
        std::fs::write(&target, b"keep").unwrap();
        let sym = root.join("ops.db-wal");
        std::fs::remove_file(&sym).unwrap();
        symlink(&target, &sym).unwrap();
        let err = prepare_private_file(&sym).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        std::fs::remove_dir_all(root).unwrap();
    }
}
