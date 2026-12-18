use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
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
    CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_ALWAYS, WRITE_DAC,
};

struct Descriptor(*mut std::ffi::c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

struct FileHandle(HANDLE);
impl FileHandle {
    fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}
impl Drop for FileHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn open_and_protect_private_handle(
    path: &Path,
    creation_disposition: u32,
    share_mode: u32,
) -> io::Result<FileHandle> {
    if creation_disposition == OPEN_ALWAYS {
        match crate::win_junction::is_reparse_point(path) {
            Ok(false) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(true) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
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
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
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
    let handle = FileHandle(handle);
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
            io::ErrorKind::PermissionDenied,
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

/// Keep journals private before SQLite can put telemetry in them.
pub(crate) fn prepare_private_file(path: &Path) -> io::Result<()> {
    open_and_protect_private_handle(
        path,
        OPEN_ALWAYS,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
    .map(|_| ())
}

/// Atomically creates a brand-new private-ACL regular file (`CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`)
/// and returns its already-open `File` handle so callers write without a reopen TOCTOU gap.
pub(crate) fn create_private_new_file(path: &Path) -> io::Result<std::fs::File> {
    let handle = open_and_protect_private_handle(path, CREATE_NEW, 0)?;
    Ok(unsafe { std::fs::File::from_raw_handle(handle.into_raw() as RawHandle) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
    };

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

        // Verify create_private_new_file enforces CREATE_NEW and writes via the single protected handle.
        use std::io::Write;
        let new_path = root.join("private-new.tmp");
        let mut f = create_private_new_file(&new_path).unwrap();
        f.write_all(b"secret-payload").unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert_eq!(std::fs::read(&new_path).unwrap(), b"secret-payload");
        let second_err = create_private_new_file(&new_path).unwrap_err();
        assert_eq!(second_err.kind(), io::ErrorKind::AlreadyExists);

        std::fs::remove_dir_all(root).unwrap();
    }
}
