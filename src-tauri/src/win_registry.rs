use crate::models::{ErrorCode, ErrorPayload};
use std::io;
use std::path::Path;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const STARTUP_VALUE_NAME: &str = "AISwitcher";

pub fn set_launch_on_startup(enabled: bool) -> Result<(), ErrorPayload> {
    let exe = std::env::current_exe().map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrInvalidState,
            format!("Could not determine current executable path: {e}"),
        )
    })?;
    set_launch_on_startup_at(RUN_SUBKEY, STARTUP_VALUE_NAME, &exe, enabled)
}

pub fn is_launch_on_startup_enabled() -> Result<bool, ErrorPayload> {
    is_launch_on_startup_enabled_at(RUN_SUBKEY, STARTUP_VALUE_NAME)
}

pub fn set_launch_on_startup_at(
    subkey_path: &str,
    value_name: &str,
    exe_path: &Path,
    enabled: bool,
) -> Result<(), ErrorPayload> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if enabled {
        let validated = validate_startup_exe_path(exe_path)?;
        let (key, _) = hkcu.create_subkey(subkey_path).map_err(|e| {
            ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Failed to open HKCU startup registry key: {e}"),
            )
        })?;
        let command = format!("\"{validated}\" --minimized");
        key.set_value(value_name, &command).map_err(|e| {
            ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Failed to write HKCU startup registry value: {e}"),
            )
        })?;
        return Ok(());
    }

    match hkcu.open_subkey_with_flags(subkey_path, KEY_SET_VALUE) {
        Ok(key) => match key.delete_value(value_name) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Failed to remove HKCU startup registry value: {e}"),
            )),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ErrorPayload::new(
            ErrorCode::ErrInvalidState,
            format!("Failed to open HKCU startup registry key: {e}"),
        )),
    }
}

fn validate_startup_exe_path(exe_path: &Path) -> Result<String, ErrorPayload> {
    let err = || ErrorPayload::new(ErrorCode::ErrValidation, "Invalid startup executable path");
    let raw = exe_path.to_str().ok_or_else(err)?;
    if raw.is_empty() || raw.trim().is_empty() || raw != raw.trim() {
        return Err(err());
    }
    if raw.chars().any(char::is_control) || raw.contains('"') {
        return Err(err());
    }
    // Trailing backslash before the closing quote would escape the quote in CreateProcess parsing.
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Err(err());
    }
    if raw.starts_with(r"\\")
        || raw.starts_with("//")
        || raw.starts_with('\\')
        || raw.starts_with('/')
    {
        return Err(err());
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(err());
    }
    Ok(raw.to_string())
}

pub fn is_launch_on_startup_enabled_at(
    subkey_path: &str,
    value_name: &str,
) -> Result<bool, ErrorPayload> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = match hkcu.open_subkey_with_flags(subkey_path, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Failed to read HKCU startup registry key: {e}"),
            ))
        }
    };
    match key.get_value::<String, _>(value_name) {
        Ok(val) => Ok(!val.trim().is_empty()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ErrorPayload::new(
            ErrorCode::ErrInvalidState,
            format!("Failed to read HKCU startup registry value: {e}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TestSubkeyGuard {
        subkey: String,
    }

    impl Drop for TestSubkeyGuard {
        fn drop(&mut self) {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let _ = hkcu.delete_subkey_all(&self.subkey);
            let _ = hkcu.delete_subkey(r"Software\AI Account Switcher Test");
        }
    }

    #[test]
    fn registry_startup_writes_quoted_minimized_command_and_deletes_idempotently() {
        let test_subkey = format!(r"Software\AI Account Switcher Test\{}", Uuid::new_v4());
        let _guard = TestSubkeyGuard {
            subkey: test_subkey.clone(),
        };
        let fake_exe = PathBuf::from(r"C:\Program Files\AI Switcher\ai-switcher.exe");

        assert!(!is_launch_on_startup_enabled_at(&test_subkey, STARTUP_VALUE_NAME).unwrap());

        set_launch_on_startup_at(&test_subkey, STARTUP_VALUE_NAME, &fake_exe, true).unwrap();
        assert!(is_launch_on_startup_enabled_at(&test_subkey, STARTUP_VALUE_NAME).unwrap());

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu.open_subkey_with_flags(&test_subkey, KEY_READ).unwrap();
        let val: String = key.get_value(STARTUP_VALUE_NAME).unwrap();
        assert_eq!(
            val,
            r#""C:\Program Files\AI Switcher\ai-switcher.exe" --minimized"#
        );

        set_launch_on_startup_at(&test_subkey, STARTUP_VALUE_NAME, &fake_exe, false).unwrap();
        assert!(!is_launch_on_startup_enabled_at(&test_subkey, STARTUP_VALUE_NAME).unwrap());
        // Disabling again when already absent must succeed.
        set_launch_on_startup_at(&test_subkey, STARTUP_VALUE_NAME, &fake_exe, false).unwrap();
    }

    #[test]
    fn registry_startup_rejects_unsafe_exe_paths_with_err_validation() {
        let test_subkey = format!(r"Software\AI Account Switcher Test\{}", Uuid::new_v4());
        let _guard = TestSubkeyGuard {
            subkey: test_subkey.clone(),
        };

        for bad_path in [
            "",
            "   ",
            "C:\\app\\ai.exe\n--evil",
            "C:\\app\\ai.exe\0",
            r#"C:\app\ai"switcher.exe"#,
            r"C:\app\dir\",
            r"C:/app/dir/",
            "ai-switcher.exe",
            r"sub\ai-switcher.exe",
            "C:ai-switcher.exe",
            r"\Windows\ai-switcher.exe",
            r"\\server\share\ai-switcher.exe",
            "//server/share/ai-switcher.exe",
            r"\\?\C:\Program Files\ai-switcher.exe",
            r"\\?\UNC\server\share\ai-switcher.exe",
        ] {
            let err = set_launch_on_startup_at(
                &test_subkey,
                STARTUP_VALUE_NAME,
                Path::new(bad_path),
                true,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ErrValidation,
                "expected ErrValidation for {bad_path:?}"
            );
        }

        assert!(!is_launch_on_startup_enabled_at(&test_subkey, STARTUP_VALUE_NAME).unwrap());
    }
}
