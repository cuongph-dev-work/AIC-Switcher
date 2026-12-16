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
        let (key, _) = hkcu.create_subkey(subkey_path).map_err(|e| {
            ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Failed to open HKCU startup registry key: {e}"),
            )
        })?;
        let command = format!("\"{}\" --minimized", exe_path.display());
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

    #[test]
    fn registry_startup_writes_quoted_minimized_command_and_deletes_idempotently() {
        let test_subkey = format!(r"Software\AI Account Switcher Test\{}", Uuid::new_v4());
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

        let _ = hkcu.delete_subkey_all(&test_subkey);
        let _ = hkcu.delete_subkey(r"Software\AI Account Switcher Test");
    }
}
