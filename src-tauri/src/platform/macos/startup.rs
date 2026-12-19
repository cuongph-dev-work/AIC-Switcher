use crate::app_state::StartupRegistryBackend;
use crate::models::{ErrorCode, ErrorPayload};
use tauri::AppHandle;
use tauri_plugin_autostart::ManagerExt;

/// Desktop runtime LaunchAgent adapter backed by `tauri-plugin-autostart`.
pub struct TauriAutostartBackend {
    app: AppHandle,
}

impl TauriAutostartBackend {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl StartupRegistryBackend for TauriAutostartBackend {
    fn set_launch_on_startup(&self, enabled: bool) -> Result<(), ErrorPayload> {
        let manager = self.app.autolaunch();
        let res = if enabled {
            manager.enable()
        } else {
            manager.disable()
        };
        res.map_err(|e| {
            ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Không thể cập nhật LaunchAgent tự khởi động trên macOS: {e}"),
            )
        })
    }
}

pub fn set_launch_on_startup(_enabled: bool) -> Result<(), ErrorPayload> {
    // Live LaunchAgent toggle uses `TauriAutostartBackend` when running under Tauri.
    Err(ErrorPayload::new(
        ErrorCode::ErrInvalidState,
        "LaunchAgent backend requires Tauri desktop runtime.",
    ))
}
