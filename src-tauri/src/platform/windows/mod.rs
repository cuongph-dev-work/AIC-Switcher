pub mod cli;
pub mod filesystem;
pub mod process;
pub mod startup;
pub mod system;
pub mod vault;

use crate::platform::types::{CliUpdateCapabilities, PlatformCapabilities};
use anyhow::{Context, Result};
use directories::ProjectDirs;
use std::path::{Path, PathBuf};

pub fn app_data_dir() -> Result<PathBuf> {
    let dirs = ProjectDirs::from("dev", "hoangphan", "AI Account Switcher")
        .context("Could not determine OS app data directory")?;
    Ok(dirs.data_local_dir().to_path_buf())
}

pub fn capabilities(_codex_binary_path: Option<&Path>) -> PlatformCapabilities {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    PlatformCapabilities {
        os: "windows".to_string(),
        arch: arch.to_string(),
        supports_codex: true,
        supports_agy_login: true,
        supports_agy_switch: true,
        supports_launch_at_login: true,
        supports_notifications: true,
        supports_cli_update: CliUpdateCapabilities {
            codex: true,
            agy: true,
        },
        uses_native_window_controls: false,
    }
}
