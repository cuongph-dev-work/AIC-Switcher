pub mod cli;
pub mod filesystem;
pub mod process;
pub mod startup;
pub mod system;
pub mod vault;

use crate::platform::types::{CliUpdateCapabilities, CodexInstallSource, PlatformCapabilities};
use anyhow::{Context, Result};
use directories::BaseDirs;
use std::path::{Path, PathBuf};

pub fn app_data_dir() -> Result<PathBuf> {
    let base = BaseDirs::new().context("Could not determine macOS user home directory")?;
    Ok(base
        .data_local_dir()
        .join("dev.hoangphan.ai-account-switcher"))
}

pub fn capabilities(codex_binary_path: Option<&Path>) -> PlatformCapabilities {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let codex_updatable = matches!(
        cli::detect_codex_install_source(codex_binary_path),
        CodexInstallSource::Npm
    );
    PlatformCapabilities {
        os: "macos".to_string(),
        arch: arch.to_string(),
        supports_codex: true,
        supports_agy_login: true,
        supports_agy_switch: false,
        supports_launch_at_login: true,
        supports_notifications: true,
        supports_cli_update: CliUpdateCapabilities {
            codex: codex_updatable,
            agy: false,
        },
        uses_native_window_controls: true,
    }
}
