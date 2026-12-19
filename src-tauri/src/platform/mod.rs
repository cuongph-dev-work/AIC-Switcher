pub mod proxy_vault;
pub mod types;
pub use types::*;

#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::{app_data_dir, capabilities, cli, filesystem, process, startup, system, vault};

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub use macos::{app_data_dir, capabilities, cli, filesystem, process, startup, system, vault};
