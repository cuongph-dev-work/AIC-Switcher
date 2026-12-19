#[cfg(not(target_os = "macos"))]
use crate::models::{MSG17_CREDENTIAL_STORE, MSG35_EXTRA_KEY_STORE};
use crate::models::{ErrorCode, ErrorPayload, ToolId, DEFAULT_KEY_PREFIX};
use crate::redact::redact_and_truncate;
use rand::distributions::{Alphanumeric, DistString};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Output;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, SystemTime};

pub const ANTIGRAVITY_CRED_TARGET: &str = "gemini:antigravity-unified";
pub const KEYCHAIN_SERVICE: &str = "dev.hoangphan.ai-account-switcher";
pub const KEYCHAIN_PROXY_KEY_ACCOUNT: &str = "proxy-api-key";
pub const KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT: &str = "proxy-extra-keys";
pub const ORPHAN_IN_USE_WINDOW: Duration = Duration::from_secs(15 * 60);

pub const CLI_FAST_TIMEOUT: Duration = Duration::from_secs(5);
pub const CLI_SLOW_TIMEOUT: Duration = Duration::from_secs(15);
pub const CLI_UPDATE_TIMEOUT: Duration = Duration::from_secs(180);
pub const MAX_CLI_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

pub const MSG_MACOS_KEYCHAIN_ERR: &str =
    "Không thể đọc/ghi Apple Keychain cho Proxy API Key. Vui lòng kiểm tra trạng thái mở khóa Keychain và quyền truy cập của ứng dụng.";
pub const MSG_MACOS_EXTRA_KEYS_ERR: &str =
    "Không thể đọc kho khóa phụ trong Apple Keychain. Key chính vẫn hoạt động; hãy kiểm tra trạng thái mở khóa Keychain, xóa mục key thiếu trong hộp thoại Keys nếu có, hoặc khởi động lại ứng dụng.";

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CliUpdateCapabilities {
    pub codex: bool,
    pub agy: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlatformCapabilities {
    pub os: String,
    pub arch: String,
    pub supports_codex: bool,
    pub supports_agy_login: bool,
    pub supports_agy_switch: bool,
    pub supports_launch_at_login: bool,
    pub supports_notifications: bool,
    pub supports_cli_update: CliUpdateCapabilities,
    pub uses_native_window_controls: bool,
}

impl Default for PlatformCapabilities {
    fn default() -> Self {
        crate::platform::capabilities(None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodexInstallSource {
    Npm,
    Homebrew,
    Volta,
    Manual,
    Unknown,
}

pub fn manual_update_hint(tool_id: ToolId, source: CodexInstallSource) -> Option<String> {
    match tool_id {
        ToolId::Codex => match source {
            CodexInstallSource::Npm => None,
            CodexInstallSource::Homebrew => {
                Some("Codex được cài qua Homebrew. Chạy `brew upgrade codex` trong Terminal để cập nhật.".to_string())
            }
            CodexInstallSource::Volta => {
                Some("Codex được cài qua Volta. Chạy `volta install @openai/codex@latest` trong Terminal để cập nhật.".to_string())
            }
            CodexInstallSource::Manual | CodexInstallSource::Unknown => {
                Some("Không xác minh được nguồn cài npm của Codex trên macOS. Vui lòng cập nhật thủ công bằng trình quản lý gói bạn đã dùng.".to_string())
            }
        },
        ToolId::Antigravity => {
            #[cfg(target_os = "macos")]
            {
                Some("Vui lòng cập nhật Antigravity CLI (agy) thủ công theo tài liệu cài đặt chính thức.".to_string())
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityManualStatus {
    pub installed: bool,
    pub version: Option<String>,
    pub logged_in: bool,
    pub email: Option<String>,
    pub message: Option<String>,
}

impl fmt::Debug for AntigravityManualStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AntigravityManualStatus")
            .field("installed", &self.installed)
            .field("version", &self.version)
            .field("logged_in", &self.logged_in)
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("message", &self.message)
            .finish()
    }
}

#[derive(Clone, Copy)]
pub struct PlatformSample {
    pub uptime_ms: u64,
    pub active_ms: u64,
    pub online: Option<bool>,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFileLockError {
    MissingDir,
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodexAction {
    Version,
    Login,
    AppServerStdio,
}

impl CodexAction {
    pub fn args(self) -> &'static [&'static str] {
        match self {
            CodexAction::Version => &["--version"],
            CodexAction::Login => &["login"],
            CodexAction::AppServerStdio => &["app-server", "--stdio"],
        }
    }

    pub fn is_background(self) -> bool {
        !matches!(self, CodexAction::Login)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgyAction {
    Version,
    Login,
    LoginStatus,
    Logout,
    UsageJson,
    Update,
}

impl AgyAction {
    pub fn args(self) -> &'static [&'static str] {
        match self {
            AgyAction::Version => &["--version"],
            AgyAction::Login => &["login"],
            AgyAction::LoginStatus => &["login", "--status"],
            AgyAction::Logout => &["logout"],
            AgyAction::UsageJson => &["usage", "--json"],
            AgyAction::Update => &["update"],
        }
    }

    pub fn is_background(self) -> bool {
        !matches!(self, AgyAction::Login)
    }
}

pub fn has_unsafe_cli_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '&' | '|' | ';' | '>' | '<' | '^' | '%' | '!' | '"' | '\'' | '`'
            )
    })
}

pub fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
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
    out
}

pub fn read_pipe_bounded(mut pipe: impl Read, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let avail = max_bytes - buf.len();
                    let take = n.min(avail);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    buf
}

pub fn extract_cli_failure_detail(output: &Output, fallback: &str) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .or_else(|| stdout.lines().rev().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or(fallback);
    redact_and_truncate(line, 240)
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyKeyLoaded {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
}

impl ProxyKeyLoaded {
    pub fn into_secret(mut self) -> String {
        std::mem::take(&mut self.secret)
    }
}

impl Drop for ProxyKeyLoaded {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
    }
}

impl fmt::Debug for ProxyKeyLoaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyKeyLoaded")
            .field("secret", &"[REDACTED]")
            .field("key_prefix", &self.key_prefix)
            .field("key_last4", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RotatedProxyKey {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
    pub previous_cipher_bytes: Option<Vec<u8>>,
}

impl RotatedProxyKey {
    pub fn into_secret(mut self) -> String {
        std::mem::take(&mut self.secret)
    }
}

impl Drop for RotatedProxyKey {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
        if let Some(ref mut prev) = self.previous_cipher_bytes {
            zeroize_vec(prev);
        }
    }
}

impl fmt::Debug for RotatedProxyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatedProxyKey")
            .field("secret", &"[REDACTED]")
            .field("key_prefix", &self.key_prefix)
            .field("key_last4", &self.key_last4)
            .field(
                "previous_cipher_bytes",
                &self
                    .previous_cipher_bytes
                    .as_ref()
                    .map(|b| format!("<{} bytes>", b.len())),
            )
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WinCredentialRecord {
    pub cred_type: u32,
    pub target_name: String,
    #[serde(default)]
    pub user_name: Option<String>,
    pub persist: u32,
    pub credential_blob: Vec<u8>,
}

impl WinCredentialRecord {
    pub fn into_secret(mut self) -> Vec<u8> {
        std::mem::take(&mut self.credential_blob)
    }
}

impl Drop for WinCredentialRecord {
    fn drop(&mut self) {
        zeroize_vec(&mut self.credential_blob);
    }
}

impl fmt::Debug for WinCredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinCredentialRecord")
            .field("cred_type", &self.cred_type)
            .field("target_name", &self.target_name)
            .field("user_name", &self.user_name)
            .field("persist", &self.persist)
            .field("credential_blob", &"[REDACTED]")
            .finish()
    }
}

pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_vec(buf: &mut Vec<u8>) {
    zeroize_bytes(buf.as_mut_slice());
    buf.clear();
}

pub fn zeroize_string(s: &mut String) {
    // SAFETY: Writing NUL (0x00) bytes across the full byte slice leaves valid UTF-8.
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

pub fn credential_store_error_message() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        MSG_MACOS_KEYCHAIN_ERR
    }
    #[cfg(not(target_os = "macos"))]
    {
        MSG17_CREDENTIAL_STORE
    }
}

pub fn extra_keys_warning_message() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        MSG_MACOS_EXTRA_KEYS_ERR
    }
    #[cfg(not(target_os = "macos"))]
    {
        MSG35_EXTRA_KEY_STORE
    }
}

pub fn cred_err() -> ErrorPayload {
    ErrorPayload::new(ErrorCode::ErrCredentialStore, credential_store_error_message())
}

pub fn generate_proxy_secret() -> String {
    let mut random_suffix = Alphanumeric.sample_string(&mut OsRng, 32);
    let secret = format!("{DEFAULT_KEY_PREFIX}{random_suffix}");
    zeroize_string(&mut random_suffix);
    secret
}

pub fn extract_key_last4(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let start = chars.len().saturating_sub(4);
    chars[start..].iter().collect()
}

pub fn is_valid_proxy_secret(secret: &str) -> bool {
    secret.starts_with(DEFAULT_KEY_PREFIX)
        && secret.len() >= DEFAULT_KEY_PREFIX.len() + 4
        && !secret
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::AntigravityManualStatus;

    #[test]
    fn antigravity_manual_status_debug_redacts_email() {
        let status = AntigravityManualStatus {
            installed: true,
            version: Some("1.5.30".to_string()),
            logged_in: true,
            email: Some("sensitive.user@example.com".to_string()),
            message: None,
        };
        let debug_text = format!("{status:?}");
        assert!(debug_text.contains("[REDACTED]"));
        assert!(!debug_text.contains("sensitive.user@example.com"));
    }
}
