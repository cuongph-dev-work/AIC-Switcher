use crate::platform::PlatformCapabilities;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;

pub mod ops;
pub use ops::*;

pub const DEFAULT_PROXY_BIND_HOST: &str = "127.0.0.1";
pub const DEFAULT_PROXY_PORT: u16 = 8783;
pub const MIN_PROXY_PORT: u16 = 1024;
pub const MAX_PROXY_PORT: u16 = 65535;
pub const BYTES_PER_MIB: u64 = 1_048_576;
pub const DEFAULT_MAX_BODY_BYTES: u64 = 67_108_864;
pub const MIN_MAX_BODY_BYTES: u64 = 2_097_152;
pub const MAX_MAX_BODY_BYTES: u64 = 268_435_456;
pub const MIN_MAX_BODY_MB: u32 = 2;
pub const MAX_MAX_BODY_MB: u32 = 256;
pub const DEFAULT_FAILOVER_PCT: u8 = 5;
pub const DEFAULT_WEEKLY_THRESHOLD: u8 = 20;
pub const DEFAULT_KEY_PREFIX: &str = "aisw_";
pub const MAX_API_USAGE_ROWS: usize = 500;
pub const AUTO_PRIME_LOG_ROTATE_BYTES: u64 = 65_536;

pub const MSG01_INVALID_NAME: &str =
    "Tên tài khoản phải từ 1 đến 64 ký tự và không được để trống.";
pub const MSG02_INVALID_WEEKLY_THRESHOLD: &str =
    "Ngưỡng khóa tuần phải nằm trong khoảng 1% đến 99% quota còn lại.";
pub const MSG03_INVALID_FAILOVER_PCT: &str =
    "Ngưỡng failover chỉ hỗ trợ 10%, 5% hoặc 0% quota còn lại.";
pub const MSG14_INVALID_PORT: &str = "Cổng Proxy phải là số nguyên từ 1024 đến 65535.";
pub const MSG15_INVALID_CLI_PATH: &str =
    "Đường dẫn tệp thực thi không hợp lệ hoặc không tồn tại trên máy.";
pub const MSG17_CREDENTIAL_STORE: &str =
    "Không thể đọc/ghi Windows Credential Manager hoặc giải mã DPAPI. Vui lòng kiểm tra quyền phiên Windows.";
pub const MSG20_NOT_FOUND: &str = "Không tìm thấy dữ liệu hoặc tài khoản yêu cầu.";
pub const MSG22_CORRUPT_STATE: &str =
    "Tệp cấu hình cũ bị hỏng đã được sao lưu dự phòng và đặt lại về mặc định an toàn.";
pub const MSG29_INVALID_MAX_BODY_MB: &str =
    "Giới hạn kích thước request body phải là số nguyên từ 2 MB đến 256 MB.";
pub const MSG30_CLI_UPDATE_BUSY: &str =
    "Đang có tác vụ cập nhật CLI khác cho công cụ này, vui lòng đợi hoàn tất.";

fn default_true() -> bool {
    true
}

fn default_schema_version() -> u32 {
    1
}

fn default_bind_host() -> String {
    DEFAULT_PROXY_BIND_HOST.to_string()
}

fn default_proxy_port() -> u16 {
    DEFAULT_PROXY_PORT
}

fn default_max_body_bytes() -> u64 {
    DEFAULT_MAX_BODY_BYTES
}

fn default_failover_pct() -> u8 {
    DEFAULT_FAILOVER_PCT
}

fn default_key_prefix() -> String {
    DEFAULT_KEY_PREFIX.to_string()
}

fn default_weekly_threshold() -> u8 {
    DEFAULT_WEEKLY_THRESHOLD
}

fn default_account_state_idle() -> AccountState {
    AccountState::Idle
}

fn default_runtime_state_available() -> PoolMemberRuntimeState {
    PoolMemberRuntimeState::Available
}

fn default_cli_source_default() -> CliSetupSource {
    CliSetupSource::Default
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ToolId {
    Codex,
    Antigravity,
}

impl ToolId {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolId::Codex => "codex",
            ToolId::Antigravity => "antigravity",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AccountState {
    #[default]
    Idle,
    Active,
    Exhausted,
    #[serde(rename = "needs-login")]
    NeedsLogin,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PoolMemberRuntimeState {
    #[default]
    Available,
    Exhausted,
    CoolingDown,
    Errored,
    Excluded,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ProxyServerState {
    #[default]
    Stopped,
    Running,
    Errored,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CliSetupSource {
    #[default]
    Default,
    Path,
    Manual,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AntigravityBucketGroupId {
    Gemini,
    ClaudeGpt,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailoverReason {
    QuotaThreshold,
    #[serde(rename = "rate_limit_429")]
    RateLimit429,
    #[serde(rename = "upstream_5xx")]
    Upstream5xx,
    #[serde(rename = "auth_401")]
    Auth401,
    WeeklyLock,
    NetworkError,
    QueueReordered,
    PoolDisabled,
    AccountRemoved,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ErrValidation,
    ErrUnauthorized,
    ErrNotFound,
    ErrConflict,
    ErrInvalidState,
    ErrCliMissing,
    ErrCredentialStore,
    ErrUpstream,
    ErrRateLimited,
    ErrPayloadTooLarge,
    ErrUnsupportedMediaType,
    #[serde(rename = "UNSUPPORTED_PLATFORM")]
    UnsupportedPlatform,
}

impl ErrorCode {
    pub fn http_status(&self) -> u16 {
        match self {
            ErrorCode::ErrValidation => 400,
            ErrorCode::ErrUnauthorized => 401,
            ErrorCode::ErrNotFound => 404,
            ErrorCode::ErrConflict | ErrorCode::ErrInvalidState => 409,
            ErrorCode::ErrCliMissing | ErrorCode::ErrCredentialStore => 500,
            ErrorCode::ErrUpstream => 502,
            ErrorCode::ErrRateLimited => 429,
            ErrorCode::ErrPayloadTooLarge => 413,
            ErrorCode::ErrUnsupportedMediaType => 415,
            ErrorCode::UnsupportedPlatform => 501,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PrimeNowKind {
    Success,
    Info,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum LoginStatus {
    Success,
    Cancelled,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppTab {
    Codex,
    Antigravity,
    Settings,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartCodexLoginMode {
    NewProfile,
    Relogin,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartAgyLoginMode {
    AddNew,
    Reauth,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WindowControlAction {
    Minimize,
    MaximizeToggle,
    Close,
    OpenMain,
    HideTray,
    HideToTray,
    QuitApp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "camelCase")]
pub enum BinaryPathPatch {
    Keep,
    Auto,
    Manual { path: String },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaWindow {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub remaining_pct: Option<f64>,
    #[serde(default)]
    pub reset_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityBucketGroup {
    pub group: AntigravityBucketGroupId,
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub five_hour: QuotaWindow,
    #[serde(default)]
    pub weekly: QuotaWindow,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaInfo {
    #[serde(default)]
    pub five_hour: QuotaWindow,
    #[serde(default)]
    pub weekly: QuotaWindow,
    #[serde(default)]
    pub antigravity_buckets: Option<Vec<AntigravityBucketGroup>>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub reset_credits_available: Option<u32>,
    #[serde(default)]
    pub prime_available: Option<bool>,
    #[serde(default)]
    pub rate_limited_until: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WeeklyLock {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_weekly_threshold")]
    pub remaining_threshold: u8,
    #[serde(default)]
    pub locked: bool,
}

impl Default for WeeklyLock {
    fn default() -> Self {
        Self {
            enabled: false,
            remaining_threshold: DEFAULT_WEEKLY_THRESHOLD,
            locked: false,
        }
    }
}

/// Codex account persisted inside `state.json`.
/// Ephemeral runtime fields (`runtimeState`, `cooldownUntil`) are intentionally absent here.
#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StoredCodexAccount {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub order: u32,
    #[serde(default = "default_account_state_idle")]
    pub state: AccountState,
    #[serde(default = "default_true")]
    pub pool_enabled: bool,
    #[serde(default)]
    pub weekly_lock: Option<WeeklyLock>,
    #[serde(default)]
    pub quota: Option<QuotaInfo>,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

impl fmt::Debug for StoredCodexAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCodexAccount")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("plan", &self.plan)
            .field("is_default", &self.is_default)
            .field("order", &self.order)
            .field("state", &self.state)
            .field("pool_enabled", &self.pool_enabled)
            .field("weekly_lock", &self.weekly_lock)
            .field("quota", &self.quota)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CodexAccount {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub order: u32,
    #[serde(default = "default_account_state_idle")]
    pub state: AccountState,
    #[serde(default = "default_runtime_state_available")]
    pub runtime_state: PoolMemberRuntimeState,
    #[serde(default)]
    pub cooldown_until: Option<String>,
    #[serde(default = "default_true")]
    pub pool_enabled: bool,
    #[serde(default)]
    pub weekly_lock: Option<WeeklyLock>,
    #[serde(default)]
    pub quota: Option<QuotaInfo>,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

impl fmt::Debug for CodexAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexAccount")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("plan", &self.plan)
            .field("is_default", &self.is_default)
            .field("order", &self.order)
            .field("state", &self.state)
            .field("runtime_state", &self.runtime_state)
            .field("cooldown_until", &self.cooldown_until)
            .field("pool_enabled", &self.pool_enabled)
            .field("weekly_lock", &self.weekly_lock)
            .field("quota", &self.quota)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

impl CodexAccount {
    pub fn from_stored(
        stored: &StoredCodexAccount,
        proxy_running: bool,
        serving_id: Option<&str>,
        cooldown_until: Option<DateTime<Utc>>,
        errored_until: Option<DateTime<Utc>>,
        failover_remaining_pct: u8,
        now: DateTime<Utc>,
    ) -> Self {
        let state = derive_snapshot_codex_state(&stored.state, proxy_running, serving_id, &stored.id);
        let runtime_state = derive_codex_runtime_state(
            stored,
            failover_remaining_pct,
            cooldown_until,
            errored_until,
            now,
        );
        let cooldown_until_str = if runtime_state == PoolMemberRuntimeState::CoolingDown {
            cooldown_until.map(|dt| dt.to_rfc3339())
        } else {
            None
        };
        Self {
            id: stored.id.clone(),
            name: stored.name.clone(),
            email: stored.email.clone(),
            plan: stored.plan.clone(),
            is_default: stored.is_default,
            order: stored.order,
            state,
            runtime_state,
            cooldown_until: cooldown_until_str,
            pool_enabled: stored.pool_enabled,
            weekly_lock: stored.weekly_lock.clone(),
            quota: stored.quota.clone(),
            last_used_at: stored.last_used_at.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityAccount {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub initials: String,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default = "default_account_state_idle")]
    pub state: AccountState,
    #[serde(default)]
    pub quota: Option<QuotaInfo>,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConfig {
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: u64,
    #[serde(default = "default_failover_pct")]
    pub failover_remaining_pct: u8,
    #[serde(default = "default_key_prefix")]
    pub key_prefix: String,
    #[serde(default)]
    pub key_last4: String,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_host: default_bind_host(),
            port: DEFAULT_PROXY_PORT,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            failover_remaining_pct: DEFAULT_FAILOVER_PCT,
            key_prefix: default_key_prefix(),
            key_last4: String::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStatus {
    #[serde(default)]
    pub state: ProxyServerState,
    pub base_url: String,
    #[serde(default)]
    pub serving_account_id: Option<String>,
    #[serde(default)]
    pub serving_account_name: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl Default for ProxyStatus {
    fn default() -> Self {
        Self {
            state: ProxyServerState::Stopped,
            base_url: format!("http://{DEFAULT_PROXY_BIND_HOST}:{DEFAULT_PROXY_PORT}/v1"),
            serving_account_id: None,
            serving_account_name: None,
            error: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_true")]
    pub auto_start_proxy: bool,
    #[serde(default = "default_true")]
    pub auto_refresh_codex_oauth: bool,
    #[serde(default)]
    pub launch_on_startup: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_start_proxy: true,
            auto_refresh_codex_oauth: true,
            launch_on_startup: false,
            minimize_to_tray_on_close: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CliSetupInfo {
    pub tool_id: ToolId,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub default_config_dir: Option<String>,
    #[serde(default)]
    pub detected: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default = "default_cli_source_default")]
    pub source: CliSetupSource,
    #[serde(default)]
    pub latest_version: Option<String>,
    #[serde(default)]
    pub update_available: bool,
    #[serde(default)]
    pub version_checked_at: Option<String>,
}

impl CliSetupInfo {
    pub fn empty(tool_id: ToolId) -> Self {
        Self {
            tool_id,
            binary_path: None,
            default_config_dir: None,
            detected: false,
            version: None,
            source: CliSetupSource::Default,
            latest_version: None,
            update_available: false,
            version_checked_at: None,
        }
    }
}

fn default_codex_cli_setup() -> CliSetupInfo {
    CliSetupInfo::empty(ToolId::Codex)
}

fn default_agy_cli_setup() -> CliSetupInfo {
    CliSetupInfo::empty(ToolId::Antigravity)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolSetupsSnapshot {
    #[serde(default = "default_codex_cli_setup")]
    pub codex: CliSetupInfo,
    #[serde(default = "default_agy_cli_setup")]
    pub antigravity: CliSetupInfo,
}

impl Default for ToolSetupsSnapshot {
    fn default() -> Self {
        Self {
            codex: default_codex_cli_setup(),
            antigravity: default_agy_cli_setup(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OrphanAccountDir {
    pub tool_id: ToolId,
    pub id: String,
    pub path: String,
    pub size_bytes: u64,
    pub size_label: String,
    pub in_use: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OrphanSummary {
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub total_size_bytes: u64,
    #[serde(default = "default_zero_size_label")]
    pub total_size_label: String,
}

fn default_zero_size_label() -> String {
    "0 B".to_string()
}

impl Default for OrphanSummary {
    fn default() -> Self {
        Self {
            count: 0,
            total_size_bytes: 0,
            total_size_label: default_zero_size_label(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelRegistryEntry {
    #[serde(default = "default_codex_tool_id")]
    pub tool_id: ToolId,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

fn default_codex_tool_id() -> ToolId {
    ToolId::Codex
}

impl Default for ModelRegistryEntry {
    fn default() -> Self {
        Self {
            tool_id: ToolId::Codex,
            models: Vec::new(),
            updated_at: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppSnapshot {
    pub codex_accounts: Vec<CodexAccount>,
    pub antigravity_accounts: Vec<AntigravityAccount>,
    pub active_antigravity_account_id: Option<String>,
    pub enabled_pool_count: usize,
    pub total_codex_count: usize,
    pub proxy_config: ProxyConfig,
    pub proxy_status: ProxyStatus,
    pub settings: AppSettings,
    pub tool_setups: ToolSetupsSnapshot,
    pub orphan_summary: OrphanSummary,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub platform_capabilities: PlatformCapabilities,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FailoverEvent {
    pub from_account_id: String,
    pub from_account_name: String,
    pub to_account_id: Option<String>,
    pub to_account_name: Option<String>,
    pub reason: FailoverReason,
    pub timestamp: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrimeNowDoneEvent {
    pub account_id: String,
    pub account_name: String,
    pub kind: PrimeNowKind,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoginDoneEvent {
    pub pending_id: String,
    pub tool_id: ToolId,
    pub status: LoginStatus,
    pub account_id: Option<String>,
    pub previous_account_id: Option<String>,
    pub error_code: Option<ErrorCode>,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NavigateTabEvent {
    pub tab: AppTab,
    pub focus_account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

impl ErrorPayload {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_seconds: None,
        }
    }

    pub fn with_retry_after(
        code: ErrorCode,
        message: impl Into<String>,
        retry_after_seconds: u64,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_seconds: Some(retry_after_seconds),
        }
    }

    pub fn to_openai_error_json(&self) -> Value {
        serde_json::json!({
            "error": {
                "message": self.message,
                "type": self.code,
                "code": self.code,
            }
        })
    }
}

impl fmt::Display for ErrorPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ErrorPayload {}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiUsageTokens {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiUsageRow {
    pub account_id: String,
    pub model: String,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub tokens: ApiUsageTokens,
    #[serde(default)]
    pub last_used_at: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiUsageReport {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub total_requests: u64,
    #[serde(default)]
    pub total: ApiUsageTokens,
    #[serde(default)]
    pub rows: Vec<ApiUsageRow>,
}

impl Default for ApiUsageReport {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at: String::new(),
            total_requests: 0,
            total: ApiUsageTokens::default(),
            rows: Vec::new(),
        }
    }
}

pub type WhamUsagePassthroughJson = Map<String, Value>;
pub type WhamAccountsCheckPassthroughJson = Map<String, Value>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyHealthResponse {
    pub ok: bool,
    pub state: ProxyServerState,
    pub serving_account_id: Option<String>,
    pub enabled_pool_count: usize,
    pub failover_remaining_pct: u8,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ModelObject {
    pub id: String,
    pub object: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owned_by: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenAiModelsListResponse {
    pub object: String,
    pub data: Vec<ModelObject>,
}

// ---------------------------------------------------------------------------
// CMD-01..CMD-26 Request & Response DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EmptyRequest {}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EmptyResponse {}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RefreshAllRequest {
    #[serde(default)]
    pub tool_id: Option<ToolId>,
    #[serde(default)]
    pub force: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RefreshAccountRequest {
    pub tool_id: ToolId,
    pub account_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportDefaultCodexRequest {
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StartCodexLoginRequest {
    pub mode: StartCodexLoginMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoginStartedResponse {
    pub pending_id: String,
    pub previous_account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CancelLoginRequest {
    pub pending_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReorderCodexRequest {
    pub ordered_account_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SetPoolEnabledRequest {
    pub account_id: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SetWeeklyLockRequest {
    pub account_id: String,
    pub enabled: bool,
    pub remaining_threshold: u8,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrimeNowRequest {
    pub account_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrimeNowAcceptedResponse {
    pub kind: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RenameAccountRequest {
    pub tool_id: ToolId,
    pub account_id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountRequest {
    pub tool_id: ToolId,
    pub account_id: String,
    pub delete_profile_data: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SetFailoverRequest {
    pub failover_remaining_pct: u8,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevealProxyKeyResponse {
    pub secret: String,
}

impl fmt::Debug for RevealProxyKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealProxyKeyResponse")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RotateProxyKeyResponse {
    pub secret: String,
    pub snapshot: AppSnapshot,
}

impl fmt::Debug for RotateProxyKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateProxyKeyResponse")
            .field("secret", &"[REDACTED]")
            .field("snapshot", &self.snapshot)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SwapAntigravityRequest {
    pub account_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SwapAntigravityResponse {
    pub snapshot: AppSnapshot,
    pub handoff_reminder: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StartAgyLoginRequest {
    pub mode: StartAgyLoginMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_binary_patch: Option<BinaryPathPatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_binary_patch: Option<BinaryPathPatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_max_body_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_start_proxy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_refresh_codex_oauth: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_on_startup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimize_to_tray_on_close: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OrphanScanResponse {
    pub items: Vec<OrphanAccountDir>,
    pub summary: OrphanSummary,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeleteOrphanRequest {
    pub tool_id: ToolId,
    pub id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowControlRequest {
    pub action: WindowControlAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_tab: Option<AppTab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCliRequest {
    pub tool_id: ToolId,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCliResponse {
    pub snapshot: AppSnapshot,
    pub tool_id: ToolId,
    pub previous_version: Option<String>,
    pub current_version: Option<String>,
    pub updated: bool,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Shared Validators, Normalizers & Dynamic State Derivation
// ---------------------------------------------------------------------------

pub fn validate_account_id(id: &str) -> Result<&str, ErrorPayload> {
    if !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Ok(id)
    } else {
        Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Invalid accountId format",
        ))
    }
}

pub fn validate_account_name(name: &str) -> Result<String, ErrorPayload> {
    if name.chars().any(char::is_control) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG01_INVALID_NAME,
        ));
    }
    let trimmed = name.trim();
    let len = trimmed.chars().count();
    if !(1..=64).contains(&len) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG01_INVALID_NAME,
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_weekly_threshold(v: u8) -> Result<u8, ErrorPayload> {
    if (1..=99).contains(&v) {
        Ok(v)
    } else {
        Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG02_INVALID_WEEKLY_THRESHOLD,
        ))
    }
}

pub fn validate_failover_pct(v: u8) -> Result<u8, ErrorPayload> {
    if matches!(v, 10 | 5 | 0) {
        Ok(v)
    } else {
        Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG03_INVALID_FAILOVER_PCT,
        ))
    }
}

pub fn validate_proxy_port(port: u16) -> Result<u16, ErrorPayload> {
    if (MIN_PROXY_PORT..=MAX_PROXY_PORT).contains(&port) {
        Ok(port)
    } else {
        Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG14_INVALID_PORT,
        ))
    }
}

pub fn validate_max_body_mb(mb: u32) -> Result<u64, ErrorPayload> {
    if (MIN_MAX_BODY_MB..=MAX_MAX_BODY_MB).contains(&mb) {
        Ok(u64::from(mb) * BYTES_PER_MIB)
    } else {
        Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG29_INVALID_MAX_BODY_MB,
        ))
    }
}

pub fn normalize_proxy_port(port: u16) -> u16 {
    if (MIN_PROXY_PORT..=MAX_PROXY_PORT).contains(&port) {
        port
    } else {
        DEFAULT_PROXY_PORT
    }
}

pub fn normalize_max_body_bytes(bytes: u64) -> u64 {
    if !(MIN_MAX_BODY_BYTES..=MAX_MAX_BODY_BYTES).contains(&bytes) {
        return DEFAULT_MAX_BODY_BYTES;
    }
    let rounded = ((bytes + (BYTES_PER_MIB / 2)) / BYTES_PER_MIB) * BYTES_PER_MIB;
    rounded.clamp(MIN_MAX_BODY_BYTES, MAX_MAX_BODY_BYTES)
}

pub fn normalize_failover_pct(pct: u8) -> u8 {
    if matches!(pct, 10 | 5 | 0) {
        pct
    } else {
        DEFAULT_FAILOVER_PCT
    }
}

pub fn normalize_optional_email(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    // Strict printable ASCII rejects Bidi overrides, zero-width Cf, control chars, whitespace, and non-ASCII homographs.
    if trimmed.is_empty()
        || trimmed.len() > 254
        || !trimmed.is_ascii()
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.contains('@')
        || domain.is_empty()
        || domain.len() > 253
    {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(trimmed)
}

pub fn compute_initials(name_or_email: &str) -> String {
    let trimmed = name_or_email.trim();
    let base = if trimmed.contains('@') && !trimmed.contains(' ') {
        trimmed.split('@').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let initials: String = base
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_uppercase)
        .take(2)
        .collect();
    if initials.is_empty() {
        "AG".to_string()
    } else {
        initials
    }
}

fn transliterate_to_ascii(c: char) -> Option<char> {
    if (' '..='~').contains(&c) {
        return Some(c);
    }
    let mapped = match c {
        'á' | 'à' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ấ' | 'ầ'
        | 'ẩ' | 'ẫ' | 'ậ' | 'ä' | 'å' => 'a',
        'Á' | 'À' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ắ' | 'Ằ' | 'Ẳ' | 'Ẵ' | 'Ặ' | 'Â' | 'Ấ' | 'Ầ'
        | 'Ẩ' | 'Ẫ' | 'Ậ' | 'Ä' | 'Å' => 'A',
        'đ' => 'd',
        'Đ' => 'D',
        'é' | 'è' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' | 'ë' => 'e',
        'É' | 'È' | 'Ẻ' | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ế' | 'Ề' | 'Ể' | 'Ễ' | 'Ệ' | 'Ë' => 'E',
        'í' | 'ì' | 'ỉ' | 'ĩ' | 'ị' | 'î' | 'ï' => 'i',
        'Í' | 'Ì' | 'Ỉ' | 'Ĩ' | 'Ị' | 'Î' | 'Ï' => 'I',
        'ó' | 'ò' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ớ' | 'ờ'
        | 'ở' | 'ỡ' | 'ợ' | 'ö' | 'ø' => 'o',
        'Ó' | 'Ò' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ố' | 'Ồ' | 'Ổ' | 'Ỗ' | 'Ộ' | 'Ơ' | 'Ớ' | 'Ờ'
        | 'Ở' | 'Ỡ' | 'Ợ' | 'Ö' | 'Ø' => 'O',
        'ú' | 'ù' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' | 'û' | 'ü' => 'u',
        'Ú' | 'Ù' | 'Ủ' | 'Ũ' | 'Ụ' | 'Ư' | 'Ứ' | 'Ừ' | 'Ử' | 'Ữ' | 'Ự' | 'Û' | 'Ü' => 'U',
        'ý' | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ' | 'ÿ' => 'y',
        'Ý' | 'Ỳ' | 'Ỷ' | 'Ỹ' | 'Ỵ' => 'Y',
        'ñ' => 'n',
        'Ñ' => 'N',
        'ç' => 'c',
        'Ç' => 'C',
        _ => return None,
    };
    Some(mapped)
}

pub fn sanitize_slot_name_header(name: &str) -> Option<String> {
    let mut ascii: String = name
        .chars()
        .filter(|c| !c.is_control())
        .filter_map(transliterate_to_ascii)
        .collect();
    let trimmed = ascii.trim();
    if trimmed.is_empty() {
        return None;
    }
    ascii = trimmed.chars().take(64).collect();
    let final_trimmed = ascii.trim();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed.to_string())
    }
}

pub fn derive_codex_runtime_state(
    account: &StoredCodexAccount,
    failover_remaining_pct: u8,
    cooldown_until: Option<DateTime<Utc>>,
    errored_until: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> PoolMemberRuntimeState {
    if !account.pool_enabled
        || account
            .weekly_lock
            .as_ref()
            .is_some_and(|w| w.enabled && w.locked)
        || account.state == AccountState::NeedsLogin
    {
        return PoolMemberRuntimeState::Excluded;
    }
    let quota = account.quota.as_ref();
    let five_hour_exhausted = quota
        .and_then(|q| q.five_hour.remaining_pct)
        .is_some_and(|pct| pct <= f64::from(failover_remaining_pct));
    let weekly_exhausted = quota
        .and_then(|q| q.weekly.remaining_pct)
        .is_some_and(|pct| pct <= 0.0);
    if five_hour_exhausted || weekly_exhausted {
        return PoolMemberRuntimeState::Exhausted;
    }
    if cooldown_until.is_some_and(|until| until > now) {
        return PoolMemberRuntimeState::CoolingDown;
    }
    if errored_until.is_some_and(|until| until > now) {
        return PoolMemberRuntimeState::Errored;
    }
    PoolMemberRuntimeState::Available
}

pub fn derive_snapshot_codex_state(
    persisted_state: &AccountState,
    proxy_running: bool,
    serving_id: Option<&str>,
    account_id: &str,
) -> AccountState {
    match persisted_state {
        AccountState::NeedsLogin => AccountState::NeedsLogin,
        AccountState::Exhausted => AccountState::Exhausted,
        AccountState::Idle | AccountState::Active => {
            if proxy_running && serving_id == Some(account_id) {
                AccountState::Active
            } else {
                AccountState::Idle
            }
        }
    }
}

pub fn derive_snapshot_agy_state(
    persisted_state: &AccountState,
    quota: Option<&QuotaInfo>,
    active_agy_id: Option<&str>,
    account_id: &str,
) -> AccountState {
    if *persisted_state == AccountState::NeedsLogin {
        return AccountState::NeedsLogin;
    }
    if active_agy_id == Some(account_id) {
        return AccountState::Active;
    }
    let quota_exhausted = quota.is_some_and(|q| {
        q.error.is_none()
            && (q.five_hour.remaining_pct.is_some_and(|p| p <= 0.0)
                || q.weekly.remaining_pct.is_some_and(|p| p <= 0.0))
    });
    if *persisted_state == AccountState::Exhausted || quota_exhausted {
        AccountState::Exhausted
    } else {
        AccountState::Idle
    }
}

pub fn compute_enabled_pool_count(accounts: &[CodexAccount]) -> usize {
    accounts
        .iter()
        .filter(|acc| {
            acc.pool_enabled
                && acc.state != AccountState::NeedsLogin
                && !acc.weekly_lock.as_ref().is_some_and(|w| w.enabled && w.locked)
        })
        .count()
}

pub fn compute_stored_enabled_pool_count(accounts: &[StoredCodexAccount]) -> usize {
    accounts
        .iter()
        .filter(|acc| {
            acc.pool_enabled
                && acc.state != AccountState::NeedsLogin
                && !acc.weekly_lock.as_ref().is_some_and(|w| w.enabled && w.locked)
        })
        .count()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PreIdent {
    Num(u64),
    Alpha(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<Vec<PreIdent>>,
    normalized: String,
}

fn is_valid_semver_ident(s: &str, allow_hyphen: bool) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || (allow_hyphen && b == b'-'))
}

fn parse_core_u64(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

fn parse_semver_token(token: &str) -> Option<ParsedSemver> {
    let stripped = token
        .trim()
        .strip_prefix('v')
        .or_else(|| token.trim().strip_prefix('V'))
        .unwrap_or(token.trim());
    if stripped.is_empty() || stripped.len() > 64 {
        return None;
    }

    let (without_build, build) = match stripped.split_once('+') {
        Some((before, b)) => (before, Some(b)),
        None => (stripped, None),
    };
    if let Some(b) = build {
        if b.is_empty() || !b.split('.').all(|seg| is_valid_semver_ident(seg, true)) {
            return None;
        }
    }

    let (core, pre_raw) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let mut core_parts = core.split('.');
    let major = parse_core_u64(core_parts.next()?)?;
    let minor = parse_core_u64(core_parts.next()?)?;
    let patch = parse_core_u64(core_parts.next()?)?;
    if core_parts.next().is_some() {
        return None;
    }

    let prerelease = if let Some(pre) = pre_raw {
        if pre.is_empty() {
            return None;
        }
        let mut idents = Vec::new();
        for seg in pre.split('.') {
            if !is_valid_semver_ident(seg, true) {
                return None;
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                if seg.len() > 1 && seg.starts_with('0') {
                    return None;
                }
                match seg.parse::<u64>() {
                    Ok(num) => idents.push(PreIdent::Num(num)),
                    Err(_) => idents.push(PreIdent::Alpha(seg.to_string())),
                }
            } else {
                idents.push(PreIdent::Alpha(seg.to_string()));
            }
        }
        Some(idents)
    } else {
        None
    };

    Some(ParsedSemver {
        major,
        minor,
        patch,
        prerelease,
        normalized: without_build.to_string(),
    })
}

fn cmp_semver(a: &ParsedSemver, b: &ParsedSemver) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch)) {
        Ordering::Equal => {}
        non_eq => return non_eq,
    }
    match (&a.prerelease, &b.prerelease) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            for (ia, ib) in pa.iter().zip(pb.iter()) {
                let ord = match (ia, ib) {
                    (PreIdent::Num(na), PreIdent::Num(nb)) => na.cmp(nb),
                    (PreIdent::Num(_), PreIdent::Alpha(_)) => Ordering::Less,
                    (PreIdent::Alpha(_), PreIdent::Num(_)) => Ordering::Greater,
                    (PreIdent::Alpha(sa), PreIdent::Alpha(sb)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            pa.len().cmp(&pb.len())
        }
    }
}

pub fn extract_semver_string(raw: &str) -> Option<String> {
    raw.split_whitespace()
        .find_map(|tok| parse_semver_token(tok).map(|p| p.normalized))
}

pub fn is_version_outdated(installed: Option<&str>, latest: Option<&str>) -> bool {
    let Some(inst) = installed.and_then(|s| s.split_whitespace().find_map(parse_semver_token)) else {
        return false;
    };
    let Some(lat) = latest.and_then(|s| s.split_whitespace().find_map(parse_semver_token)) else {
        return false;
    };
    cmp_semver(&inst, &lat) == std::cmp::Ordering::Less
}

pub trait AppEventSink: Send + Sync {
    fn notify_ops_alert(&self, _id: &str, _kind: AlertKind) {}
    fn emit_ops_changed(&self, _event: &OpsChanged) {}
    fn emit_snapshot_changed(&self, snapshot: &AppSnapshot);
    fn emit_auto_switched(&self, event: &FailoverEvent);
    fn emit_prime_now_done(&self, event: &PrimeNowDoneEvent);
    fn emit_codex_login_done(&self, event: &LoginDoneEvent);
    fn emit_agy_login_done(&self, event: &LoginDoneEvent);
    fn emit_navigate_tab(&self, event: &NavigateTabEvent);
    fn rebuild_tray(&self);
}

#[derive(Default)]
pub struct NoopEventSink;

impl AppEventSink for NoopEventSink {
    fn emit_snapshot_changed(&self, _snapshot: &AppSnapshot) {}
    fn emit_auto_switched(&self, _event: &FailoverEvent) {}
    fn emit_prime_now_done(&self, _event: &PrimeNowDoneEvent) {}
    fn emit_codex_login_done(&self, _event: &LoginDoneEvent) {}
    fn emit_agy_login_done(&self, _event: &LoginDoneEvent) {}
    fn emit_navigate_tab(&self, _event: &NavigateTabEvent) {}
    fn rebuild_tray(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn camel_case_roundtrip_and_enum_serialization() {
        assert_eq!(serde_json::to_string(&ToolId::Codex).unwrap(), "\"codex\"");
        assert_eq!(
            serde_json::to_string(&ToolId::Antigravity).unwrap(),
            "\"antigravity\""
        );
        assert_eq!(
            serde_json::to_string(&AccountState::NeedsLogin).unwrap(),
            "\"needs-login\""
        );
        assert_eq!(
            serde_json::to_string(&PoolMemberRuntimeState::CoolingDown).unwrap(),
            "\"coolingDown\""
        );
        assert_eq!(
            serde_json::to_string(&AntigravityBucketGroupId::ClaudeGpt).unwrap(),
            "\"claude_gpt\""
        );
        assert_eq!(
            serde_json::to_string(&FailoverReason::RateLimit429).unwrap(),
            "\"rate_limit_429\""
        );
        assert_eq!(
            serde_json::to_string(&FailoverReason::Upstream5xx).unwrap(),
            "\"upstream_5xx\""
        );
        assert_eq!(
            serde_json::to_string(&FailoverReason::Auth401).unwrap(),
            "\"auth_401\""
        );
        assert_eq!(
            serde_json::to_string(&ErrorCode::ErrPayloadTooLarge).unwrap(),
            "\"ERR_PAYLOAD_TOO_LARGE\""
        );
        assert_eq!(
            serde_json::to_string(&ErrorCode::UnsupportedPlatform).unwrap(),
            "\"UNSUPPORTED_PLATFORM\""
        );
        assert_eq!(
            serde_json::to_string(&WindowControlAction::HideToTray).unwrap(),
            "\"hide_to_tray\""
        );

        let patch = BinaryPathPatch::Manual {
            path: r"C:\Tools\codex.exe".to_string(),
        };
        let patch_json = serde_json::to_value(&patch).unwrap();
        assert_eq!(patch_json["action"], "manual");
        assert_eq!(patch_json["path"], r"C:\Tools\codex.exe");
        let parsed_patch: BinaryPathPatch = serde_json::from_value(patch_json).unwrap();
        assert_eq!(parsed_patch, patch);

        let err = ErrorPayload::with_retry_after(ErrorCode::ErrRateLimited, "rate limited", 42);
        let err_json = serde_json::to_value(&err).unwrap();
        assert_eq!(err_json["code"], "ERR_RATE_LIMITED");
        assert_eq!(err_json["retryAfterSeconds"], 42);
        let openai = err.to_openai_error_json();
        assert_eq!(openai["error"]["code"], "ERR_RATE_LIMITED");
        assert_eq!(openai["error"]["type"], "ERR_RATE_LIMITED");
        assert_eq!(openai["error"]["message"], "rate limited");
    }

    #[test]
    fn schema_resilience_default_on_missing_and_ignore_unknown() {
        let proxy: ProxyConfig =
            serde_json::from_str(r#"{"port": 9000, "extraFutureField": true}"#).unwrap();
        assert_eq!(proxy.bind_host, "127.0.0.1");
        assert_eq!(proxy.port, 9000);
        assert_eq!(proxy.max_body_bytes, 67_108_864);
        assert_eq!(proxy.failover_remaining_pct, 5);
        assert_eq!(proxy.key_prefix, "aisw_");

        let settings: AppSettings =
            serde_json::from_str(r#"{"launchOnStartup": true, "unknownFlag": 123}"#).unwrap();
        assert!(settings.auto_start_proxy);
        assert!(settings.auto_refresh_codex_oauth);
        assert!(settings.launch_on_startup);
        assert!(settings.minimize_to_tray_on_close);

        let report: ApiUsageReport =
            serde_json::from_str(r#"{"unknownMetric": "ignored"}"#).unwrap();
        assert_eq!(report.version, 1);
        assert_eq!(report.total_requests, 0);
        assert!(report.rows.is_empty());
    }

    #[test]
    fn validators_enforce_boundaries_and_reject_control_chars() {
        assert_eq!(validate_account_id("cdx_1a2b-3c").unwrap(), "cdx_1a2b-3c");
        assert!(validate_account_id("").is_err());
        assert!(validate_account_id("../etc").is_err());
        assert!(validate_account_id(&"a".repeat(65)).is_err());

        assert_eq!(validate_account_name("  Work Slot  ").unwrap(), "Work Slot");
        assert!(validate_account_name("   ").is_err());
        assert!(validate_account_name("bad\nname").is_err());
        assert!(validate_account_name("bad\rname").is_err());
        assert!(validate_account_name("bad\0name").is_err());
        assert!(validate_account_name(&"x".repeat(65)).is_err());

        assert_eq!(validate_weekly_threshold(1).unwrap(), 1);
        assert_eq!(validate_weekly_threshold(99).unwrap(), 99);
        assert!(validate_weekly_threshold(0).is_err());
        assert!(validate_weekly_threshold(100).is_err());

        assert_eq!(validate_failover_pct(10).unwrap(), 10);
        assert_eq!(validate_failover_pct(5).unwrap(), 5);
        assert_eq!(validate_failover_pct(0).unwrap(), 0);
        assert!(validate_failover_pct(15).is_err());

        assert_eq!(validate_proxy_port(1024).unwrap(), 1024);
        assert_eq!(validate_proxy_port(65535).unwrap(), 65535);
        assert!(validate_proxy_port(1023).is_err());

        assert_eq!(validate_max_body_mb(2).unwrap(), 2_097_152);
        assert_eq!(validate_max_body_mb(64).unwrap(), 67_108_864);
        assert_eq!(validate_max_body_mb(256).unwrap(), 268_435_456);
        assert!(validate_max_body_mb(1).is_err());
        assert!(validate_max_body_mb(257).is_err());
    }

    #[test]
    fn normalizers_and_header_sanitizers() {
        assert_eq!(normalize_proxy_port(80), 8783);
        assert_eq!(normalize_proxy_port(9999), 9999);

        assert_eq!(normalize_max_body_bytes(0), 67_108_864);
        assert_eq!(normalize_max_body_bytes(100), 67_108_864);
        assert_eq!(normalize_max_body_bytes(1024), 67_108_864);
        assert_eq!(normalize_max_body_bytes(2_097_151), 67_108_864);
        assert_eq!(normalize_max_body_bytes(2_097_152), 2_097_152);
        assert_eq!(normalize_max_body_bytes(10_000_000), 10_485_760);
        assert_eq!(normalize_max_body_bytes(268_435_456), 268_435_456);
        assert_eq!(normalize_max_body_bytes(268_435_457), 67_108_864);
        assert_eq!(normalize_max_body_bytes(500_000_000), 67_108_864);
        assert_eq!(normalize_max_body_bytes(67_108_864), 67_108_864);

        assert_eq!(normalize_failover_pct(25), 5);
        assert_eq!(normalize_failover_pct(10), 10);

        assert_eq!(compute_initials("alice.smith@example.com"), "AL");
        assert_eq!(compute_initials("a@example.com"), "A");
        assert_eq!(compute_initials("Work"), "WO");

        assert_eq!(
            sanitize_slot_name_header("Tài khoản\nChính\r\t🚀"),
            Some("Tai khoanChinh".to_string())
        );
        assert_eq!(sanitize_slot_name_header(&"A".repeat(80)).unwrap().len(), 64);
        assert_eq!(sanitize_slot_name_header("\r\n\t🚀"), None);
    }

    #[test]
    fn runtime_and_snapshot_state_derivation() {
        let now = Utc::now();
        let future = Some(now + Duration::seconds(60));
        let past = Some(now - Duration::seconds(1));

        let locked = WeeklyLock {
            enabled: true,
            remaining_threshold: 20,
            locked: true,
        };
        let low_quota = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5h".into(),
                remaining_pct: Some(5.0),
                reset_at: None,
            },
            weekly: QuotaWindow {
                label: "weekly".into(),
                remaining_pct: Some(50.0),
                reset_at: None,
            },
            ..Default::default()
        };

        let make_stored = |state: AccountState,
                           pool_enabled: bool,
                           weekly_lock: Option<WeeklyLock>,
                           quota: Option<QuotaInfo>| StoredCodexAccount {
            id: "cdx_1".into(),
            name: "Slot 1".into(),
            email: Some("slot1@example.com".into()),
            plan: Some("plus".into()),
            is_default: false,
            order: 1,
            state,
            pool_enabled,
            weekly_lock,
            quota,
            last_used_at: None,
        };

        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(AccountState::NeedsLogin, true, None, None),
                5,
                future,
                future,
                now
            ),
            PoolMemberRuntimeState::Excluded
        );
        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(AccountState::Idle, false, None, None),
                5,
                None,
                None,
                now
            ),
            PoolMemberRuntimeState::Excluded
        );
        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(
                    AccountState::Idle,
                    true,
                    Some(locked.clone()),
                    Some(low_quota.clone())
                ),
                5,
                future,
                None,
                now
            ),
            PoolMemberRuntimeState::Excluded
        );
        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(AccountState::Idle, true, None, Some(low_quota.clone())),
                5,
                future,
                future,
                now
            ),
            PoolMemberRuntimeState::Exhausted
        );
        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(AccountState::Idle, true, None, None),
                5,
                future,
                future,
                now
            ),
            PoolMemberRuntimeState::CoolingDown
        );
        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(AccountState::Idle, true, None, None),
                5,
                past,
                future,
                now
            ),
            PoolMemberRuntimeState::Errored
        );
        assert_eq!(
            derive_codex_runtime_state(
                &make_stored(AccountState::Idle, true, None, None),
                5,
                past,
                past,
                now
            ),
            PoolMemberRuntimeState::Available
        );

        let cooling_account = CodexAccount::from_stored(
            &make_stored(AccountState::Idle, true, None, None),
            true,
            Some("cdx_1"),
            future,
            None,
            5,
            now,
        );
        assert_eq!(cooling_account.state, AccountState::Active);
        assert_eq!(
            cooling_account.runtime_state,
            PoolMemberRuntimeState::CoolingDown
        );
        assert!(cooling_account.cooldown_until.is_some());

        let snapshot = AppSnapshot {
            codex_accounts: vec![cooling_account],
            antigravity_accounts: vec![AntigravityAccount {
                id: "agy_12345678".into(),
                email: "dev@example.com".into(),
                name: "Dev".into(),
                initials: "DE".into(),
                plan: None,
                state: AccountState::Active,
                quota: None,
                last_used_at: None,
            }],
            active_antigravity_account_id: Some("agy_12345678".into()),
            enabled_pool_count: 1,
            total_codex_count: 1,
            proxy_config: ProxyConfig::default(),
            proxy_status: ProxyStatus::default(),
            settings: AppSettings::default(),
            tool_setups: ToolSetupsSnapshot::default(),
            orphan_summary: OrphanSummary::default(),
            warnings: vec![],
            platform_capabilities: PlatformCapabilities::default(),
        };
        let snap_json = serde_json::to_string(&snapshot).unwrap();
        let snap_roundtrip: AppSnapshot = serde_json::from_str(&snap_json).unwrap();
        assert_eq!(snap_roundtrip, snapshot);

        assert_eq!(
            derive_snapshot_codex_state(&AccountState::Idle, true, Some("cdx_1"), "cdx_1"),
            AccountState::Active
        );
        assert_eq!(
            derive_snapshot_codex_state(&AccountState::Active, false, None, "cdx_1"),
            AccountState::Idle
        );
        assert_eq!(
            derive_snapshot_codex_state(&AccountState::Exhausted, true, Some("cdx_1"), "cdx_1"),
            AccountState::Exhausted
        );
        assert_eq!(
            derive_snapshot_codex_state(&AccountState::NeedsLogin, true, Some("cdx_1"), "cdx_1"),
            AccountState::NeedsLogin
        );

        assert_eq!(
            derive_snapshot_agy_state(&AccountState::Idle, Some(&low_quota), Some("agy_1"), "agy_1"),
            AccountState::Active
        );
        assert_eq!(
            derive_snapshot_agy_state(
                &AccountState::NeedsLogin,
                Some(&low_quota),
                Some("agy_1"),
                "agy_1"
            ),
            AccountState::NeedsLogin
        );

        let snap_accounts = vec![
            CodexAccount {
                id: "1".into(),
                name: "A".into(),
                email: None,
                plan: None,
                is_default: true,
                order: 1,
                state: AccountState::Active,
                runtime_state: PoolMemberRuntimeState::Available,
                cooldown_until: None,
                pool_enabled: true,
                weekly_lock: None,
                quota: None,
                last_used_at: None,
            },
            CodexAccount {
                id: "2".into(),
                name: "B".into(),
                email: None,
                plan: None,
                is_default: false,
                order: 2,
                state: AccountState::Idle,
                runtime_state: PoolMemberRuntimeState::Excluded,
                cooldown_until: None,
                pool_enabled: true,
                weekly_lock: Some(locked),
                quota: None,
                last_used_at: None,
            },
            CodexAccount {
                id: "3".into(),
                name: "C".into(),
                email: None,
                plan: None,
                is_default: false,
                order: 3,
                state: AccountState::NeedsLogin,
                runtime_state: PoolMemberRuntimeState::Excluded,
                cooldown_until: None,
                pool_enabled: true,
                weekly_lock: None,
                quota: None,
                last_used_at: None,
            },
        ];
        assert_eq!(compute_enabled_pool_count(&snap_accounts), 1);
    }

    #[test]
    fn antigravity_account_defaults_missing_name_and_proxy_key_responses_redact_debug() {
        let agy: AntigravityAccount = serde_json::from_str(
            r#"{"id":"agy_deadbeef","email":"alice@example.com","extraField":123}"#,
        )
        .unwrap();
        assert_eq!(agy.name, "");
        assert_eq!(agy.initials, "");
        assert_eq!(agy.state, AccountState::Idle);

        let secret = "aisw_SuperSecretValueForTesting12345".to_string();
        let reveal = RevealProxyKeyResponse {
            secret: secret.clone(),
        };
        let reveal_dbg = format!("{reveal:?}");
        assert!(reveal_dbg.contains("[REDACTED]"));
        assert!(!reveal_dbg.contains(&secret));

        let rotate = RotateProxyKeyResponse {
            secret: secret.clone(),
            snapshot: AppSnapshot {
                codex_accounts: vec![],
                antigravity_accounts: vec![],
                active_antigravity_account_id: None,
                enabled_pool_count: 0,
                total_codex_count: 0,
                proxy_config: ProxyConfig::default(),
                proxy_status: ProxyStatus::default(),
                settings: AppSettings::default(),
                tool_setups: ToolSetupsSnapshot::default(),
                orphan_summary: OrphanSummary::default(),
                warnings: vec![],
                platform_capabilities: Default::default(),
            },
        };
        let rotate_dbg = format!("{rotate:?}");
        assert!(rotate_dbg.contains("[REDACTED]"));
        assert!(!rotate_dbg.contains(&secret));
    }

    #[test]
    fn derive_snapshot_agy_state_covers_non_active_exhausted_error_and_idle_branches() {
        let five_hour_zero = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5h".into(),
                remaining_pct: Some(0.0),
                reset_at: None,
            },
            weekly: QuotaWindow {
                label: "weekly".into(),
                remaining_pct: Some(80.0),
                reset_at: None,
            },
            ..Default::default()
        };
        let weekly_zero = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5h".into(),
                remaining_pct: Some(50.0),
                reset_at: None,
            },
            weekly: QuotaWindow {
                label: "weekly".into(),
                remaining_pct: Some(0.0),
                reset_at: None,
            },
            ..Default::default()
        };
        let zero_with_error = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5h".into(),
                remaining_pct: Some(0.0),
                reset_at: None,
            },
            error: Some("temporary read error".into()),
            ..Default::default()
        };
        let healthy = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5h".into(),
                remaining_pct: Some(65.0),
                reset_at: None,
            },
            weekly: QuotaWindow {
                label: "weekly".into(),
                remaining_pct: Some(90.0),
                reset_at: None,
            },
            ..Default::default()
        };

        // Non-active with 0% five-hour or weekly quota becomes Exhausted.
        assert_eq!(
            derive_snapshot_agy_state(
                &AccountState::Idle,
                Some(&five_hour_zero),
                Some("agy_other"),
                "agy_1"
            ),
            AccountState::Exhausted
        );
        assert_eq!(
            derive_snapshot_agy_state(&AccountState::Idle, Some(&weekly_zero), None, "agy_1"),
            AccountState::Exhausted
        );

        // Error preserves prior Exhausted or Idle persisted state rather than flipping on stale error data.
        assert_eq!(
            derive_snapshot_agy_state(
                &AccountState::Exhausted,
                Some(&zero_with_error),
                Some("agy_other"),
                "agy_1"
            ),
            AccountState::Exhausted
        );
        assert_eq!(
            derive_snapshot_agy_state(
                &AccountState::Idle,
                Some(&zero_with_error),
                Some("agy_other"),
                "agy_1"
            ),
            AccountState::Idle
        );

        // Non-active with healthy quota (or stale persisted Active after switching away) recovers to Idle.
        assert_eq!(
            derive_snapshot_agy_state(
                &AccountState::Idle,
                Some(&healthy),
                Some("agy_other"),
                "agy_1"
            ),
            AccountState::Idle
        );
        assert_eq!(
            derive_snapshot_agy_state(
                &AccountState::Active,
                Some(&healthy),
                Some("agy_other"),
                "agy_1"
            ),
            AccountState::Idle
        );
    }

    #[test]
    fn semver_extraction_and_outdated_comparison_follow_semver_precedence() {
        assert_eq!(
            extract_semver_string("codex-cli 0.175.0"),
            Some("0.175.0".to_string())
        );
        assert_eq!(
            extract_semver_string("  v0.178.0-alpha.1+build.7  "),
            Some("0.178.0-alpha.1".to_string())
        );
        assert_eq!(extract_semver_string("not-a-version"), None);
        assert_eq!(extract_semver_string("0.01.0"), None);
        assert_eq!(extract_semver_string("1.2.3-"), None);
        assert_eq!(extract_semver_string("1.2.3+"), None);

        assert!(is_version_outdated(Some("codex-cli 0.175.0"), Some("0.178.0")));
        assert!(!is_version_outdated(Some("codex-cli 0.178.0"), Some("0.178.0")));
        assert!(!is_version_outdated(Some("codex-cli 0.179.0"), Some("0.178.0")));
        assert!(is_version_outdated(
            Some("0.178.0-alpha.1"),
            Some("0.178.0-alpha.2")
        ));
        assert!(is_version_outdated(
            Some("0.178.0-alpha.1"),
            Some("0.178.0")
        ));
        assert!(!is_version_outdated(
            Some("0.178.0"),
            Some("0.178.0-alpha.1")
        ));
        assert!(!is_version_outdated(None, Some("0.178.0")));
        assert!(!is_version_outdated(Some("codex-cli 0.175.0"), None));

        // Schema evolution: old CliSetupInfo JSON without new fields must deserialize cleanly.
        let legacy: CliSetupInfo = serde_json::from_str(
            r#"{"toolId":"codex","binaryPath":"C:\\codex.cmd","detected":true,"version":"codex-cli 0.175.0","source":"default"}"#,
        )
        .unwrap();
        assert_eq!(legacy.latest_version, None);
        assert!(!legacy.update_available);
        assert_eq!(legacy.version_checked_at, None);
    }

    #[test]
    fn normalize_optional_email_and_stored_codex_account_default_on_missing() {
        assert_eq!(
            normalize_optional_email(Some("  Cuong.Work@Company.VN ")),
            Some("cuong.work@company.vn".to_string())
        );
        assert_eq!(
            normalize_optional_email(Some("idn.user@xn--bcher-kva.example")),
            Some("idn.user@xn--bcher-kva.example".to_string())
        );
        for bad in [
            "",
            "   ",
            "no-at-sign.com",
            "a@b@c.com",
            "@example.com",
            "user@",
            "user@localhost",
            "user@.example.com",
            "user@example.com.",
            "user@ex..ample.com",
            ".user@example.com",
            "user.@example.com",
            "user@example.123",
            "user@-bad.com",
            "user@bad-.com",
            "user\n@example.com",
            "bad user@example.com",
            // Bidi override, zero-width space, and Cyrillic homograph 'а'
            "user\u{202E}@example.com",
            "user\u{200B}@example.com",
            "us\u{0435}r@example.com",
            "user@\u{0435}xample.com",
        ] {
            assert_eq!(normalize_optional_email(Some(bad)), None, "bad={bad:?}");
        }
        let too_long = format!("{}@example.com", "a".repeat(250));
        assert_eq!(normalize_optional_email(Some(&too_long)), None);

        let legacy_stored: StoredCodexAccount =
            serde_json::from_str(r#"{"id":"cdx_legacy","name":"Legacy Slot"}"#).unwrap();
        assert_eq!(legacy_stored.email, None);
        let stored_json = serde_json::to_string(&legacy_stored).unwrap();
        assert!(stored_json.contains(r#""email":null"#));

        let legacy_codex: CodexAccount =
            serde_json::from_str(r#"{"id":"cdx_legacy","name":"Legacy Slot"}"#).unwrap();
        assert_eq!(legacy_codex.email, None);
        let codex_json = serde_json::to_string(&legacy_codex).unwrap();
        assert!(codex_json.contains(r#""email":null"#));

        let stored_with_email = StoredCodexAccount {
            email: Some("secret.mail@company.vn".into()),
            ..legacy_stored
        };
        let stored_dbg = format!("{stored_with_email:?}");
        assert!(!stored_dbg.contains("secret.mail@company.vn"));
        assert!(stored_dbg.contains("[REDACTED]"));

        let codex_with_email = CodexAccount {
            email: Some("secret.mail@company.vn".into()),
            ..legacy_codex
        };
        let codex_dbg = format!("{codex_with_email:?}");
        assert!(!codex_dbg.contains("secret.mail@company.vn"));
        assert!(codex_dbg.contains("[REDACTED]"));
    }
}
