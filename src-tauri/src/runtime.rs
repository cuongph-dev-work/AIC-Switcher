use crate::models::{
    compute_enabled_pool_count, compute_initials, compute_stored_enabled_pool_count,
    derive_snapshot_agy_state, AccountState, AntigravityAccount, AppEventSink, AppSnapshot,
    CodexAccount, ErrorCode, ErrorPayload, FailoverEvent, FailoverReason, OrphanSummary,
    ProxyServerState, ProxyStatus, StartCodexLoginMode, StoredCodexAccount, ToolId,
    DEFAULT_PROXY_BIND_HOST,
};
use crate::store::{Store, StoredState};
use crate::win_cli;
use crate::win_vault::zeroize_string;
use axum::body::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use uuid::Uuid;

pub const CODEX_RESPONSES_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
pub const WHAM_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";
pub const WHAM_ACCOUNTS_CHECK_URL: &str = "https://chatgpt.com/backend-api/wham/accounts/check";
pub const WHAM_RESET_CREDITS_URL: &str =
    "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits";
pub const OPENAI_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const CODEX_NPM_LATEST_URL: &str = "https://registry.npmjs.org/@openai/codex/latest";

#[derive(Clone, Debug)]
pub struct EndpointConfig {
    pub codex_responses_url: String,
    pub wham_usage_url: String,
    pub wham_accounts_check_url: String,
    pub wham_reset_credits_url: String,
    pub oauth_token_url: String,
    pub codex_npm_latest_url: String,
    #[cfg(test)]
    pub allow_test_oauth_origin: bool,
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            codex_responses_url: CODEX_RESPONSES_URL.to_string(),
            wham_usage_url: WHAM_USAGE_URL.to_string(),
            wham_accounts_check_url: WHAM_ACCOUNTS_CHECK_URL.to_string(),
            wham_reset_credits_url: WHAM_RESET_CREDITS_URL.to_string(),
            oauth_token_url: OPENAI_OAUTH_TOKEN_URL.to_string(),
            codex_npm_latest_url: CODEX_NPM_LATEST_URL.to_string(),
            #[cfg(test)]
            allow_test_oauth_origin: false,
        }
    }
}

pub struct ProxyRuntimeState {
    pub(crate) quota_reads: Arc<crate::quota::coordination::QuotaReads>,
    pub(crate) proxy_desired: AtomicBool,
    pub telemetry: OnceLock<Arc<crate::telemetry::Telemetry>>,
    pub port: AtomicU16,
    pub max_body_bytes: AtomicUsize,
    pub api_key_secret: RwLock<String>,
    pub failover_remaining_pct: AtomicU8,
    pub enabled_pool_count: AtomicUsize,
    pub minimize_to_tray_on_close: AtomicBool,
    pub status_state: Mutex<ProxyServerState>,
    pub status_error: Mutex<Option<String>>,
    pub serving_account_id: Mutex<Option<String>>,
    pub affinity: Mutex<HashMap<String, String>>,
    pub cooldowns: Mutex<HashMap<String, DateTime<Utc>>>,
    pub errored_until: Mutex<HashMap<String, DateTime<Utc>>>,
    pub last_used_ram: Mutex<HashMap<String, String>>,
    pub model_registry: Mutex<Vec<String>>,
    pub orphan_summary: Mutex<OrphanSummary>,
    pub startup_warnings: Mutex<Vec<String>>,
    pub endpoints: EndpointConfig,
    shutdown_tx: watch::Sender<bool>,
    pending_usage_count: AtomicUsize,
    usage_done_notify: Notify,
}

impl ProxyRuntimeState {
    pub fn from_stored(state: &StoredState, secret: String) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            quota_reads: Arc::new(crate::quota::coordination::QuotaReads::default()),
            proxy_desired: AtomicBool::new(state.settings.auto_start_proxy),
            telemetry: OnceLock::new(),
            port: AtomicU16::new(state.proxy_config.port),
            max_body_bytes: AtomicUsize::new(state.proxy_config.max_body_bytes as usize),
            api_key_secret: RwLock::new(secret),
            failover_remaining_pct: AtomicU8::new(state.proxy_config.failover_remaining_pct),
            enabled_pool_count: AtomicUsize::new(compute_stored_enabled_pool_count(
                &state.codex_accounts,
            )),
            minimize_to_tray_on_close: AtomicBool::new(state.settings.minimize_to_tray_on_close),
            status_state: Mutex::new(ProxyServerState::Stopped),
            status_error: Mutex::new(None),
            serving_account_id: Mutex::new(None),
            affinity: Mutex::new(HashMap::new()),
            cooldowns: Mutex::new(HashMap::new()),
            errored_until: Mutex::new(HashMap::new()),
            last_used_ram: Mutex::new(HashMap::new()),
            model_registry: Mutex::new(state.model_registry.models.clone()),
            orphan_summary: Mutex::new(OrphanSummary::default()),
            startup_warnings: Mutex::new(Vec::new()),
            endpoints: EndpointConfig::default(),
            shutdown_tx,
            pending_usage_count: AtomicUsize::new(0),
            usage_done_notify: Notify::new(),
        }
    }

    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send_replace(true);
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn set_api_key_secret(&self, new_secret: String) {
        let mut guard = self.api_key_secret.write().unwrap_or_else(|e| e.into_inner());
        zeroize_string(&mut guard);
        *guard = new_secret;
    }

    pub fn is_running(&self) -> bool {
        *self.status_state.lock().unwrap_or_else(|e| e.into_inner()) == ProxyServerState::Running
    }

    pub fn set_status(&self, state: ProxyServerState, error: Option<String>) {
        *self.status_state.lock().unwrap_or_else(|e| e.into_inner()) = state;
        *self.status_error.lock().unwrap_or_else(|e| e.into_inner()) = error;
    }

    pub fn serving_id(&self) -> Option<String> {
        self.serving_account_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_serving_id(&self, id: Option<String>) {
        *self
            .serving_account_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = id;
    }

    pub fn clear_affinity_all(&self) {
        self.affinity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn remove_affinity_for_account(&self, account_id: &str) {
        self.affinity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v != account_id);
    }

    pub fn get_affinity(&self, session_id: &str) -> Option<String> {
        self.affinity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .cloned()
    }

    pub fn bind_affinity(&self, session_id: &str, account_id: &str) {
        let mut map = self.affinity.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 10_000 && !map.contains_key(session_id) {
            map.clear();
        }
        map.insert(session_id.to_string(), account_id.to_string());
    }

    pub fn set_cooldown(&self, account_id: &str, seconds: u64) {
        let secs = seconds.clamp(1, 3600) as i64;
        let until = Utc::now() + ChronoDuration::seconds(secs);
        self.cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(account_id.to_string(), until);
    }

    pub fn set_errored(&self, account_id: &str) {
        let until = Utc::now() + ChronoDuration::seconds(300);
        self.errored_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(account_id.to_string(), until);
    }

    pub fn clear_errored_and_cooldown(&self, account_id: &str) {
        self.cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(account_id);
        self.errored_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(account_id);
    }

    pub fn clear_account_runtime(&self, account_id: &str) {
        self.clear_errored_and_cooldown(account_id);
        self.last_used_ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(account_id);
        self.remove_affinity_for_account(account_id);
    }

    pub fn record_last_used_ram(&self, account_id: &str, ts: String) {
        self.last_used_ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(account_id.to_string(), ts);
    }

    pub fn flush_last_used_to_store(&self, store: &Store) -> anyhow::Result<bool> {
        let pending = {
            let mut guard = self.last_used_ram.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_empty() {
                return Ok(false);
            }
            std::mem::take(&mut *guard)
        };
        let res = store.update_state(|state| {
            let mut changed = false;
            for acc in &mut state.codex_accounts {
                if let Some(ts) = pending.get(&acc.id) {
                    acc.last_used_at = Some(ts.clone());
                    changed = true;
                }
            }
            Ok(changed)
        });
        if res.is_err() {
            let mut guard = self.last_used_ram.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in pending {
                guard.entry(k).or_insert(v);
            }
        }
        res
    }

    pub fn begin_usage_write(self: &Arc<Self>) -> UsageWriteGuard {
        self.pending_usage_count.fetch_add(1, Ordering::AcqRel);
        UsageWriteGuard(Arc::clone(self))
    }

    pub async fn wait_pending_usage_writes(&self, timeout: std::time::Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.usage_done_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.pending_usage_count.load(Ordering::Acquire) == 0 {
                return;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }
}

impl Drop for ProxyRuntimeState {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.api_key_secret.write() {
            zeroize_string(&mut guard);
        }
    }
}

pub struct UsageWriteGuard(Arc<ProxyRuntimeState>);

impl Drop for UsageWriteGuard {
    fn drop(&mut self) {
        if self.0.pending_usage_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.usage_done_notify.notify_waiters();
        }
    }
}

pub struct ActiveCodexLogin {
    pub pending_id: String,
    pub mode: StartCodexLoginMode,
    pub account_id: String,
    pub cancel_tx: watch::Sender<bool>,
    pub done_notify: Arc<Notify>,
}

pub enum AgyAuthKind {
    Swap,
    CliUpdate,
    Login {
        pending_id: String,
        target_account_id: Option<String>,
        previous_account_id: Option<String>,
        cancel_tx: watch::Sender<bool>,
        done_notify: Arc<Notify>,
    },
}

pub struct ActiveAgyAuth {
    pub kind: AgyAuthKind,
}

pub struct AppLocks {
    pub manual_refresh_in_flight: [AtomicBool; 2],
    pub auto_refresh_in_flight: [AtomicBool; 2],
    pub cli_update_in_flight: [AtomicBool; 2],
    pub prime_in_flight_account: Mutex<Option<String>>,
    pub codex_login_lock: Mutex<Option<ActiveCodexLogin>>,
    pub agy_auth_lock: Mutex<Option<ActiveAgyAuth>>,
    pub agy_auth_epoch: AtomicU64,
    pub account_mutexes: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Default for AppLocks {
    fn default() -> Self {
        Self {
            manual_refresh_in_flight: [AtomicBool::new(false), AtomicBool::new(false)],
            auto_refresh_in_flight: [AtomicBool::new(false), AtomicBool::new(false)],
            cli_update_in_flight: [AtomicBool::new(false), AtomicBool::new(false)],
            prime_in_flight_account: Mutex::new(None),
            codex_login_lock: Mutex::new(None),
            agy_auth_lock: Mutex::new(None),
            agy_auth_epoch: AtomicU64::new(0),
            account_mutexes: Mutex::new(HashMap::new()),
        }
    }
}

impl AppLocks {
    pub fn tool_index(tool_id: ToolId) -> usize {
        match tool_id {
            ToolId::Codex => 0,
            ToolId::Antigravity => 1,
        }
    }

    pub fn is_agy_auth_busy(&self) -> bool {
        self.agy_auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn current_agy_auth_epoch(&self) -> u64 {
        self.agy_auth_epoch.load(Ordering::Acquire)
    }

    pub fn bump_agy_auth_epoch(&self) {
        self.agy_auth_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn active_new_profile_codex_id(&self) -> Option<String> {
        let guard = self
            .codex_login_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|active| {
            if active.mode == StartCodexLoginMode::NewProfile {
                Some(active.account_id.clone())
            } else {
                None
            }
        })
    }

    pub fn is_codex_account_locked(&self, account_id: &str) -> bool {
        self.codex_login_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|active| active.account_id == account_id)
    }

    pub fn is_priming_account(&self, account_id: &str) -> bool {
        self.prime_in_flight_account
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(account_id)
    }

    pub fn account_mutex(&self, account_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .account_mutexes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(account_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }
}

pub fn resolve_codex_config_dir(
    store: &Store,
    state: &StoredState,
    account: &StoredCodexAccount,
) -> Result<PathBuf, ErrorPayload> {
    if account.is_default {
        if let Some(ref custom) = state.tool_setups.codex.default_config_dir {
            if !custom.trim().is_empty() {
                return Ok(PathBuf::from(custom));
            }
        }
        win_cli::default_codex_config_dir()
            .map(PathBuf::from)
            .ok_or_else(|| {
                ErrorPayload::new(
                    ErrorCode::ErrNotFound,
                    "Default Codex config directory was not found",
                )
            })
    } else {
        store.account_dir(&ToolId::Codex, &account.id)
    }
}

pub fn default_codex_config_path(state: &StoredState) -> Option<PathBuf> {
    state
        .tool_setups
        .codex
        .default_config_dir
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| win_cli::default_codex_config_dir().map(PathBuf::from))
}

pub fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    let norm_a = a.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let norm_b = b.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if norm_a.trim_end_matches('\\') == norm_b.trim_end_matches('\\') {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub fn eligible_codex_accounts(
    state: &StoredState,
    runtime: &ProxyRuntimeState,
    tried: &HashSet<String>,
    now: DateTime<Utc>,
) -> Vec<StoredCodexAccount> {
    let failover_pct = runtime.failover_remaining_pct.load(Ordering::Acquire);
    let cooldowns = runtime
        .cooldowns
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let errored_until = runtime
        .errored_until
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let mut sorted = state.codex_accounts.clone();
    sorted.sort_by_key(|a| a.order);

    let mut with_clean_quota = Vec::new();
    let mut without_clean_quota = Vec::new();

    for acc in sorted {
        if !acc.pool_enabled || acc.state == crate::models::AccountState::NeedsLogin {
            continue;
        }
        if acc
            .weekly_lock
            .as_ref()
            .is_some_and(|w| w.enabled && w.locked)
        {
            continue;
        }
        if tried.contains(&acc.id) {
            continue;
        }
        if cooldowns.get(&acc.id).is_some_and(|until| *until > now) {
            continue;
        }
        if errored_until
            .get(&acc.id)
            .is_some_and(|until| *until > now)
        {
            continue;
        }
        let five_ok = acc
            .quota
            .as_ref()
            .and_then(|q| q.five_hour.remaining_pct)
            .is_none_or(|p| p > f64::from(failover_pct));
        let weekly_ok = acc
            .quota
            .as_ref()
            .and_then(|q| q.weekly.remaining_pct)
            .is_none_or(|p| p > 0.0);
        if !five_ok || !weekly_ok {
            continue;
        }

        let has_clean_quota = acc
            .quota
            .as_ref()
            .is_some_and(|q| q.error.is_none() && q.five_hour.remaining_pct.is_some());
        if has_clean_quota {
            with_clean_quota.push(acc);
        } else {
            without_clean_quota.push(acc);
        }
    }

    with_clean_quota.extend(without_clean_quota);
    with_clean_quota
}

pub fn build_app_snapshot(
    state: &StoredState,
    runtime: &ProxyRuntimeState,
    extra_warnings: Vec<String>,
) -> AppSnapshot {
    let now = Utc::now();
    let proxy_state = *runtime
        .status_state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let proxy_running = proxy_state == ProxyServerState::Running;
    let serving_id = runtime.serving_id();
    let failover_pct = runtime.failover_remaining_pct.load(Ordering::Acquire);
    let port = runtime.port.load(Ordering::Acquire);
    let max_body_bytes = runtime.max_body_bytes.load(Ordering::Acquire) as u64;
    let cooldowns = runtime
        .cooldowns
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let errored_until = runtime
        .errored_until
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let last_used_ram = runtime
        .last_used_ram
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let status_error = runtime
        .status_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let orphan_summary = runtime
        .orphan_summary
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let mut stored_codex = state.codex_accounts.clone();
    stored_codex.sort_by_key(|a| a.order);

    let codex_accounts: Vec<CodexAccount> = stored_codex
        .iter()
        .map(|stored| {
            let mut patched = stored.clone();
            if let Some(ram_ts) = last_used_ram.get(&stored.id) {
                patched.last_used_at = Some(ram_ts.clone());
            }
            CodexAccount::from_stored(
                &patched,
                proxy_running,
                serving_id.as_deref(),
                cooldowns.get(&stored.id).copied(),
                errored_until.get(&stored.id).copied(),
                failover_pct,
                now,
            )
        })
        .collect();

    let antigravity_accounts: Vec<AntigravityAccount> = state
        .antigravity_accounts
        .iter()
        .map(|acc| {
            let mut out = acc.clone();
            out.state = derive_snapshot_agy_state(
                &acc.state,
                acc.quota.as_ref(),
                state.active_antigravity_account_id.as_deref(),
                &acc.id,
            );
            out
        })
        .collect();

    let enabled_pool_count = compute_enabled_pool_count(&codex_accounts);
    runtime
        .enabled_pool_count
        .store(enabled_pool_count, Ordering::Release);
    let total_codex_count = codex_accounts.len();

    let serving_account_name = serving_id.as_ref().and_then(|sid| {
        codex_accounts
            .iter()
            .find(|acc| &acc.id == sid)
            .map(|acc| acc.name.clone())
    });

    let mut proxy_config = state.proxy_config.clone();
    proxy_config.bind_host = DEFAULT_PROXY_BIND_HOST.to_string();
    proxy_config.port = port;
    proxy_config.max_body_bytes = max_body_bytes;
    proxy_config.failover_remaining_pct = failover_pct;

    let proxy_status = ProxyStatus {
        state: proxy_state,
        base_url: format!("http://{DEFAULT_PROXY_BIND_HOST}:{port}/v1"),
        lan_base_urls: Vec::new(),
        serving_account_id: if proxy_running { serving_id } else { None },
        serving_account_name: if proxy_running {
            serving_account_name
        } else {
            None
        },
        error: status_error,
    };

    let mut warnings = runtime
        .startup_warnings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for w in extra_warnings {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }

    AppSnapshot {
        codex_accounts,
        antigravity_accounts,
        active_antigravity_account_id: state.active_antigravity_account_id.clone(),
        enabled_pool_count,
        total_codex_count,
        proxy_config,
        proxy_status,
        settings: state.settings.clone(),
        tool_setups: state.tool_setups.clone(),
        orphan_summary,
        warnings,
    }
}

/// Synchronizes `serving_account_id` when the current serving slot becomes ineligible or is reordered,
/// emitting `auto-switched` (`FailoverEvent`) as the sole owner for that transition.
pub fn sync_serving_account(
    state: &StoredState,
    runtime: &ProxyRuntimeState,
    sink: &dyn AppEventSink,
    reason: FailoverReason,
    removed_account: Option<(&str, &str)>,
    force_best_on_reorder: bool,
    telemetry: Option<&crate::telemetry::TelemetryJob>,
) {
    runtime.enabled_pool_count.store(
        compute_stored_enabled_pool_count(&state.codex_accounts),
        Ordering::Release,
    );
    if !runtime.is_running() {
        return;
    }
    let now = Utc::now();
    let eligible = eligible_codex_accounts(state, runtime, &HashSet::new(), now);
    let current_serving = runtime.serving_id();

    let Some(curr_id) = current_serving else {
        if let Some(first) = eligible.first() {
            runtime.set_serving_id(Some(first.id.clone()));
        }
        return;
    };

    let still_eligible = eligible.iter().any(|a| a.id == curr_id);
    let next_slot = eligible.first();

    let should_switch = if force_best_on_reorder {
        next_slot.map(|a| a.id.as_str()) != Some(curr_id.as_str())
    } else {
        !still_eligible
    };

    if !should_switch {
        return;
    }

    let from_name = removed_account
        .filter(|(rid, _)| *rid == curr_id)
        .map(|(_, rname)| rname.to_string())
        .or_else(|| {
            state
                .codex_accounts
                .iter()
                .find(|a| a.id == curr_id)
                .map(|a| a.name.clone())
        })
        .unwrap_or_else(|| curr_id.clone());

    runtime.remove_affinity_for_account(&curr_id);
    runtime.set_serving_id(next_slot.map(|a| a.id.clone()));

    let event = FailoverEvent {
        from_account_id: curr_id,
        from_account_name: from_name,
        to_account_id: next_slot.map(|a| a.id.clone()),
        to_account_name: next_slot.map(|a| a.name.clone()),
        reason,
        timestamp: now.to_rfc3339(),
    };
    if let Some(job) = telemetry {
        job.publish_serving(&event);
    }
    sink.emit_auto_switched(&event);
}

pub(crate) struct AbortOnDrop(pub(crate) Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    pub fn is_finished(&self) -> bool {
        self.0.as_ref().is_some_and(|handle| handle.is_finished())
    }

    pub fn take(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.0.take()
    }

    /// Awaits the inner handle up to `timeout` without disarming `Drop` first,
    /// so external cancellation of the caller immediately aborts the child task.
    pub async fn shutdown(mut self, timeout: Duration) {
        if let Some(handle) = self.0.as_mut() {
            if tokio::time::timeout(timeout, handle).await.is_ok() {
                self.0 = None;
                return;
            }
        }
        if let Some(handle) = self.0.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub fn build_no_redirect_http_client(
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<reqwest::Client, ErrorPayload> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, format!("Failed building HTTP client: {e}")))
}

pub fn build_no_proxy_loopback_client(timeout: Duration) -> Result<reqwest::Client, ErrorPayload> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .pool_idle_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, format!("Failed building loopback client: {e}")))
}

pub fn emit_snapshot_and_tray(
    state: &StoredState,
    runtime: &ProxyRuntimeState,
    sink: &dyn AppEventSink,
) {
    let snap = build_app_snapshot(state, runtime, Vec::new());
    sink.emit_snapshot_changed(&snap);
    sink.rebuild_tray();
}

pub async fn emit_latest_snapshot_and_tray_async(
    store: &Store,
    runtime: &ProxyRuntimeState,
    sink: &dyn AppEventSink,
) {
    let st = store.clone();
    if let Ok(Ok(outcome)) = tokio::task::spawn_blocking(move || st.load_state_resilient()).await {
        emit_snapshot_and_tray(&outcome.state, runtime, sink);
    }
}

pub async fn persist_codex_needs_login(
    store: &Store,
    runtime: &ProxyRuntimeState,
    sink: &dyn AppEventSink,
    account_id: &str,
) {
    let st_clone = store.clone();
    let acc_id = account_id.to_string();
    let updated = tokio::task::spawn_blocking(move || {
        st_clone.update_state(|st| {
            if let Some(acc) = st.codex_accounts.iter_mut().find(|a| a.id == acc_id) {
                acc.state = AccountState::NeedsLogin;
                Ok(Some(st.clone()))
            } else {
                Ok(None)
            }
        })
    })
    .await;
    if let Ok(Ok(Some(saved))) = updated {
        emit_snapshot_and_tray(&saved, runtime, sink);
    }
}

pub fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> u64 {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(60)
        .clamp(1, 3600)
}

pub fn upsert_antigravity_account(
    state: &mut StoredState,
    raw_email: &str,
    now_rfc3339: &str,
) -> String {
    let norm_email = raw_email.trim().to_ascii_lowercase();
    if let Some(existing) = state
        .antigravity_accounts
        .iter()
        .find(|a| a.email.eq_ignore_ascii_case(&norm_email))
    {
        return existing.id.clone();
    }
    let new_id = format!("agy_{}", &Uuid::new_v4().simple().to_string()[..8]);
    state.antigravity_accounts.push(AntigravityAccount {
        id: new_id.clone(),
        email: norm_email.clone(),
        name: norm_email.clone(),
        initials: compute_initials(&norm_email),
        plan: None,
        state: AccountState::Idle,
        quota: None,
        last_used_at: Some(now_rfc3339.to_string()),
    });
    new_id
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodexForwardHeaders<'a> {
    pub originator: Option<&'a str>,
    pub openai_beta: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub session_id: Option<&'a str>,
}

pub fn apply_codex_upstream_headers(
    mut req: reqwest::RequestBuilder,
    access_token: &str,
    accept: &str,
    account_id: Option<&str>,
    fwd: CodexForwardHeaders<'_>,
) -> reqwest::RequestBuilder {
    req = req
        .bearer_auth(access_token)
        .header(reqwest::header::ACCEPT, accept)
        .header("OpenAI-Beta", fwd.openai_beta.unwrap_or("codex-1"))
        .header("originator", fwd.originator.unwrap_or("Codex Desktop"))
        .header(
            reqwest::header::USER_AGENT,
            fwd.user_agent.unwrap_or("codex_cli_rs/0.0.0"),
        );
    if let Some(acct_id) = account_id {
        req = req.header("ChatGPT-Account-Id", acct_id);
    }
    if let Some(sid) = fwd.session_id {
        req = req.header("session_id", sid);
    }
    req
}

pub(crate) struct BoundedReadError {
    pub error: ErrorPayload,
    pub retryable: bool,
}

pub(crate) async fn read_response_bytes_bounded_retryable(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, BoundedReadError> {
    Ok(stream_response_bounded(resp, max_bytes, true)
        .await?
        .unwrap_or_default())
}

async fn stream_response_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
    retain_bytes: bool,
) -> Result<Option<Bytes>, BoundedReadError> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(BoundedReadError {
                error: ErrorPayload::new(
                    ErrorCode::ErrUpstream,
                    format!("Upstream response exceeded {max_bytes} bytes limit"),
                ),
                retryable: false,
            });
        }
    }
    let mut stream = resp.bytes_stream();
    let mut total = 0usize;
    let mut buf = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| BoundedReadError {
            error: ErrorPayload::new(
                ErrorCode::ErrUpstream,
                format!("Failed reading upstream response body: {e}"),
            ),
            retryable: e.is_timeout() || e.is_body() || e.is_connect(),
        })?;
        total = total.saturating_add(chunk.len());
        if total > max_bytes {
            return Err(BoundedReadError {
                error: ErrorPayload::new(
                    ErrorCode::ErrUpstream,
                    format!("Upstream response exceeded {max_bytes} bytes limit"),
                ),
                retryable: false,
            });
        }
        if retain_bytes {
            buf.extend_from_slice(&chunk);
        }
    }
    Ok(retain_bytes.then(|| Bytes::from(buf)))
}

pub async fn read_response_bytes_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, ErrorPayload> {
    Ok(stream_response_bounded(resp, max_bytes, true)
        .await
        .map_err(|failure| failure.error)?
        .unwrap_or_default())
}

pub async fn drain_response_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<(), ErrorPayload> {
    stream_response_bounded(resp, max_bytes, false)
        .await
        .map_err(|failure| failure.error)?;
    Ok(())
}
