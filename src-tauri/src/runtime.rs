use crate::models::{
    compute_enabled_pool_count, compute_initials, compute_stored_enabled_pool_count,
    derive_snapshot_agy_state, normalize_rfc3339_utc, AccountState, AntigravityAccount,
    AppEventSink, AppSnapshot, CodexAccount, ErrorCode, ErrorPayload, FailoverEvent,
    FailoverReason, OrphanSummary, ProxyServerState, ProxyStatus, StartCodexLoginMode,
    StoredCodexAccount, ToolId, DEFAULT_PROXY_BIND_HOST, LAN_PROXY_BIND_HOST,
    MSG17_CREDENTIAL_STORE, MSG22_CORRUPT_STATE, MSG35_EXTRA_KEY_STORE,
};
use crate::store::{Store, StoredState};
use crate::win_cli;
use crate::win_lan::{format_lan_base_urls, sort_and_dedup_lan_ips};
use crate::win_vault::{sha256_secret, zeroize_string};
use axum::body::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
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

const RATE_LIMIT_MAX_TRACKED_IPS: usize = 256;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_FAILURES: usize = 30;

#[derive(Clone, Default)]
pub struct ValidKeyHashes {
    pub primary_hash: Option<[u8; 32]>,
    pub extra_hashes: Vec<(String, [u8; 32])>,
}

#[derive(Default)]
pub struct ProxyKeyRamState {
    pub api_key_secret: String,
    pub valid_key_hashes: ValidKeyHashes,
}

impl Drop for ProxyKeyRamState {
    fn drop(&mut self) {
        zeroize_string(&mut self.api_key_secret);
        self.valid_key_hashes.primary_hash = None;
        self.valid_key_hashes.extra_hashes.clear();
    }
}

impl fmt::Debug for ProxyKeyRamState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyKeyRamState")
            .field("api_key_secret", &"[REDACTED]")
            .field(
                "has_primary_hash",
                &self.valid_key_hashes.primary_hash.is_some(),
            )
            .field("extra_hash_count", &self.valid_key_hashes.extra_hashes.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyIntent {
    pub desired: bool,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarningFlags {
    pub corrupt_state_warning: bool,
    pub proxy_key_warning: bool,
    pub agy_key_warning: bool,
    pub extra_key_warning: bool,
}

#[derive(Clone)]
pub struct LanRuntimeState {
    pub allow_lan: bool,
    pub port: u16,
    pub allowed_lan_ips: Vec<Ipv4Addr>,
    pub lan_base_urls: Vec<String>,
    pub last_scan: Option<Instant>,
}

impl fmt::Debug for LanRuntimeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanRuntimeState")
            .field("allow_lan", &self.allow_lan)
            .field("port", &self.port)
            .field("allowed_lan_ip_count", &self.allowed_lan_ips.len())
            .field("lan_base_urls", &"[REDACTED]")
            .field("has_last_scan", &self.last_scan.is_some())
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RateLimitedAuthOutcome<T> {
    Allowed(T),
    Unauthorized,
    RateLimited { retry_after_secs: u64 },
}

#[derive(Default)]
pub struct LanRateLimiter {
    entries: HashMap<Ipv4Addr, VecDeque<Instant>>,
}

impl LanRateLimiter {
    fn evict_for_insert(&mut self, now: Instant) {
        self.entries.retain(|_, queue| {
            while queue
                .front()
                .is_some_and(|&ts| now.saturating_duration_since(ts) >= RATE_LIMIT_WINDOW)
            {
                queue.pop_front();
            }
            !queue.is_empty()
        });
        while self.entries.len() >= RATE_LIMIT_MAX_TRACKED_IPS {
            let Some(oldest_ip) = self
                .entries
                .iter()
                .min_by_key(|(_, queue)| queue.back().copied())
                .map(|(ip, _)| *ip)
            else {
                break;
            };
            self.entries.remove(&oldest_ip);
        }
    }

    pub fn check_and_verify<F, T>(
        &mut self,
        peer: Ipv4Addr,
        now: Instant,
        verify_fn: F,
    ) -> RateLimitedAuthOutcome<T>
    where
        F: FnOnce() -> Option<T>,
    {
        if let Some(queue) = self.entries.get_mut(&peer) {
            while queue
                .front()
                .is_some_and(|&ts| now.saturating_duration_since(ts) >= RATE_LIMIT_WINDOW)
            {
                queue.pop_front();
            }
            if queue.len() >= RATE_LIMIT_MAX_FAILURES {
                let oldest = queue.front().copied().unwrap_or(now);
                let elapsed = now.saturating_duration_since(oldest);
                let remaining = RATE_LIMIT_WINDOW.saturating_sub(elapsed);
                let retry_after_secs = remaining
                    .as_millis()
                    .div_ceil(1000)
                    .clamp(1, RATE_LIMIT_WINDOW.as_secs() as u128)
                    as u64;
                return RateLimitedAuthOutcome::RateLimited { retry_after_secs };
            }
            if queue.is_empty() {
                self.entries.remove(&peer);
            }
        }

        if let Some(matched) = verify_fn() {
            return RateLimitedAuthOutcome::Allowed(matched);
        }

        if !self.entries.contains_key(&peer) && self.entries.len() >= RATE_LIMIT_MAX_TRACKED_IPS {
            self.evict_for_insert(now);
        }
        self.entries.entry(peer).or_default().push_back(now);
        RateLimitedAuthOutcome::Unauthorized
    }
}

pub struct ProxyRuntimeState {
    pub(crate) quota_reads: Arc<crate::quota::coordination::QuotaReads>,
    pub(crate) proxy_intent: Mutex<ProxyIntent>,
    pub telemetry: OnceLock<Arc<crate::telemetry::Telemetry>>,
    pub lan_state: RwLock<LanRuntimeState>,
    pub lan_scan_throttle_lock: tokio::sync::Mutex<()>,
    pub max_body_bytes: AtomicUsize,
    pub key_ram: RwLock<ProxyKeyRamState>,
    pub rate_limiter: Mutex<LanRateLimiter>,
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
    pub extra_key_last_used: Mutex<HashMap<String, DateTime<Utc>>>,
    pub model_registry: Mutex<Vec<String>>,
    pub orphan_summary: Mutex<OrphanSummary>,
    pub warning_flags: Mutex<WarningFlags>,
    pub endpoints: EndpointConfig,
    flush_mutex: Mutex<()>,
    shutdown_tx: watch::Sender<bool>,
    pending_usage_count: AtomicUsize,
    usage_done_notify: Notify,
}

impl ProxyRuntimeState {
    pub fn from_stored(state: &StoredState, secret: String) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        let primary_hash = (!secret.is_empty()).then(|| sha256_secret(&secret));
        Self {
            quota_reads: Arc::new(crate::quota::coordination::QuotaReads::default()),
            proxy_intent: Mutex::new(ProxyIntent {
                desired: state.settings.auto_start_proxy,
                epoch: 0,
            }),
            telemetry: OnceLock::new(),
            lan_state: RwLock::new(LanRuntimeState {
                allow_lan: state.proxy_config.allow_lan,
                port: state.proxy_config.port,
                allowed_lan_ips: Vec::new(),
                lan_base_urls: Vec::new(),
                last_scan: None,
            }),
            lan_scan_throttle_lock: tokio::sync::Mutex::new(()),
            max_body_bytes: AtomicUsize::new(state.proxy_config.max_body_bytes as usize),
            key_ram: RwLock::new(ProxyKeyRamState {
                api_key_secret: secret,
                valid_key_hashes: ValidKeyHashes {
                    primary_hash,
                    extra_hashes: Vec::new(),
                },
            }),
            rate_limiter: Mutex::new(LanRateLimiter::default()),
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
            extra_key_last_used: Mutex::new(HashMap::new()),
            model_registry: Mutex::new(state.model_registry.models.clone()),
            orphan_summary: Mutex::new(OrphanSummary::default()),
            warning_flags: Mutex::new(WarningFlags::default()),
            endpoints: EndpointConfig::default(),
            flush_mutex: Mutex::new(()),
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

    pub fn set_running_keys(
        &self,
        secret: String,
        primary_hash: [u8; 32],
        extra_hashes: Vec<(String, [u8; 32])>,
    ) {
        let mut guard = self.key_ram.write().unwrap_or_else(|e| e.into_inner());
        zeroize_string(&mut guard.api_key_secret);
        guard.api_key_secret = secret;
        guard.valid_key_hashes.primary_hash = Some(primary_hash);
        guard.valid_key_hashes.extra_hashes = extra_hashes;
    }

    pub fn clear_key_ram(&self) {
        let mut guard = self.key_ram.write().unwrap_or_else(|e| e.into_inner());
        zeroize_string(&mut guard.api_key_secret);
        guard.valid_key_hashes.primary_hash = None;
        guard.valid_key_hashes.extra_hashes.clear();
    }

    pub fn update_primary_key_in_ram(&self, secret: String, primary_hash: [u8; 32]) {
        let mut guard = self.key_ram.write().unwrap_or_else(|e| e.into_inner());
        zeroize_string(&mut guard.api_key_secret);
        guard.api_key_secret = secret;
        guard.valid_key_hashes.primary_hash = Some(primary_hash);
    }

    pub fn upsert_extra_key_hash(&self, key_id: &str, hash: [u8; 32]) {
        let mut guard = self.key_ram.write().unwrap_or_else(|e| e.into_inner());
        if guard.api_key_secret.is_empty() && guard.valid_key_hashes.primary_hash.is_none() {
            return;
        }
        if let Some((_, existing_hash)) = guard
            .valid_key_hashes
            .extra_hashes
            .iter_mut()
            .find(|(id, _)| id == key_id)
        {
            *existing_hash = hash;
        } else {
            guard
                .valid_key_hashes
                .extra_hashes
                .push((key_id.to_string(), hash));
        }
    }

    pub fn remove_extra_key_hash(&self, key_id: &str) {
        let mut guard = self.key_ram.write().unwrap_or_else(|e| e.into_inner());
        guard
            .valid_key_hashes
            .extra_hashes
            .retain(|(id, _)| id != key_id);
    }

    pub fn snapshot_valid_key_hashes(&self) -> ValidKeyHashes {
        self.key_ram
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .valid_key_hashes
            .clone()
    }

    pub fn read_primary_secret_for_diagnostics(&self) -> String {
        self.key_ram
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .api_key_secret
            .clone()
    }

    #[cfg(test)]
    pub fn set_api_key_secret_for_test(&self, new_secret: String) {
        if new_secret.is_empty() {
            self.clear_key_ram();
        } else {
            let hash = sha256_secret(&new_secret);
            self.update_primary_key_in_ram(new_secret, hash);
        }
    }

    pub fn init_proxy_intent(&self, desired: bool) {
        let mut guard = self
            .proxy_intent
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.desired = desired;
        guard.epoch = 0;
    }

    pub fn set_proxy_intent(&self, desired: bool) -> u64 {
        let mut guard = self
            .proxy_intent
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.desired = desired;
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.epoch
    }

    pub fn current_proxy_intent(&self) -> ProxyIntent {
        *self
            .proxy_intent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_proxy_desired(&self) -> bool {
        self.proxy_intent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .desired
    }

    pub fn matches_proxy_intent(&self, expected_desired: bool, expected_epoch: u64) -> bool {
        let guard = self
            .proxy_intent
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.desired == expected_desired && guard.epoch == expected_epoch
    }

    pub fn current_status_state(&self) -> ProxyServerState {
        *self
            .status_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_running(&self) -> bool {
        self.current_status_state() == ProxyServerState::Running
    }

    pub fn set_status(&self, state: ProxyServerState, error: Option<String>) {
        *self.status_state.lock().unwrap_or_else(|e| e.into_inner()) = state;
        *self.status_error.lock().unwrap_or_else(|e| e.into_inner()) = error;
    }

    pub fn set_warning_flags<R>(&self, update: impl FnOnce(&mut WarningFlags) -> R) -> R {
        let mut guard = self
            .warning_flags
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        update(&mut guard)
    }

    pub fn warning_flags_snapshot(&self) -> WarningFlags {
        *self
            .warning_flags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn collect_warnings(&self, extra_warnings: &[String]) -> Vec<String> {
        let flags = self.warning_flags_snapshot();
        let mut out = Vec::new();
        if flags.corrupt_state_warning {
            out.push(MSG22_CORRUPT_STATE.to_string());
        }
        if flags.proxy_key_warning || flags.agy_key_warning {
            out.push(MSG17_CREDENTIAL_STORE.to_string());
        }
        if flags.extra_key_warning {
            out.push(MSG35_EXTRA_KEY_STORE.to_string());
        }
        for w in extra_warnings {
            if !out.contains(w) {
                out.push(w.clone());
            }
        }
        out
    }

    pub fn lan_snapshot(&self) -> LanRuntimeState {
        self.lan_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn current_port(&self) -> u16 {
        self.lan_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .port
    }

    pub fn current_lan_target(&self) -> (bool, u16) {
        let guard = self.lan_state.read().unwrap_or_else(|e| e.into_inner());
        (guard.allow_lan, guard.port)
    }

    pub fn set_lan_state_force(
        &self,
        allow_lan: bool,
        port: u16,
        ips: Vec<Ipv4Addr>,
        last_scan: Option<Instant>,
    ) -> bool {
        let sorted = if allow_lan {
            sort_and_dedup_lan_ips(ips)
        } else {
            Vec::new()
        };
        let urls = if allow_lan {
            format_lan_base_urls(&sorted, port)
        } else {
            Vec::new()
        };
        let mut guard = self.lan_state.write().unwrap_or_else(|e| e.into_inner());
        let changed = guard.lan_base_urls != urls || guard.allow_lan != allow_lan || guard.port != port;
        guard.allow_lan = allow_lan;
        guard.port = port;
        guard.allowed_lan_ips = sorted;
        guard.lan_base_urls = urls;
        guard.last_scan = if allow_lan { last_scan } else { None };
        changed
    }

    pub fn update_lan_scan_if_fresh(
        &self,
        scanned_port: u16,
        ips: Vec<Ipv4Addr>,
        scan_started_at: Instant,
    ) -> bool {
        let sorted = sort_and_dedup_lan_ips(ips);
        let urls = format_lan_base_urls(&sorted, scanned_port);
        let mut guard = self.lan_state.write().unwrap_or_else(|e| e.into_inner());
        if !guard.allow_lan
            || guard.port != scanned_port
            || guard
                .last_scan
                .is_some_and(|prev| scan_started_at < prev)
        {
            return false;
        }
        let urls_changed = guard.lan_base_urls != urls;
        guard.allowed_lan_ips = sorted;
        guard.lan_base_urls = urls;
        guard.last_scan = Some(scan_started_at);
        urls_changed
    }

    pub fn record_extra_key_last_used(&self, key_id: &str, ts: DateTime<Utc>) {
        self.extra_key_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key_id.to_string(), ts);
    }

    pub fn remove_extra_key_last_used(&self, key_id: &str) {
        self.extra_key_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key_id);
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
        let _flush_guard = self.flush_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let pending_codex = self
            .last_used_ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let pending_extra = self
            .extra_key_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if pending_codex.is_empty() && pending_extra.is_empty() {
            return Ok(false);
        }

        let pending_codex_parsed: HashMap<String, (String, Option<DateTime<Utc>>)> = pending_codex
            .iter()
            .map(|(k, raw)| {
                let parsed = DateTime::parse_from_rfc3339(raw)
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc));
                (k.clone(), (raw.clone(), parsed))
            })
            .collect();
        let mut removed_codex: Vec<String> = Vec::new();
        let mut removed_extra: Vec<String> = Vec::new();

        let res = store.update_state_if_changed(|state| {
            let mut changed = false;

            let mut existing_codex = HashSet::with_capacity(state.codex_accounts.len());
            for acc in &mut state.codex_accounts {
                existing_codex.insert(acc.id.clone());
                if let Some((flushed_raw, flushed_dt_opt)) = pending_codex_parsed.get(&acc.id) {
                    let should_update = match (
                        acc.last_used_at
                            .as_deref()
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.with_timezone(&Utc)),
                        flushed_dt_opt,
                    ) {
                        (_, Some(new_dt)) => {
                            acc.last_used_at.is_none()
                                || acc
                                    .last_used_at
                                    .as_deref()
                                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                                    .map(|dt| dt.with_timezone(&Utc))
                                    .is_none_or(|old_dt| *new_dt > old_dt)
                        }
                        (None, None) => acc.last_used_at.as_ref() != Some(flushed_raw),
                        (Some(_), None) => false,
                    };
                    if should_update {
                        acc.last_used_at = Some(flushed_raw.clone());
                        changed = true;
                    }
                }
            }
            for id in pending_codex_parsed.keys() {
                if !existing_codex.contains(id) {
                    removed_codex.push(id.clone());
                }
            }

            let mut existing_extra = HashSet::with_capacity(state.proxy_config.extra_keys.len());
            for key in &mut state.proxy_config.extra_keys {
                existing_extra.insert(key.id.clone());
                if let Some(&flushed_dt) = pending_extra.get(&key.id) {
                    let stored_dt = key
                        .last_used_at
                        .as_deref()
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.with_timezone(&Utc));
                    if stored_dt.is_none_or(|old_dt| flushed_dt > old_dt) {
                        key.last_used_at = Some(flushed_dt.to_rfc3339());
                        changed = true;
                    }
                }
            }
            for id in pending_extra.keys() {
                if !existing_extra.contains(id) {
                    removed_extra.push(id.clone());
                }
            }

            Ok((changed, ()))
        });

        // Always prune IDs confirmed removed from state.json, regardless of disk write result.
        if !removed_codex.is_empty() {
            let mut guard = self
                .last_used_ram
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for id in &removed_codex {
                guard.remove(id);
            }
        }
        if !removed_extra.is_empty() {
            let mut guard = self
                .extra_key_last_used
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for id in &removed_extra {
                guard.remove(id);
            }
        }

        match res {
            Ok((changed, ())) => {
                if !pending_codex_parsed.is_empty() {
                    let mut guard = self
                        .last_used_ram
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for (id, (flushed_raw, flushed_dt_opt)) in &pending_codex_parsed {
                        let should_remove = guard.get(id).is_some_and(|ram_raw| {
                            let ram_dt = DateTime::parse_from_rfc3339(ram_raw)
                                .ok()
                                .map(|dt| dt.with_timezone(&Utc));
                            match (ram_dt, flushed_dt_opt) {
                                (Some(r), Some(f)) => r <= *f,
                                _ => ram_raw == flushed_raw,
                            }
                        });
                        if should_remove {
                            guard.remove(id);
                        }
                    }
                }
                if !pending_extra.is_empty() {
                    let mut guard = self
                        .extra_key_last_used
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for (id, flushed_dt) in &pending_extra {
                        if guard.get(id).is_some_and(|ram_dt| *ram_dt <= *flushed_dt) {
                            guard.remove(id);
                        }
                    }
                }
                Ok(changed)
            }
            Err(err) => Err(err),
        }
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
        if let Ok(mut guard) = self.key_ram.write() {
            zeroize_string(&mut guard.api_key_secret);
            guard.valid_key_hashes.primary_hash = None;
            guard.valid_key_hashes.extra_hashes.clear();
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
    let proxy_state = runtime.current_status_state();
    let proxy_running = proxy_state == ProxyServerState::Running;
    let serving_id = runtime.serving_id();
    let failover_pct = runtime.failover_remaining_pct.load(Ordering::Acquire);
    let lan = runtime.lan_snapshot();
    let port = lan.port;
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
    proxy_config.allow_lan = lan.allow_lan;
    proxy_config.bind_host = if lan.allow_lan {
        LAN_PROXY_BIND_HOST.to_string()
    } else {
        DEFAULT_PROXY_BIND_HOST.to_string()
    };
    proxy_config.port = port;
    proxy_config.max_body_bytes = max_body_bytes;
    proxy_config.failover_remaining_pct = failover_pct;
    let extra_ram = runtime
        .extra_key_last_used
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for key in &mut proxy_config.extra_keys {
        let stored_dt = normalize_rfc3339_utc(key.last_used_at.as_deref())
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let best = match (stored_dt, extra_ram.get(&key.id).copied()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        key.last_used_at = best.map(|dt| dt.to_rfc3339());
    }

    let proxy_status = ProxyStatus {
        state: proxy_state,
        base_url: format!("http://{DEFAULT_PROXY_BIND_HOST}:{port}/v1"),
        lan_base_urls: if lan.allow_lan {
            lan.lan_base_urls
        } else {
            Vec::new()
        },
        serving_account_id: if proxy_running { serving_id } else { None },
        serving_account_name: if proxy_running {
            serving_account_name
        } else {
            None
        },
        error: status_error,
    };

    let warnings = runtime.collect_warnings(&extra_warnings);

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ProxyApiKeyMeta;
    use chrono::TimeZone;

    #[test]
    fn lan_rate_limiter_enforces_30_failures_window_and_256_ip_cap() {
        let mut limiter = LanRateLimiter::default();
        let t0 = Instant::now();
        let peer1 = Ipv4Addr::new(192, 168, 1, 10);

        for _ in 0..30 {
            assert_eq!(
                limiter.check_and_verify(peer1, t0, || None::<()>),
                RateLimitedAuthOutcome::Unauthorized
            );
        }

        // 31st attempt inside 60s window is blocked with Retry-After in 1..=60.
        match limiter.check_and_verify(peer1, t0 + Duration::from_secs(5), || Some(())) {
            RateLimitedAuthOutcome::RateLimited { retry_after_secs } => {
                assert_eq!(retry_after_secs, 55);
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }

        // Valid auth on a peer with < 30 failures must never increment failure counter.
        let peer_ok = Ipv4Addr::new(192, 168, 1, 11);
        for _ in 0..40 {
            assert_eq!(
                limiter.check_and_verify(peer_ok, t0, || Some("ok")),
                RateLimitedAuthOutcome::Allowed("ok")
            );
        }

        // Window expires at >= 60s.
        assert_eq!(
            limiter.check_and_verify(peer1, t0 + Duration::from_secs(60), || Some("ok")),
            RateLimitedAuthOutcome::Allowed("ok")
        );

        // Exceeding 256 IPs evicts the oldest tracked IP.
        let mut cap_limiter = LanRateLimiter::default();
        let base = Instant::now();
        for i in 0..256u16 {
            let ip = Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 1);
            assert_eq!(
                cap_limiter.check_and_verify(ip, base + Duration::from_millis(u64::from(i)), || {
                    None::<()>
                }),
                RateLimitedAuthOutcome::Unauthorized
            );
        }
        assert_eq!(cap_limiter.entries.len(), 256);
        let extra_ip = Ipv4Addr::new(172, 16, 0, 1);
        assert_eq!(
            cap_limiter.check_and_verify(extra_ip, base + Duration::from_secs(1), || None::<()>),
            RateLimitedAuthOutcome::Unauthorized
        );
        assert_eq!(cap_limiter.entries.len(), 256);
        assert!(!cap_limiter.entries.contains_key(&Ipv4Addr::new(10, 0, 0, 1)));
        assert!(cap_limiter.entries.contains_key(&extra_ip));
    }

    #[test]
    fn lan_runtime_state_ignores_stale_scans_and_warning_flags_dedup() {
        let mut state = StoredState::default();
        state.proxy_config.allow_lan = true;
        state.proxy_config.port = 8783;
        let rt = ProxyRuntimeState::from_stored(&state, String::new());

        let t1 = Instant::now();
        let t2 = t1 + Duration::from_secs(2);
        assert!(rt.update_lan_scan_if_fresh(8783, vec![Ipv4Addr::new(192, 168, 1, 50)], t2));
        // Older scan finishing late must not overwrite newer t2 scan.
        assert!(!rt.update_lan_scan_if_fresh(8783, vec![Ipv4Addr::new(10, 0, 0, 5)], t1));
        // Mismatched port must not overwrite.
        assert!(!rt.update_lan_scan_if_fresh(9999, vec![Ipv4Addr::new(10, 0, 0, 5)], t2 + Duration::from_secs(1)));
        assert_eq!(
            rt.lan_snapshot().lan_base_urls,
            vec!["http://192.168.1.50:8783/v1".to_string()]
        );

        rt.set_warning_flags(|w| {
            w.corrupt_state_warning = true;
            w.proxy_key_warning = true;
            w.agy_key_warning = true;
            w.extra_key_warning = true;
        });
        let w = rt.collect_warnings(&[MSG17_CREDENTIAL_STORE.to_string()]);
        assert_eq!(
            w,
            vec![
                MSG22_CORRUPT_STATE.to_string(),
                MSG17_CREDENTIAL_STORE.to_string(),
                MSG35_EXTRA_KEY_STORE.to_string(),
            ]
        );
    }

    #[test]
    fn flush_last_used_is_monotonic_and_never_resurrects_deleted_extra_keys() {
        let dir = std::env::temp_dir().join(format!("aisw-rt-flush-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let ts_old = Utc.with_ymd_and_hms(2026, 12, 18, 1, 0, 0).unwrap();
        let ts_newer = Utc.with_ymd_and_hms(2026, 12, 18, 2, 0, 0).unwrap();
        let ts_stale = Utc.with_ymd_and_hms(2026, 12, 18, 0, 30, 0).unwrap();

        let mut st = StoredState::default();
        st.proxy_config.extra_keys = vec![ProxyApiKeyMeta {
            id: "pkey_11112222".into(),
            name: "Active".into(),
            key_prefix: "aisw_".into(),
            key_last4: "Ab12".into(),
            enabled: true,
            created_at: ts_old.to_rfc3339(),
            last_used_at: Some(ts_old.to_rfc3339()),
        }];
        store.save_state(&st).unwrap();

        let rt = ProxyRuntimeState::from_stored(&st, String::new());
        // Deleted key in RAM + active key with newer timestamp -> flush writes active, prunes deleted.
        rt.record_extra_key_last_used("pkey_11112222", ts_newer);
        rt.record_extra_key_last_used("pkey_deadbeef", ts_newer);
        assert!(rt.flush_last_used_to_store(&store).unwrap());

        let reloaded = store.load_state_resilient().unwrap().state;
        assert_eq!(reloaded.proxy_config.extra_keys.len(), 1);
        assert_eq!(
            reloaded.proxy_config.extra_keys[0].last_used_at,
            Some(ts_newer.to_rfc3339())
        );
        assert!(rt.extra_key_last_used.lock().unwrap().is_empty());

        // Stale RAM timestamp must NOT regress disk lastUsedAt.
        rt.record_extra_key_last_used("pkey_11112222", ts_stale);
        assert!(!rt.flush_last_used_to_store(&store).unwrap());
        let after_stale = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_stale.proxy_config.extra_keys[0].last_used_at,
            Some(ts_newer.to_rfc3339())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
