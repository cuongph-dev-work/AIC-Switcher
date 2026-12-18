use crate::models::{
    compute_initials, normalize_proxy_config, validate_account_id, AccountState,
    AntigravityAccount, ApiUsageReport, ApiUsageRow, ApiUsageTokens, AppSettings, ErrorCode,
    ErrorPayload, ModelRegistryEntry, ProxyConfig, StoredCodexAccount, ToolId,
    ToolSetupsSnapshot, AUTO_PRIME_LOG_ROTATE_BYTES, MAX_API_USAGE_ROWS, MSG22_CORRUPT_STATE,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

pub static STATE_IO_LOCK: Mutex<()> = Mutex::new(());
pub static API_USAGE_LOCK: Mutex<()> = Mutex::new(());
pub static PRIME_LOG_LOCK: Mutex<()> = Mutex::new(());

fn default_version() -> u32 {
    1
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StoredState {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub codex_accounts: Vec<StoredCodexAccount>,
    #[serde(default)]
    pub antigravity_accounts: Vec<AntigravityAccount>,
    #[serde(default)]
    pub active_antigravity_account_id: Option<String>,
    #[serde(default)]
    pub proxy_config: ProxyConfig,
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub tool_setups: ToolSetupsSnapshot,
    #[serde(default)]
    pub model_registry: ModelRegistryEntry,
}

impl Default for StoredState {
    fn default() -> Self {
        Self {
            version: 1,
            codex_accounts: Vec::new(),
            antigravity_accounts: Vec::new(),
            active_antigravity_account_id: None,
            proxy_config: ProxyConfig::default(),
            settings: AppSettings::default(),
            tool_setups: ToolSetupsSnapshot::default(),
            model_registry: ModelRegistryEntry::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StateLoadOutcome {
    pub state: StoredState,
    pub warnings: Vec<String>,
    pub was_corrupt: bool,
}

#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new() -> Result<Self> {
        let dirs = ProjectDirs::from("dev", "hoangphan", "AI Account Switcher")
            .context("Could not determine OS app data directory")?;
        let root = dirs.data_local_dir().to_path_buf();
        Self::init_at_root(root)
    }

    pub fn for_test(root: PathBuf) -> Result<Self> {
        Self::init_at_root(root)
    }

    fn init_at_root(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(root.join("accounts").join("codex"))?;
        fs::create_dir_all(root.join("accounts").join("antigravity"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    pub fn proxy_key_path(&self) -> PathBuf {
        self.root.join("proxy-key.dpapi")
    }

    pub fn proxy_keys_path(&self) -> PathBuf {
        self.root.join("proxy-keys.dpapi")
    }

    pub fn api_usage_path(&self) -> PathBuf {
        self.root.join("api_usage.json")
    }

    pub fn ops_db_path(&self) -> PathBuf {
        self.root.join("ops.db")
    }

    pub fn auto_prime_log_path(&self) -> PathBuf {
        self.root.join("auto-prime.log")
    }

    pub fn auto_prime_log_backup_path(&self) -> PathBuf {
        self.root.join("auto-prime.log.1")
    }

    pub fn tool_accounts_root(&self, tool_id: &ToolId) -> PathBuf {
        self.root.join("accounts").join(tool_id.as_str())
    }

    pub fn account_dir(&self, tool_id: &ToolId, account_id: &str) -> Result<PathBuf, ErrorPayload> {
        let valid_id = validate_account_id(account_id)?;
        let root = self.tool_accounts_root(tool_id);
        let candidate = root.join(valid_id);
        if candidate.parent() != Some(root.as_path()) {
            return Err(ErrorPayload::new(
                ErrorCode::ErrValidation,
                "Invalid accountId format",
            ));
        }
        Ok(candidate)
    }

    pub fn antigravity_cred_path(&self, account_id: &str) -> Result<PathBuf, ErrorPayload> {
        Ok(self
            .account_dir(&ToolId::Antigravity, account_id)?
            .join("cred.dpapi"))
    }

    pub fn load_state_resilient(&self) -> Result<StateLoadOutcome> {
        let _guard = STATE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.load_state_resilient_unlocked()
    }

    pub(crate) fn inspect_state<R>(&self, inspect: impl FnOnce(&StoredState) -> R) -> Result<R> {
        let _guard = STATE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = self.load_state_resilient_unlocked()?;
        Ok(inspect(&outcome.state))
    }

    pub fn save_state(&self, state: &StoredState) -> Result<()> {
        let _guard = STATE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut normalized = state.clone();
        normalize_stored_state(&mut normalized);
        self.save_state_unlocked(&normalized)
    }

    pub fn update_state<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut StoredState) -> Result<R>,
    {
        let _guard = STATE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut outcome = self.load_state_resilient_unlocked()?;
        let result = f(&mut outcome.state)?;
        normalize_stored_state(&mut outcome.state);
        self.save_state_unlocked(&outcome.state)?;
        Ok(result)
    }

    /// Reads state under `STATE_IO_LOCK` and writes `state.json` atomically only when `changed` is `true`.
    pub fn update_state_if_changed<F, R>(&self, f: F) -> Result<(bool, R)>
    where
        F: FnOnce(&mut StoredState) -> Result<(bool, R)>,
    {
        let _guard = STATE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut outcome = self.load_state_resilient_unlocked()?;
        let (changed, result) = f(&mut outcome.state)?;
        if changed {
            normalize_stored_state(&mut outcome.state);
            self.save_state_unlocked(&outcome.state)?;
        }
        Ok((changed, result))
    }

    fn load_state_resilient_unlocked(&self) -> Result<StateLoadOutcome> {
        let path = self.state_path();
        let Some(bytes) = read_file_bytes_retry(&path)? else {
            return Ok(StateLoadOutcome {
                state: StoredState::default(),
                warnings: Vec::new(),
                was_corrupt: false,
            });
        };

        let parsed = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .filter(|val| val.is_object())
            .and_then(|val| serde_json::from_value::<StoredState>(val).ok());

        match parsed {
            Some(mut state) => {
                normalize_stored_state(&mut state);
                Ok(StateLoadOutcome {
                    state,
                    warnings: Vec::new(),
                    was_corrupt: false,
                })
            }
            None => {
                let epoch = Utc::now().timestamp();
                let backup_path = self.root.join(format!("state.corrupt.{epoch}.json"));
                atomic_move_file(&path, &backup_path)?;
                let fresh = StoredState::default();
                self.save_state_unlocked(&fresh)?;
                Ok(StateLoadOutcome {
                    state: fresh,
                    warnings: vec![MSG22_CORRUPT_STATE.to_string()],
                    was_corrupt: true,
                })
            }
        }
    }

    fn save_state_unlocked(&self, state: &StoredState) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(state).context("Failed to serialize state.json")?;
        atomic_write_bytes(&self.state_path(), &bytes)
    }

    pub fn load_api_usage_resilient(&self) -> Result<ApiUsageReport> {
        let _guard = API_USAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.load_api_usage_resilient_unlocked()
    }

    fn load_api_usage_resilient_unlocked(&self) -> Result<ApiUsageReport> {
        let path = self.api_usage_path();
        let Some(bytes) = read_file_bytes_retry(&path)? else {
            return Ok(ApiUsageReport::default());
        };

        let parsed = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .filter(|val| {
                val.is_object()
                    && match val.get("version") {
                        Some(v) => v.as_u64() == Some(1),
                        None => true,
                    }
            })
            .and_then(|val| serde_json::from_value::<ApiUsageReport>(val).ok());

        match parsed {
            Some(mut report) => {
                report.version = 1;
                Ok(report)
            }
            None => {
                let epoch = Utc::now().timestamp();
                let backup_path = self.root.join(format!("api_usage.corrupt.{epoch}.json"));
                atomic_move_file(&path, &backup_path)?;
                let fresh = ApiUsageReport::default();
                let bytes = serde_json::to_vec_pretty(&fresh)?;
                atomic_write_bytes(&path, &bytes)?;
                Ok(fresh)
            }
        }
    }

    pub fn record_api_usage_entry(
        &self,
        account_id: &str,
        model: &str,
        tokens: ApiUsageTokens,
        now: Option<DateTime<Utc>>,
    ) -> Result<ApiUsageReport> {
        let _guard = API_USAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut report = self.load_api_usage_resilient_unlocked()?;
        let ts = now.unwrap_or_else(Utc::now).to_rfc3339();

        if let Some(existing) = report
            .rows
            .iter_mut()
            .find(|r| r.account_id == account_id && r.model == model)
        {
            existing.requests = existing.requests.saturating_add(1);
            existing.tokens.input_tokens = existing
                .tokens
                .input_tokens
                .saturating_add(tokens.input_tokens);
            existing.tokens.cache_read_tokens = existing
                .tokens
                .cache_read_tokens
                .saturating_add(tokens.cache_read_tokens);
            existing.tokens.output_tokens = existing
                .tokens
                .output_tokens
                .saturating_add(tokens.output_tokens);
            existing.last_used_at = ts.clone();
        } else {
            report.rows.push(ApiUsageRow {
                account_id: account_id.to_string(),
                model: model.to_string(),
                requests: 1,
                tokens,
                last_used_at: ts.clone(),
            });
        }

        if report.rows.len() > MAX_API_USAGE_ROWS {
            report.rows.sort_by(|a, b| {
                let pa = DateTime::parse_from_rfc3339(&a.last_used_at).ok();
                let pb = DateTime::parse_from_rfc3339(&b.last_used_at).ok();
                let primary = match (pa, pb) {
                    (Some(ta), Some(tb)) => tb.cmp(&ta),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => b.last_used_at.cmp(&a.last_used_at),
                };
                primary
                    .then_with(|| a.account_id.cmp(&b.account_id))
                    .then_with(|| a.model.cmp(&b.model))
            });
            report.rows.truncate(MAX_API_USAGE_ROWS);
        }

        let mut total_requests = 0u64;
        let mut total_tokens = ApiUsageTokens::default();
        for row in &report.rows {
            total_requests = total_requests.saturating_add(row.requests);
            total_tokens.input_tokens = total_tokens
                .input_tokens
                .saturating_add(row.tokens.input_tokens);
            total_tokens.cache_read_tokens = total_tokens
                .cache_read_tokens
                .saturating_add(row.tokens.cache_read_tokens);
            total_tokens.output_tokens = total_tokens
                .output_tokens
                .saturating_add(row.tokens.output_tokens);
        }

        report.version = 1;
        report.updated_at = ts;
        report.total_requests = total_requests;
        report.total = total_tokens;

        let bytes = serde_json::to_vec_pretty(&report)?;
        atomic_write_bytes(&self.api_usage_path(), &bytes)?;
        Ok(report)
    }

    pub fn append_auto_prime_log(&self, line: &str) -> Result<()> {
        let _guard = PRIME_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        fs::create_dir_all(&self.root)?;
        let log_path = self.auto_prime_log_path();
        if let Ok(meta) = fs::metadata(&log_path) {
            if meta.len() >= AUTO_PRIME_LOG_ROTATE_BYTES {
                let _ = atomic_move_file(&log_path, &self.auto_prime_log_backup_path());
            }
        }
        let normalized: std::borrow::Cow<'_, str> = if line.chars().any(char::is_control) {
            std::borrow::Cow::Owned(
                line.chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(line)
        };
        let sanitized = crate::redact::redact_sensitive_text(normalized.as_ref());
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        writeln!(file, "{sanitized}")?;
        file.flush()?;
        Ok(())
    }
}

pub(crate) fn read_file_bytes_retry(path: &Path) -> Result<Option<Vec<u8>>> {
    for attempt in 0..=3 {
        match fs::read(path) {
            Ok(bytes) => return Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 3 => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read '{}'", path.display()));
            }
        }
    }
    unreachable!()
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn atomic_move_file(src: &Path, dst: &Path) -> Result<()> {
    let src_w = to_wide_null(src);
    let dst_w = to_wide_null(dst);
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    for attempt in 0..=3 {
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_SHARING_VIOLATION && attempt < 3 {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        return Err(std::io::Error::from_raw_os_error(err as i32)).with_context(|| {
            format!(
                "MoveFileExW failed moving '{}' to '{}' (win32 error {})",
                src.display(),
                dst.display(),
                err
            )
        });
    }
    unreachable!()
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("Target path has no parent directory")?;
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("temp");
    let tmp_path = parent.join(format!("{file_name}.{}.tmp", Uuid::new_v4()));

    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        atomic_move_file(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Atomically writes secret bytes via a private-ACL temp file (`prepare_private_file`)
/// created before any secret bytes touch disk, guarding both temp and destination against
/// NTFS reparse points / non-regular targets.
pub fn atomic_write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("Target path has no parent directory")?;
    fs::create_dir_all(parent)?;

    let parent_meta = fs::symlink_metadata(parent)?;
    if !parent_meta.file_type().is_dir()
        || (parent_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        anyhow::bail!("Refusing private write under non-directory or reparse-point parent");
    }

    match fs::symlink_metadata(path) {
        Ok(dest_meta) => {
            if !dest_meta.file_type().is_file()
                || (dest_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                anyhow::bail!("Refusing to overwrite non-file or reparse-point destination");
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp_path = parent.join(format!("{file_name}.{}.tmp", Uuid::new_v4()));

    match fs::symlink_metadata(&tmp_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Ok(_) => anyhow::bail!("Temporary private file unexpectedly already exists"),
        Err(err) => return Err(err.into()),
    }

    let write_result = (|| -> Result<()> {
        crate::ops_store::privacy::prepare_private_file(&tmp_path)
            .context("Failed to prepare private-ACL temporary file")?;
        let tmp_meta = fs::symlink_metadata(&tmp_path)?;
        if !tmp_meta.file_type().is_file()
            || (tmp_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            anyhow::bail!("Temporary private file became unsafe before write");
        }

        let mut file = OpenOptions::new().write(true).truncate(true).open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        atomic_move_file(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

pub fn normalize_stored_state(state: &mut StoredState) {
    state.version = 1;
    normalize_proxy_config(&mut state.proxy_config);

    let mut seen_codex_ids = HashSet::new();
    state.codex_accounts.retain(|acc| {
        validate_account_id(&acc.id).is_ok() && seen_codex_ids.insert(acc.id.clone())
    });

    for account in &mut state.codex_accounts {
        account.email = crate::models::normalize_optional_email(account.email.as_deref());
        if account.state == AccountState::Active {
            account.state = AccountState::Idle;
        }
        if let Some(ref mut lock) = account.weekly_lock {
            lock.remaining_threshold = lock.remaining_threshold.clamp(1, 99);
        }
    }
    state
        .codex_accounts
        .sort_by_key(|acc| if acc.order == 0 { u32::MAX } else { acc.order });
    for (idx, account) in state.codex_accounts.iter_mut().enumerate() {
        account.order = (idx + 1) as u32;
    }

    let mut seen_agy_ids = HashSet::new();
    state.antigravity_accounts.retain(|acc| {
        validate_account_id(&acc.id).is_ok() && seen_agy_ids.insert(acc.id.clone())
    });

    for account in &mut state.antigravity_accounts {
        if account.state == AccountState::Active {
            account.state = AccountState::Idle;
        }
        account.email = account.email.trim().to_lowercase();
        if account.name.trim().is_empty() {
            account.name = account.email.clone();
        } else {
            account.name = account.name.trim().to_string();
        }
        if account.initials.trim().is_empty() {
            account.initials = compute_initials(&account.name);
        }
    }

    if let Some(ref active_id) = state.active_antigravity_account_id {
        if validate_account_id(active_id).is_err()
            || !state
                .antigravity_accounts
                .iter()
                .any(|acc| &acc.id == active_id)
        {
            state.active_antigravity_account_id = None;
        }
    }

    state.model_registry.tool_id = ToolId::Codex;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::WeeklyLock;
    use chrono::Duration;

    fn temp_store(tag: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("aisw-store-{tag}-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        (dir, store)
    }

    #[test]
    fn atomic_write_bytes_overwrites_existing_file() {
        let (dir, _store) = temp_store("atomic");
        let target = dir.join("nested").join("data.bin");
        atomic_write_bytes(&target, b"first-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first-version");

        atomic_write_bytes(&target, b"second-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second-version");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_state_resilient_backs_up_corrupt_json_and_non_object_root() {
        let (dir, store) = temp_store("missing-state");
        let missing = store.load_state_resilient().unwrap();
        assert!(!missing.was_corrupt);
        assert!(missing.warnings.is_empty());
        assert!(missing.state.settings.auto_start_proxy);
        assert_eq!(missing.state.proxy_config.max_body_bytes, 67_108_864);
        assert_eq!(missing.state.proxy_config.port, 8783);
        let _ = fs::remove_dir_all(&dir);

        let (dir, store) = temp_store("corrupt-syntax");
        fs::write(store.state_path(), b"{ invalid json !!!").unwrap();

        let outcome = store.load_state_resilient().unwrap();
        assert!(outcome.was_corrupt);
        assert!(outcome.state.settings.auto_start_proxy);
        assert_eq!(outcome.state.proxy_config.max_body_bytes, 67_108_864);
        assert_eq!(outcome.warnings, vec![MSG22_CORRUPT_STATE.to_string()]);

        let has_backup = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                name.starts_with("state.corrupt.") && name.ends_with(".json")
            });
        assert!(has_backup);
        let _ = fs::remove_dir_all(&dir);

        let (dir2, store2) = temp_store("corrupt-array");
        fs::write(store2.state_path(), b"[1, 2, 3]").unwrap();
        let outcome2 = store2.load_state_resilient().unwrap();
        assert!(outcome2.was_corrupt);
        assert_eq!(outcome2.warnings, vec![MSG22_CORRUPT_STATE.to_string()]);
        let has_backup2 = fs::read_dir(&dir2)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with("state.corrupt."));
        assert!(has_backup2);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn load_state_resilient_normalizes_and_clamps_valid_json() {
        let (dir, store) = temp_store("normalize");
        let raw = serde_json::json!({
            "version": 1,
            "codexAccounts": [
                {
                    "id": "cdx_1",
                    "name": "Slot 1",
                    "isDefault": false,
                    "order": 9,
                    "state": "active",
                    "poolEnabled": true,
                    "weeklyLock": { "enabled": true, "remainingThreshold": 120, "locked": false },
                    "runtimeState": "coolingDown"
                },
                {
                    "id": "cdx_2",
                    "name": "Slot 2",
                    "isDefault": true,
                    "order": 2,
                    "state": "idle",
                    "poolEnabled": true
                }
            ],
            "antigravityAccounts": [
                {
                    "id": "agy_1",
                    "email": "  ALICE@Example.COM ",
                    "name": "",
                    "state": "active"
                }
            ],
            "activeAntigravityAccountId": "agy_1",
            "proxyConfig": {
                "port": 80,
                "maxBodyBytes": 999999999u64,
                "failoverRemainingPct": 42
            },
            "futureExtraKey": "ignored"
        });
        fs::write(store.state_path(), serde_json::to_vec(&raw).unwrap()).unwrap();

        let outcome = store.load_state_resilient().unwrap();
        assert!(!outcome.was_corrupt);
        assert!(outcome.warnings.is_empty());
        assert_eq!(outcome.state.proxy_config.port, 8783);
        assert_eq!(outcome.state.proxy_config.max_body_bytes, 67_108_864);
        assert_eq!(outcome.state.proxy_config.failover_remaining_pct, 5);
        assert_eq!(outcome.state.codex_accounts[0].id, "cdx_2");
        assert_eq!(outcome.state.codex_accounts[0].order, 1);
        assert_eq!(outcome.state.codex_accounts[1].id, "cdx_1");
        assert_eq!(outcome.state.codex_accounts[1].order, 2);
        assert_eq!(outcome.state.codex_accounts[1].state, AccountState::Idle);
        assert_eq!(
            outcome.state.codex_accounts[1].weekly_lock,
            Some(WeeklyLock {
                enabled: true,
                remaining_threshold: 99,
                locked: false
            })
        );
        assert_eq!(outcome.state.antigravity_accounts[0].state, AccountState::Idle);
        assert_eq!(outcome.state.antigravity_accounts[0].email, "alice@example.com");
        assert_eq!(outcome.state.antigravity_accounts[0].initials, "AL");

        // Saving must not persist `"active"` or `runtimeState`.
        store.save_state(&outcome.state).unwrap();
        let saved_text = fs::read_to_string(store.state_path()).unwrap();
        assert!(!saved_text.contains("runtimeState"));
        assert!(!saved_text.contains("\"active\""));

        // Under-min maxBodyBytes (e.g., 100) falls back cleanly to 64 MiB default without corrupt warning.
        let under_min = serde_json::json!({
            "version": 1,
            "codexAccounts": [
                {
                    "id": "cdx_under",
                    "name": "Under Min",
                    "isDefault": false,
                    "order": 1,
                    "state": "active",
                    "poolEnabled": true
                }
            ],
            "proxyConfig": {
                "port": 80,
                "maxBodyBytes": 100u64,
                "failoverRemainingPct": 10
            }
        });
        fs::write(store.state_path(), serde_json::to_vec(&under_min).unwrap()).unwrap();
        let under_outcome = store.load_state_resilient().unwrap();
        assert!(!under_outcome.was_corrupt);
        assert!(under_outcome.warnings.is_empty());
        assert_eq!(under_outcome.state.proxy_config.port, 8783);
        assert_eq!(under_outcome.state.proxy_config.max_body_bytes, 67_108_864);
        assert_eq!(under_outcome.state.codex_accounts[0].state, AccountState::Idle);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_usage_recovers_from_corrupt_and_caps_500_rows_recomputing_totals() {
        let (dir, store) = temp_store("api-usage");
        fs::write(store.api_usage_path(), b"not-json").unwrap();
        let recovered = store.load_api_usage_resilient().unwrap();
        assert_eq!(recovered.version, 1);
        assert_eq!(recovered.total_requests, 0);
        let has_corrupt_backup = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with("api_usage.corrupt."));
        assert!(has_corrupt_backup);

        // Seed 500 existing rows directly, then record a 501st row to verify oldest eviction & total recomputation.
        let base_time = DateTime::parse_from_rfc3339("2026-12-16T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut seeded_rows = Vec::new();
        for i in 0..500 {
            let ts = (base_time + Duration::seconds(i as i64)).to_rfc3339();
            seeded_rows.push(ApiUsageRow {
                account_id: format!("acc_{i}"),
                model: "gpt-5.3-codex".into(),
                requests: 1,
                tokens: ApiUsageTokens {
                    input_tokens: 100,
                    cache_read_tokens: 20,
                    output_tokens: 10,
                },
                last_used_at: ts,
            });
        }
        let seeded = ApiUsageReport {
            version: 1,
            updated_at: base_time.to_rfc3339(),
            total_requests: 500,
            total: ApiUsageTokens {
                input_tokens: 50_000,
                cache_read_tokens: 10_000,
                output_tokens: 5_000,
            },
            rows: seeded_rows,
        };
        atomic_write_bytes(&store.api_usage_path(), &serde_json::to_vec(&seeded).unwrap()).unwrap();

        let newest_ts = base_time + Duration::seconds(1000);
        let updated = store
            .record_api_usage_entry(
                "acc_new",
                "gpt-5.4",
                ApiUsageTokens {
                    input_tokens: 200,
                    cache_read_tokens: 50,
                    output_tokens: 40,
                },
                Some(newest_ts),
            )
            .unwrap();

        assert_eq!(updated.rows.len(), MAX_API_USAGE_ROWS);
        assert!(updated.rows.iter().all(|r| r.account_id != "acc_0"));
        assert_eq!(updated.rows[0].account_id, "acc_new");
        // Recomputed from 499*(100,20,10) + 1*(200,50,40) = (50100, 10030, 5030)
        assert_eq!(updated.total_requests, 500);
        assert_eq!(updated.total.input_tokens, 50_100);
        assert_eq!(updated.total.cache_read_tokens, 10_030);
        assert_eq!(updated.total.output_tokens, 5_030);

        // Recording again for the same (accountId, model) aggregates in place without increasing row count.
        let agg = store
            .record_api_usage_entry(
                "acc_new",
                "gpt-5.4",
                ApiUsageTokens {
                    input_tokens: 100,
                    cache_read_tokens: 25,
                    output_tokens: 15,
                },
                Some(newest_ts + Duration::seconds(5)),
            )
            .unwrap();
        assert_eq!(agg.rows.len(), MAX_API_USAGE_ROWS);
        assert_eq!(agg.rows[0].requests, 2);
        assert_eq!(agg.total_requests, 501);
        assert_eq!(agg.total.input_tokens, 50_200);

        // Unsupported version triggers corrupt backup & clean reset.
        atomic_write_bytes(
            &store.api_usage_path(),
            br#"{"version": 99, "rows": []}"#,
        )
        .unwrap();
        let bad_ver = store.load_api_usage_resilient().unwrap();
        assert_eq!(bad_ver.version, 1);
        assert!(bad_ver.rows.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_prime_log_rotates_to_dot_1_above_64kb() {
        let (dir, store) = temp_store("prime-log");
        let big_line = "2026-12-16T00:00:00Z | cdx_1 | D2 | ".to_string() + &"x".repeat(65_500);
        store.append_auto_prime_log(&big_line).unwrap();
        assert!(store.auto_prime_log_path().exists());
        assert!(!store.auto_prime_log_backup_path().exists());

        store
            .append_auto_prime_log("2026-12-16T00:00:05Z | cdx_1 | D3 | ok")
            .unwrap();
        assert!(store.auto_prime_log_backup_path().exists());
        let current = fs::read_to_string(store.auto_prime_log_path()).unwrap();
        assert!(current.contains("D3 | ok"));
        assert!(current.len() < 1024);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_files_propagate_error_without_wiping_or_creating_corrupt_backup() {
        use std::ptr;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        struct HandleClose(HANDLE);
        impl Drop for HandleClose {
            fn drop(&mut self) {
                if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                    unsafe {
                        CloseHandle(self.0);
                    }
                }
            }
        }

        // 1. Directory at state.json / api_usage.json triggers PermissionDenied on Windows fs::read.
        let (dir_perm, store_perm) = temp_store("perm-denied");
        fs::create_dir_all(store_perm.state_path()).unwrap();
        fs::create_dir_all(store_perm.api_usage_path()).unwrap();

        let state_err = store_perm.load_state_resilient().unwrap_err();
        let state_io = state_err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(state_io.kind(), ErrorKind::PermissionDenied);
        let usage_err = store_perm.load_api_usage_resilient().unwrap_err();
        let usage_io = usage_err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(usage_io.kind(), ErrorKind::PermissionDenied);

        let has_any_corrupt = fs::read_dir(&dir_perm)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt."));
        assert!(!has_any_corrupt);
        let _ = fs::remove_dir_all(&dir_perm);

        // 2. Exclusive sharing lock on state.json / api_usage.json prevents read and never wipes data.
        let (dir_lock, store_lock) = temp_store("locked-read");
        fs::write(store_lock.state_path(), br#"{"version":1}"#).unwrap();
        fs::write(store_lock.api_usage_path(), br#"{"version":1}"#).unwrap();
        let state_w = to_wide_null(&store_lock.state_path());
        let usage_w = to_wide_null(&store_lock.api_usage_path());
        let h_state = unsafe {
            CreateFileW(
                state_w.as_ptr(),
                GENERIC_READ,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        assert_ne!(h_state, INVALID_HANDLE_VALUE);
        let state_guard = HandleClose(h_state);
        assert!(store_lock.load_state_resilient().is_err());
        drop(state_guard);
        assert_eq!(fs::read(store_lock.state_path()).unwrap(), br#"{"version":1}"#);

        let h_usage = unsafe {
            CreateFileW(
                usage_w.as_ptr(),
                GENERIC_READ,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        assert_ne!(h_usage, INVALID_HANDLE_VALUE);
        let usage_guard = HandleClose(h_usage);
        assert!(store_lock.load_api_usage_resilient().is_err());
        drop(usage_guard);
        assert_eq!(
            fs::read(store_lock.api_usage_path()).unwrap(),
            br#"{"version":1}"#
        );
        let _ = fs::remove_dir_all(&dir_lock);

        // 3. Corrupt JSON where backup move fails (no FILE_SHARE_DELETE) must NOT overwrite primary file.
        let (dir_move_fail, store_move_fail) = temp_store("corrupt-backup-fail");
        let corrupt_payload = b"{ broken json !!!";
        fs::write(store_move_fail.state_path(), corrupt_payload).unwrap();
        let move_w = to_wide_null(&store_move_fail.state_path());
        let h_no_delete = unsafe {
            CreateFileW(
                move_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        assert_ne!(h_no_delete, INVALID_HANDLE_VALUE);
        let no_delete_guard = HandleClose(h_no_delete);
        assert!(store_move_fail.load_state_resilient().is_err());
        drop(no_delete_guard);
        assert_eq!(
            fs::read(store_move_fail.state_path()).unwrap(),
            corrupt_payload
        );
        let _ = fs::remove_dir_all(&dir_move_fail);
    }

    #[test]
    fn record_api_usage_entry_sorts_strictly_with_mixed_valid_and_invalid_timestamps() {
        let (dir, store) = temp_store("usage-strict-sort");
        let base_time = DateTime::parse_from_rfc3339("2026-12-16T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let mut rows = Vec::new();
        // Mix invalid/empty strings (which lexically compare greater than '2') with valid RFC3339 rows.
        for i in 0..10 {
            rows.push(ApiUsageRow {
                account_id: format!("bad_{i}"),
                model: "gpt-5.4".into(),
                requests: 1,
                tokens: ApiUsageTokens::default(),
                last_used_at: if i % 2 == 0 {
                    "zzz-invalid-timestamp".into()
                } else {
                    String::new()
                },
            });
        }
        for i in 0..495 {
            let ts = (base_time + Duration::seconds(i as i64)).to_rfc3339();
            rows.push(ApiUsageRow {
                account_id: format!("ok_{i:03}"),
                model: if i % 2 == 0 {
                    "gpt-5.3-codex".into()
                } else {
                    "gpt-5.4".into()
                },
                requests: 1,
                tokens: ApiUsageTokens {
                    input_tokens: 10,
                    cache_read_tokens: 0,
                    output_tokens: 5,
                },
                last_used_at: ts,
            });
        }
        let report = ApiUsageReport {
            version: 1,
            updated_at: base_time.to_rfc3339(),
            total_requests: rows.len() as u64,
            total: ApiUsageTokens::default(),
            rows,
        };
        atomic_write_bytes(
            &store.api_usage_path(),
            &serde_json::to_vec(&report).unwrap(),
        )
        .unwrap();

        let updated = store
            .record_api_usage_entry(
                "ok_newest",
                "gpt-5.4",
                ApiUsageTokens {
                    input_tokens: 1,
                    cache_read_tokens: 0,
                    output_tokens: 1,
                },
                Some(base_time + Duration::seconds(999)),
            )
            .unwrap();

        assert_eq!(updated.rows.len(), MAX_API_USAGE_ROWS);
        assert_eq!(updated.rows[0].account_id, "ok_newest");
        // All 495 valid rows + ok_newest = 496 valid rows must be kept ahead of invalid rows;
        // 6 invalid rows are evicted so only 4 invalid rows remain at the very tail, with valid rows intact.
        let valid_kept = updated
            .rows
            .iter()
            .filter(|r| r.account_id.starts_with("ok_"))
            .count();
        assert_eq!(valid_kept, 496);
        assert!(updated.rows[496..]
            .iter()
            .all(|r| r.account_id.starts_with("bad_")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_dir_and_normalize_reject_traversal_and_deduplicate_ids() {
        let (dir, store) = temp_store("account-id-sec");
        assert!(store.account_dir(&ToolId::Codex, "../evil").is_err());
        assert!(store.account_dir(&ToolId::Codex, r"a\b").is_err());
        assert!(store.antigravity_cred_path("../evil").is_err());
        let valid = store.account_dir(&ToolId::Codex, "cdx_1234").unwrap();
        assert_eq!(valid.parent(), Some(store.tool_accounts_root(&ToolId::Codex).as_path()));

        let mut state = StoredState {
            codex_accounts: vec![
                StoredCodexAccount {
                    id: "../bad".into(),
                    name: "Bad".into(),
                    email: Some("bad@example.com".into()),
                    plan: None,
                    is_default: false,
                    order: 1,
                    state: AccountState::Idle,
                    pool_enabled: true,
                    weekly_lock: None,
                    quota: None,
                    last_used_at: None,
                },
                StoredCodexAccount {
                    id: "cdx_a".into(),
                    name: "First A".into(),
                    email: Some("  First.A@Example.COM ".into()),
                    plan: None,
                    is_default: false,
                    order: 5,
                    state: AccountState::Idle,
                    pool_enabled: true,
                    weekly_lock: None,
                    quota: None,
                    last_used_at: None,
                },
                StoredCodexAccount {
                    id: "cdx_a".into(),
                    name: "Duplicate A".into(),
                    email: None,
                    plan: None,
                    is_default: false,
                    order: 1,
                    state: AccountState::Idle,
                    pool_enabled: false,
                    weekly_lock: None,
                    quota: None,
                    last_used_at: None,
                },
            ],
            antigravity_accounts: vec![
                AntigravityAccount {
                    id: r"agy\escape".into(),
                    email: "bad@example.com".into(),
                    name: "".into(),
                    initials: "".into(),
                    plan: None,
                    state: AccountState::Idle,
                    quota: None,
                    last_used_at: None,
                },
                AntigravityAccount {
                    id: "agy_11112222".into(),
                    email: "FIRST@Example.com".into(),
                    name: "".into(),
                    initials: "".into(),
                    plan: None,
                    state: AccountState::Idle,
                    quota: None,
                    last_used_at: None,
                },
                AntigravityAccount {
                    id: "agy_11112222".into(),
                    email: "dup@example.com".into(),
                    name: "Dup".into(),
                    initials: "DU".into(),
                    plan: None,
                    state: AccountState::Idle,
                    quota: None,
                    last_used_at: None,
                },
            ],
            active_antigravity_account_id: Some(r"agy\escape".into()),
            ..Default::default()
        };

        normalize_stored_state(&mut state);
        assert_eq!(state.codex_accounts.len(), 1);
        assert_eq!(state.codex_accounts[0].id, "cdx_a");
        assert_eq!(state.codex_accounts[0].name, "First A");
        assert_eq!(
            state.codex_accounts[0].email.as_deref(),
            Some("first.a@example.com")
        );
        assert_eq!(state.codex_accounts[0].order, 1);

        state.codex_accounts[0].email = Some("bad\nemail@example.com".into());
        normalize_stored_state(&mut state);
        assert_eq!(state.codex_accounts[0].email, None);

        assert_eq!(state.antigravity_accounts.len(), 1);
        assert_eq!(state.antigravity_accounts[0].id, "agy_11112222");
        assert_eq!(state.antigravity_accounts[0].name, "first@example.com");
        assert_eq!(state.active_antigravity_account_id, None);

        // append_auto_prime_log must strip ANSI escape, control chars, and redact sensitive secrets.
        store
            .append_auto_prime_log("2026-12-16 | cdx_1 | D1 | ok Authorization: Bearer secret_jwt aisw_Secret1234\x1b[31m\r\n\0\x07end")
            .unwrap();
        let logged = fs::read_to_string(store.auto_prime_log_path()).unwrap();
        let line = logged.trim_end_matches(['\r', '\n']);
        assert!(!line.chars().any(char::is_control));
        assert!(!line.contains('\x1b'));
        assert!(!line.contains("secret_jwt"));
        assert!(!line.contains("Secret1234"));
        assert!(line.contains("Authorization: [REDACTED]"));
        assert!(line.contains("aisw_[REDACTED]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_auto_prime_log_redacts_secrets_split_by_control_chars() {
        let (dir, store) = temp_store("prime-log-control-chars");
        for payload in [
            "Authorization:\rBearer\x0bsk-secret",
            "Bearer\rsk-secret",
            "api_key=\x00secret_val\x1b[31m",
        ] {
            store.append_auto_prime_log(payload).unwrap();
        }
        let logged = fs::read_to_string(store.auto_prime_log_path()).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in &lines {
            assert!(!line.chars().any(char::is_control));
            assert!(!line.contains("sk-secret"));
            assert!(!line.contains("secret_val"));
        }
        assert!(lines[0].contains("Authorization: [REDACTED]"));
        assert!(lines[1].contains("Bearer [REDACTED]"));
        assert!(lines[2].contains("api_key="));
        assert!(lines[2].contains("[REDACTED]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_state_resilient_keeps_tolerant_proxy_config_without_msg22_and_writes_private_dpapi() {
        let (dir, store) = temp_store("proxy-config-tolerant");
        let malformed_proxy_fields = serde_json::json!({
            "version": 1,
            "proxyConfig": {
                "allowLan": "yes",
                "bindHost": "0.0.0.0",
                "port": 70000,
                "maxBodyBytes": "bad",
                "extraKeys": [
                    {
                        "id": "pkey_a1b2c3d4",
                        "name": "  Office PC  ",
                        "keyLast4": "99Zz",
                        "enabled": "not-a-bool",
                        "createdAt": "bad-date"
                    },
                    {
                        "id": "invalid_id",
                        "name": "Dropped",
                        "keyLast4": "1111",
                        "enabled": true
                    }
                ]
            }
        });
        atomic_write_bytes(
            &store.state_path(),
            serde_json::to_string_pretty(&malformed_proxy_fields)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();

        let outcome = store.load_state_resilient().unwrap();
        assert!(!outcome.was_corrupt);
        assert!(outcome.warnings.is_empty());
        assert!(!outcome.state.proxy_config.allow_lan);
        assert_eq!(outcome.state.proxy_config.bind_host, "127.0.0.1");
        assert_eq!(outcome.state.proxy_config.extra_keys.len(), 1);
        assert_eq!(outcome.state.proxy_config.extra_keys[0].name, "Office PC");
        assert!(!outcome.state.proxy_config.extra_keys[0].enabled);
        assert_eq!(outcome.state.proxy_config.extra_keys[0].created_at, "");

        let target = store.proxy_keys_path();
        atomic_write_private_bytes(&target, b"cipher-v1").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"cipher-v1");
        atomic_write_private_bytes(&target, b"cipher-v2").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"cipher-v2");

        // Directory destination must be rejected safely.
        let dir_target = dir.join("subdir");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(atomic_write_private_bytes(&dir_target, b"nope").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
