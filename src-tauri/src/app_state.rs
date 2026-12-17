use crate::login_watch::{
    run_agy_login_watcher, run_codex_login_watcher, scan_orphan_profile_dirs, AgyAuthLockGuard,
    AgyLoginWatchJob, CodexLoginLockGuard, CodexLoginWatchJob, LoginProcessBackend,
    LoginWatchDeps, RealLoginProcessBackend, DEFAULT_LOGIN_POLL_INTERVAL,
    DEFAULT_LOGIN_WATCH_TIMEOUT,
};
use crate::models::{
    compute_initials, extract_semver_string, is_version_outdated, validate_account_id,
    validate_account_name, validate_failover_pct, validate_max_body_mb, validate_proxy_port,
    validate_weekly_threshold, AccountState, AppEventSink, AppSnapshot, AppTab, BinaryPathPatch,
    CliSetupInfo, CliSetupSource, DeleteAccountRequest, DeleteOrphanRequest, EmptyResponse,
    ErrorCode, ErrorPayload, FailoverReason, ImportDefaultCodexRequest, LoginStartedResponse,
    NavigateTabEvent, OrphanScanResponse, PrimeNowAcceptedResponse, ProxyServerState,
    RefreshAccountRequest, RefreshAllRequest, RenameAccountRequest, RevealProxyKeyResponse,
    RotateProxyKeyResponse, SetFailoverRequest, SetPoolEnabledRequest, SetWeeklyLockRequest,
    StartAgyLoginMode, StartAgyLoginRequest, StartCodexLoginMode, StartCodexLoginRequest,
    StoredCodexAccount, SwapAntigravityRequest, SwapAntigravityResponse, ToolId,
    ToolSetupsSnapshot, UpdateCliRequest, UpdateCliResponse, UpdateSettingsRequest, WeeklyLock,
    WindowControlAction, WindowControlRequest, MSG17_CREDENTIAL_STORE, MSG20_NOT_FOUND,
    MSG30_CLI_UPDATE_BUSY,
};
use crate::platform::{
    cli,
    filesystem::{
        create_directory_junction, ensure_private_dir, is_reparse_point, safe_remove_dir_tree,
        scan_dir_stats_no_follow,
    },
    startup,
    vault::{load_or_init_proxy_key, read_proxy_key, restore_proxy_key_bytes, rotate_proxy_key},
    AntigravityManualStatus, CLI_UPDATE_TIMEOUT,
};
#[cfg(target_os = "macos")]
use crate::platform::{manual_update_hint, CodexInstallSource};
#[cfg(windows)]
use crate::platform::vault::{load_agy_cred_dpapi, save_agy_cred_dpapi};
use crate::platform::vault::{ProxyKeyLoaded, RotatedProxyKey};
use crate::prime::{run_prime_now_job, PrimeJobDeps, PrimeLockGuard, PrimeNowJob, PrimeTimingConfig};
use crate::proxy::{ProxyRouterState, ProxyServerHandle};
use crate::quota::{
    discover_codex_models_sync, fetch_codex_latest_version, run_quota_tick, AgyCliBackend,
    QuotaTrigger, RealAgyCliBackend, SingleRefreshStatus, WorkerQuotaTickPayload,
};
use crate::refresh::read_codex_auth_info;
#[cfg(windows)]
use crate::runtime::upsert_antigravity_account;
use crate::runtime::{
    build_app_snapshot, build_no_redirect_http_client, default_codex_config_path,
    emit_snapshot_and_tray, resolve_codex_config_dir, sync_serving_account, ActiveAgyAuth,
    AgyAuthKind, AppLocks, ProxyRuntimeState,
};
use crate::store::{Store, StoredState};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

pub trait CliDetectBackend: Send + Sync {
    fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot;
}

#[derive(Default)]
pub struct RealCliDetectBackend;

impl CliDetectBackend for RealCliDetectBackend {
    fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
        cli::detect_cli_setups(existing)
    }
}

pub trait CliUpdateBackend: Send + Sync {
    fn update_codex(&self, codex_binary_path: Option<&Path>) -> Result<(), ErrorPayload>;
    fn update_agy(&self, agy_binary_path: &Path) -> Result<(), ErrorPayload>;
    fn discover_codex_models(&self, codex_binary_path: &Path) -> Option<Vec<String>>;
}

#[derive(Default)]
pub struct RealCliUpdateBackend;

impl CliUpdateBackend for RealCliUpdateBackend {
    fn update_codex(&self, codex_binary_path: Option<&Path>) -> Result<(), ErrorPayload> {
        cli::run_codex_npm_update(codex_binary_path, CLI_UPDATE_TIMEOUT)
    }

    fn update_agy(&self, agy_binary_path: &Path) -> Result<(), ErrorPayload> {
        cli::run_agy_cli_update(agy_binary_path, CLI_UPDATE_TIMEOUT)
    }

    fn discover_codex_models(&self, codex_binary_path: &Path) -> Option<Vec<String>> {
        discover_codex_models_sync(codex_binary_path)
    }
}

struct CliUpdateLockGuard<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
}

impl<'a> CliUpdateLockGuard<'a> {
    fn try_acquire(locks: &'a AppLocks, tool_id: ToolId) -> Result<Self, ErrorPayload> {
        let flag = &locks.cli_update_in_flight[AppLocks::tool_index(tool_id)];
        if flag
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ErrorPayload::new(
                ErrorCode::ErrConflict,
                MSG30_CLI_UPDATE_BUSY,
            ));
        }
        Ok(Self { flag })
    }
}

impl Drop for CliUpdateLockGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

async fn wait_for_lock_release(
    notify: &Notify,
    deadline: tokio::time::Instant,
    is_released: impl Fn() -> bool,
) {
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_released() {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        if tokio::time::timeout(remaining, notified).await.is_err() {
            break;
        }
    }
}

pub trait StartupRegistryBackend: Send + Sync {
    fn set_launch_on_startup(&self, enabled: bool) -> Result<(), ErrorPayload>;
}

#[derive(Default)]
pub struct RealStartupRegistryBackend;

impl StartupRegistryBackend for RealStartupRegistryBackend {
    fn set_launch_on_startup(&self, enabled: bool) -> Result<(), ErrorPayload> {
        startup::set_launch_on_startup(enabled)
    }
}

pub trait ProxyKeyVaultBackend: Send + Sync {
    fn load_or_init(&self, store: &Store) -> Result<ProxyKeyLoaded, ErrorPayload>;
    fn read(&self, store: &Store) -> Result<String, ErrorPayload>;
    fn rotate(&self, store: &Store) -> Result<RotatedProxyKey, ErrorPayload>;
    fn restore(&self, store: &Store, prev: Option<&[u8]>) -> Result<(), ErrorPayload>;
}

#[derive(Default)]
pub struct RealProxyKeyVaultBackend;

impl ProxyKeyVaultBackend for RealProxyKeyVaultBackend {
    fn load_or_init(&self, store: &Store) -> Result<ProxyKeyLoaded, ErrorPayload> {
        load_or_init_proxy_key(store)
    }
    fn read(&self, store: &Store) -> Result<String, ErrorPayload> {
        read_proxy_key(store)
    }
    fn rotate(&self, store: &Store) -> Result<RotatedProxyKey, ErrorPayload> {
        rotate_proxy_key(store)
    }
    fn restore(&self, store: &Store, prev: Option<&[u8]>) -> Result<(), ErrorPayload> {
        restore_proxy_key_bytes(store, prev)
    }
}

fn is_safe_codex_junction_source(
    src_sub: &Path,
    prep_dir: &Path,
    accounts_root: &Path,
) -> std::io::Result<bool> {
    let meta = match fs::symlink_metadata(src_sub) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() || is_reparse_point(src_sub)? {
        return Ok(false);
    }
    let canon_src = fs::canonicalize(src_sub)?;
    let canon_prep = fs::canonicalize(prep_dir)?;
    let canon_accounts = fs::canonicalize(accounts_root)?;
    #[cfg(windows)]
    {
        let src_s = canon_src.to_string_lossy().to_ascii_lowercase();
        let prep_s = canon_prep.to_string_lossy().to_ascii_lowercase();
        let acc_s = canon_accounts.to_string_lossy().to_ascii_lowercase();
        let p_src = Path::new(&src_s);
        let p_prep = Path::new(&prep_s);
        let p_accounts = Path::new(&acc_s);
        Ok(!(p_src.starts_with(p_accounts)
            || p_prep.starts_with(p_src)
            || p_src.starts_with(p_prep)))
    }
    #[cfg(not(windows))]
    {
        Ok(!(canon_src.starts_with(&canon_accounts)
            || canon_prep.starts_with(&canon_src)
            || canon_src.starts_with(&canon_prep)))
    }
}

fn sync_runtime_config_from_state(
    runtime: &ProxyRuntimeState,
    state: &StoredState,
    warnings: &[String],
) {
    runtime.port.store(state.proxy_config.port, Ordering::Release);
    runtime
        .max_body_bytes
        .store(state.proxy_config.max_body_bytes as usize, Ordering::Release);
    runtime
        .failover_remaining_pct
        .store(state.proxy_config.failover_remaining_pct, Ordering::Release);
    runtime
        .minimize_to_tray_on_close
        .store(state.settings.minimize_to_tray_on_close, Ordering::Release);
    *runtime
        .model_registry
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = state.model_registry.models.clone();
    *runtime
        .startup_warnings
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = warnings.to_vec();
}

pub struct AppController {
    pub store: Store,
    pub ops: Arc<crate::ops::OpsRuntime>,
    pub recovery: crate::recovery::Recovery,
    pub ops_account_lock: tokio::sync::Mutex<()>,
    pub diagnostics: crate::diagnostics::Diagnostics,
    pub diagnostic_backend: Option<Arc<dyn crate::diagnostics::DiagnosticBackend>>,
    pub runtime: Arc<ProxyRuntimeState>,
    pub locks: Arc<AppLocks>,
    pub sink: Arc<dyn AppEventSink>,
    pub proxy_handle: Arc<tokio::sync::RwLock<Option<ProxyServerHandle>>>,
    pub(crate) proxy_control_lock: tokio::sync::Mutex<()>,
    pub rotate_key_lock: tokio::sync::Mutex<()>,
    pub startup_warnings: std::sync::Mutex<Vec<String>>,
    pub agy_backend: Arc<dyn AgyCliBackend>,
    pub proc_backend: Arc<dyn LoginProcessBackend>,
    pub startup_backend: Arc<dyn StartupRegistryBackend>,
    pub vault_backend: Arc<dyn ProxyKeyVaultBackend>,
    pub cli_detect_backend: Arc<dyn CliDetectBackend>,
    pub cli_update_backend: Arc<dyn CliUpdateBackend>,
    background_workers: std::sync::Mutex<Vec<tauri::async_runtime::JoinHandle<()>>>,
    telemetry_worker: std::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
    shutdown_lock: tokio::sync::Mutex<bool>,
    shutdown_complete: std::sync::atomic::AtomicBool,
}

impl AppController {
    pub fn new(store: Store, sink: Arc<dyn AppEventSink>) -> Self {
        let (state, initial_warnings, state_loaded) = match store.load_state_resilient() {
            Ok(outcome) => (outcome.state, outcome.warnings, true),
            Err(_) => (StoredState::default(), Vec::new(), false),
        };
        let ops = Arc::new(crate::ops::OpsRuntime::new(
            &store,
            state_loaded.then_some(&state),
        ));
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, String::new()));
        let proxy_handle = Arc::new(tokio::sync::RwLock::new(None));
        Self {
            store,
            ops,
            recovery: crate::recovery::Recovery::default(),
            ops_account_lock: tokio::sync::Mutex::new(()),
            diagnostics: crate::diagnostics::Diagnostics::default(),
            diagnostic_backend: None,
            runtime,
            locks: Arc::new(AppLocks::default()),
            sink,
            proxy_handle,
            proxy_control_lock: tokio::sync::Mutex::new(()),
            rotate_key_lock: tokio::sync::Mutex::new(()),
            startup_warnings: std::sync::Mutex::new(initial_warnings),
            agy_backend: Arc::new(RealAgyCliBackend),
            proc_backend: Arc::new(RealLoginProcessBackend),
            startup_backend: Arc::new(RealStartupRegistryBackend),
            vault_backend: Arc::new(RealProxyKeyVaultBackend),
            cli_detect_backend: Arc::new(RealCliDetectBackend),
            cli_update_backend: Arc::new(RealCliUpdateBackend),
            background_workers: std::sync::Mutex::new(Vec::new()),
            telemetry_worker: std::sync::Mutex::new(None),
            shutdown_lock: tokio::sync::Mutex::new(false),
            shutdown_complete: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn with_startup_backend(mut self, backend: Arc<dyn StartupRegistryBackend>) -> Self {
        self.startup_backend = backend;
        self
    }

    pub fn is_shutdown_complete(&self) -> bool {
        self.shutdown_complete.load(Ordering::Acquire)
    }

    pub fn register_telemetry_worker(&self, handle: tauri::async_runtime::JoinHandle<()>) {
        if *self.runtime.subscribe_shutdown().borrow() {
            handle.abort();
            return;
        }
        let mut slot = self
            .telemetry_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *self.runtime.subscribe_shutdown().borrow() {
            handle.abort();
            return;
        }
        if let Some(previous) = slot.replace(handle) {
            previous.abort();
        }
    }

    pub fn register_background_worker(&self, handle: tauri::async_runtime::JoinHandle<()>) {
        if *self.runtime.subscribe_shutdown().borrow() {
            handle.abort();
            return;
        }
        let mut workers = self
            .background_workers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        workers.retain(|worker| !worker.inner().is_finished());
        if *self.runtime.subscribe_shutdown().borrow() {
            handle.abort();
            return;
        }
        workers.push(handle);
    }

    pub fn should_minimize_to_tray_on_close(&self) -> bool {
        self.runtime
            .minimize_to_tray_on_close
            .load(Ordering::Acquire)
    }

    async fn load_state_async(&self) -> Result<StoredState, ErrorPayload> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            store
                .load_state_resilient()
                .map(|o| o.state)
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?
    }

    async fn update_state_async<F, R>(&self, f: F) -> Result<R, anyhow::Error>
    where
        F: FnOnce(&mut StoredState) -> anyhow::Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.update_state(f))
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?
    }

    /// CMD-01: load_snapshot
    pub async fn load_snapshot(&self) -> Result<AppSnapshot, ErrorPayload> {
        let pre_warnings = std::mem::take(
            &mut *self
                .startup_warnings
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );

        #[cfg_attr(not(windows), allow(unused_mut))]
        let (mut state, mut warnings, proxy_key_ok) = {
            let _rot_guard = self.rotate_key_lock.lock().await;
            let store = self.store.clone();
            let runtime = Arc::clone(&self.runtime);
            let vault_backend = Arc::clone(&self.vault_backend);
            tokio::task::spawn_blocking(move || {
                let outcome = store
                    .load_state_resilient()
                    .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;
                let mut warnings = pre_warnings;
                for w in outcome.warnings {
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
                let mut state = outcome.state;

                // Initialize or read proxy-key.dpapi (graceful degrade on DPAPI error)
                let proxy_key_ok = match vault_backend.load_or_init(&store) {
                    Ok(loaded) => {
                        if state.proxy_config.key_last4 != loaded.key_last4
                            || state.proxy_config.key_prefix != loaded.key_prefix
                        {
                            let l4 = loaded.key_last4.clone();
                            let pref = loaded.key_prefix.clone();
                            let _ = store.update_state(|st| {
                                st.proxy_config.key_last4 = l4.clone();
                                st.proxy_config.key_prefix = pref.clone();
                                Ok(())
                            });
                            state.proxy_config.key_last4 = loaded.key_last4.clone();
                            state.proxy_config.key_prefix = loaded.key_prefix.clone();
                        }
                        runtime.set_api_key_secret(loaded.into_secret());
                        true
                    }
                    Err(err) => {
                        let msg = if err.message.trim().is_empty() {
                            MSG17_CREDENTIAL_STORE.to_string()
                        } else {
                            err.message
                        };
                        runtime.set_status(ProxyServerState::Errored, Some(msg.clone()));
                        if !warnings.contains(&msg) {
                            warnings.push(msg);
                        }
                        false
                    }
                };

                sync_runtime_config_from_state(&runtime, &state, &warnings);

                Ok::<(StoredState, Vec<String>, bool), ErrorPayload>((
                    state,
                    warnings,
                    proxy_key_ok,
                ))
            })
            .await
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??
        };

        if state.settings.auto_start_proxy && proxy_key_ok && !self.runtime.is_running() {
            if let Err(err) = self.start_proxy_internal(&state).await {
                self.runtime
                    .set_status(ProxyServerState::Errored, Some(err.message));
            }
        }

        let early_snap = build_app_snapshot(&state, &self.runtime, warnings.clone());
        self.sink.emit_snapshot_changed(&early_snap);
        self.sink.rebuild_tray();

        let store = self.store.clone();
        let runtime = Arc::clone(&self.runtime);
        let locks = Arc::clone(&self.locks);
        let agy_backend = Arc::clone(&self.agy_backend);
        let cli_detect_backend = Arc::clone(&self.cli_detect_backend);
        let (loaded_state, warnings) = tokio::task::spawn_blocking(move || {
            // Detect CLI setups
            let detected_setups = cli_detect_backend.detect(Some(&state.tool_setups));
            if detected_setups != state.tool_setups {
                let setups_clone = detected_setups.clone();
                if let Ok(updated) = store.update_state(|st| {
                    st.tool_setups = setups_clone;
                    Ok(st.clone())
                }) {
                    state = updated;
                }
            }

            // Self-heal missing Codex emails offline from local auth.json files
            let healed_codex_emails: Vec<(String, String)> = state
                .codex_accounts
                .iter()
                .filter(|acc| acc.email.is_none())
                .filter_map(|acc| {
                    let dir = resolve_codex_config_dir(&store, &state, acc).ok()?;
                    let email = read_codex_auth_info(&dir).and_then(|info| info.email.clone())?;
                    Some((acc.id.clone(), email))
                })
                .collect();
            if !healed_codex_emails.is_empty() {
                if let Ok(updated) = store.update_state(|st| {
                    for (acc_id, email) in &healed_codex_emails {
                        if let Some(acc) = st.codex_accounts.iter_mut().find(|a| &a.id == acc_id) {
                            if acc.email.is_none() {
                                acc.email = Some(email.clone());
                            }
                        }
                    }
                    Ok(st.clone())
                }) {
                    state = updated;
                }
            }

            // Sync Antigravity active session from agy CLI + Credential Manager on Windows only.
            // On macOS Antigravity runs in manual mode without touching Keychain.
            #[cfg(windows)]
            if state.tool_setups.antigravity.detected {
                if let Some(ref bin) = state.tool_setups.antigravity.binary_path {
                    let bin_path = PathBuf::from(bin);
                    match agy_backend.login_status(&bin_path) {
                        Ok(None) => {
                            if state.active_antigravity_account_id.is_some() {
                                if let Ok(updated) = store.update_state(|st| {
                                    st.active_antigravity_account_id = None;
                                    Ok(st.clone())
                                }) {
                                    state = updated;
                                }
                            }
                        }
                        Ok(Some(raw_email)) => {
                            let norm_email = raw_email.trim().to_ascii_lowercase();
                            let now = Utc::now().to_rfc3339();
                            let existing = state
                                .antigravity_accounts
                                .iter()
                                .find(|a| a.email.eq_ignore_ascii_case(&norm_email))
                                .cloned();
                            let needs_cred = existing.as_ref().is_none_or(|acc| {
                                acc.state == AccountState::NeedsLogin
                                    || store
                                        .antigravity_cred_path(&acc.id)
                                        .map(|p| !p.exists())
                                        .unwrap_or(true)
                            });

                            let cred_res = if needs_cred {
                                Some(agy_backend.cred_read())
                            } else {
                                None
                            };

                            if let Ok(updated) = store.update_state(|st| {
                                let acc_id = upsert_antigravity_account(st, &norm_email, &now);

                                if let Some(res) = cred_res {
                                    match res {
                                        Ok(Some(rec)) => {
                                            if save_agy_cred_dpapi(&store, &acc_id, &rec).is_ok() {
                                                if let Some(a) = st
                                                    .antigravity_accounts
                                                    .iter_mut()
                                                    .find(|a| a.id == acc_id)
                                                {
                                                    if a.state == AccountState::NeedsLogin {
                                                        a.state = AccountState::Idle;
                                                    }
                                                }
                                            } else if !warnings
                                                .contains(&MSG17_CREDENTIAL_STORE.to_string())
                                            {
                                                warnings.push(MSG17_CREDENTIAL_STORE.to_string());
                                            }
                                        }
                                        Ok(None) | Err(_) => {
                                            if !warnings
                                                .contains(&MSG17_CREDENTIAL_STORE.to_string())
                                            {
                                                warnings.push(MSG17_CREDENTIAL_STORE.to_string());
                                            }
                                            let missing_dpapi = store
                                                .antigravity_cred_path(&acc_id)
                                                .map(|p| !p.exists())
                                                .unwrap_or(true);
                                            if missing_dpapi {
                                                if let Some(a) = st
                                                    .antigravity_accounts
                                                    .iter_mut()
                                                    .find(|a| a.id == acc_id)
                                                {
                                                    a.state = AccountState::NeedsLogin;
                                                }
                                            }
                                        }
                                    }
                                }

                                st.active_antigravity_account_id = Some(acc_id);
                                Ok(st.clone())
                            }) {
                                state = updated;
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            #[cfg(not(windows))]
            let _ = &agy_backend;

            sync_runtime_config_from_state(&runtime, &state, &warnings);

            let _ = scan_orphan_profile_dirs(&store, &runtime, &locks);
            Ok::<(StoredState, Vec<String>), ErrorPayload>((state, warnings))
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        let latest_state = self.load_state_async().await.unwrap_or(loaded_state);
        let snap = build_app_snapshot(&latest_state, &self.runtime, warnings);
        self.sink.emit_snapshot_changed(&snap);
        self.sink.rebuild_tray();
        Ok(snap)
    }

    /// CMD-02: get_snapshot
    pub async fn get_snapshot(&self) -> Result<AppSnapshot, ErrorPayload> {
        let state = self.load_state_async().await?;
        Ok(build_app_snapshot(&state, &self.runtime, Vec::new()))
    }

    /// CMD-03: refresh_all_quotas
    pub async fn refresh_all_quotas(
        &self,
        req: RefreshAllRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let _ = run_quota_tick(
            &self.store,
            &self.runtime,
            &self.locks,
            self.sink.as_ref(),
            &self.agy_backend,
            WorkerQuotaTickPayload {
                tool_id: req.tool_id,
                account_id: None,
                trigger: QuotaTrigger::Manual,
                force: req.force,
                discover_models: false,
            },
        )
        .await?;
        self.get_snapshot().await
    }

    /// CMD-04: refresh_single_account
    pub async fn refresh_single_account(
        &self,
        req: RefreshAccountRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        validate_account_id(&req.account_id)?;
        let state = self.load_state_async().await?;

        match req.tool_id {
            ToolId::Codex => {
                if !state.codex_accounts.iter().any(|a| a.id == req.account_id) {
                    return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
                }
            }
            ToolId::Antigravity => {
                if !state
                    .antigravity_accounts
                    .iter()
                    .any(|a| a.id == req.account_id)
                {
                    return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
                }
                if state.active_antigravity_account_id.as_deref() != Some(req.account_id.as_str())
                {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrInvalidState,
                        "Chỉ có thể làm mới tài khoản Antigravity đang active trong agy CLI.",
                    ));
                }
            }
        }

        let outcome = run_quota_tick(
            &self.store,
            &self.runtime,
            &self.locks,
            self.sink.as_ref(),
            &self.agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(req.tool_id),
                account_id: Some(req.account_id),
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await?;

        match outcome {
            SingleRefreshStatus::Success | SingleRefreshStatus::SessionLost => {
                self.get_snapshot().await
            }
            SingleRefreshStatus::TemporaryError(err) => Err(err),
        }
    }

    /// CMD-05: import_default_codex_account
    pub async fn import_default_codex_account(
        &self,
        req: ImportDefaultCodexRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let clean_name = validate_account_name(&req.name)?;
        let store = self.store.clone();

        let updated = tokio::task::spawn_blocking(move || {
            let current = store
                .load_state_resilient()
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?
                .state;
            if current.codex_accounts.iter().any(|a| a.is_default) {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrConflict,
                    "Tài khoản Machine Default (~/.codex) đã được nhập vào danh sách.",
                ));
            }
            let missing_default_msg = if cfg!(target_os = "macos") {
                "Không tìm thấy tệp auth.json tại ~/.codex (trên macOS, Codex CLI có thể lưu đăng nhập trong Apple Keychain). Hãy tạo hồ sơ mới riêng trong AI Switcher."
            } else {
                "Không tìm thấy tệp đăng nhập mặc định tại thư mục người dùng (.codex/auth.json)."
            };
            let default_dir = default_codex_config_path(&current).ok_or_else(|| {
                ErrorPayload::new(ErrorCode::ErrNotFound, missing_default_msg)
            })?;
            let Some(auth) = read_codex_auth_info(&default_dir) else {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, missing_default_msg));
            };
            if auth.access_token.is_none() {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, missing_default_msg));
            }

            store
                .update_state(|st| {
                    if st.codex_accounts.iter().any(|a| a.is_default) {
                        anyhow::bail!("duplicate_default");
                    }
                    let max_order = st.codex_accounts.iter().map(|a| a.order).max().unwrap_or(0);
                    st.codex_accounts.push(StoredCodexAccount {
                        id: "default-codex".to_string(),
                        name: clean_name,
                        email: auth.email.clone(),
                        plan: None,
                        is_default: true,
                        order: max_order + 1,
                        state: AccountState::Idle,
                        pool_enabled: true,
                        weekly_lock: None,
                        quota: None,
                        last_used_at: None,
                    });
                    Ok(st.clone())
                })
                .map_err(|e| {
                    if e.to_string().contains("duplicate_default") {
                        ErrorPayload::new(
                            ErrorCode::ErrConflict,
                            "Tài khoản Machine Default (~/.codex) đã được nhập vào danh sách.",
                        )
                    } else {
                        ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())
                    }
                })
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        if self.runtime.is_running() && self.runtime.serving_id().is_none() {
            self.runtime
                .set_serving_id(Some("default-codex".to_string()));
        }

        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());

        // Trigger async WRK-01 (account_added + discoverModels: true)
        let store_bg = self.store.clone();
        let runtime_bg = Arc::clone(&self.runtime);
        let locks_bg = Arc::clone(&self.locks);
        let sink_bg = Arc::clone(&self.sink);
        let agy_bg = Arc::clone(&self.agy_backend);
        let mut shutdown_rx = runtime_bg.subscribe_shutdown();
        self.register_background_worker(tauri::async_runtime::spawn(async move {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {}
                _ = run_quota_tick(
                    &store_bg,
                    &runtime_bg,
                    &locks_bg,
                    sink_bg.as_ref(),
                    &agy_bg,
                    WorkerQuotaTickPayload {
                        tool_id: Some(ToolId::Codex),
                        account_id: Some("default-codex".to_string()),
                        trigger: QuotaTrigger::AccountAdded,
                        force: true,
                        discover_models: true,
                    },
                ) => {}
            }
        }));
        crate::alerts::refresh(self).await;

        Ok(snap)
    }

    /// CMD-06: start_codex_login
    pub async fn start_codex_login(
        &self,
        req: StartCodexLoginRequest,
    ) -> Result<LoginStartedResponse, ErrorPayload> {
        // Fail-fast validation BEFORE acquiring CodexLoginLock
        let state = self.load_state_async().await?;

        let binary_path = state
            .tool_setups
            .codex
            .binary_path
            .as_deref()
            .filter(|_| state.tool_setups.codex.detected)
            .map(PathBuf::from)
            .ok_or_else(|| {
                ErrorPayload::new(
                    ErrorCode::ErrCliMissing,
                    "Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings.",
                )
            })?;

        let (account_id, account_name, config_dir) = match req.mode {
            StartCodexLoginMode::NewProfile => {
                let raw_name = req.name.as_deref().unwrap_or("");
                let clean_name = validate_account_name(raw_name)?;
                let id = format!("cdx_{}", &Uuid::new_v4().simple().to_string()[..8]);
                let dir = self.store.account_dir(&ToolId::Codex, &id)?;
                (id, Some(clean_name), dir)
            }
            StartCodexLoginMode::Relogin => {
                let raw_id = req.account_id.as_deref().unwrap_or("");
                let id = validate_account_id(raw_id)?.to_string();
                let acc = state
                    .codex_accounts
                    .iter()
                    .find(|a| a.id == id)
                    .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND))?;
                let dir = resolve_codex_config_dir(&self.store, &state, acc)?;
                (id, None, dir)
            }
        };

        let pending_id = format!("login_{}", Uuid::new_v4().simple());
        let (guard, cancel_rx) = CodexLoginLockGuard::try_acquire(
            Arc::clone(&self.locks),
            pending_id.clone(),
            req.mode,
            account_id.clone(),
        )?;

        if req.mode == StartCodexLoginMode::NewProfile {
            let prep_dir = config_dir.clone();
            let accounts_root = self.store.root().join("accounts");
            let default_dir = default_codex_config_path(&state);
            let prep_res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                let res = (|| -> std::io::Result<()> {
                    ensure_private_dir(&prep_dir).map_err(std::io::Error::other)?;
                    cli::prepare_isolated_codex_config(default_dir.as_deref(), &prep_dir)?;
                    if let Some(ref def) = default_dir {
                        for sub in ["sessions", "skills", "rules"] {
                            let src_sub = def.join(sub);
                            let dst_sub = prep_dir.join(sub);
                            if is_safe_codex_junction_source(&src_sub, &prep_dir, &accounts_root)? {
                                create_directory_junction(&dst_sub, &src_sub)?;
                            } else {
                                ensure_private_dir(&dst_sub).map_err(std::io::Error::other)?;
                            }
                        }
                    } else {
                        for sub in ["sessions", "skills", "rules"] {
                            ensure_private_dir(&prep_dir.join(sub))
                                .map_err(std::io::Error::other)?;
                        }
                    }
                    Ok(())
                })();
                if res.is_err() {
                    let _ = safe_remove_dir_tree(&prep_dir);
                }
                res
            })
            .await;

            match prep_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    drop(guard);
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrUpstream,
                        format!("Failed preparing isolated Codex directory: {e}"),
                    ));
                }
                Err(e) => {
                    let cleanup_dir = config_dir.clone();
                    let _ =
                        tokio::task::spawn_blocking(move || safe_remove_dir_tree(&cleanup_dir))
                            .await;
                    drop(guard);
                    return Err(ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()));
                }
            }
        }

        let job = CodexLoginWatchJob {
            pending_id: pending_id.clone(),
            mode: req.mode,
            account_id,
            account_name,
            config_dir,
            binary_path,
            timeout: DEFAULT_LOGIN_WATCH_TIMEOUT,
            poll_interval: DEFAULT_LOGIN_POLL_INTERVAL,
        };

        tokio::spawn(run_codex_login_watcher(
            guard,
            cancel_rx,
            LoginWatchDeps {
                store: self.store.clone(),
                runtime: Arc::clone(&self.runtime),
                locks: Arc::clone(&self.locks),
                sink: Arc::clone(&self.sink),
                agy_backend: Arc::clone(&self.agy_backend),
                proc_backend: Arc::clone(&self.proc_backend),
            },
            job,
        ));

        Ok(LoginStartedResponse {
            pending_id,
            previous_account_id: None,
        })
    }

    /// CMD-07: cancel_codex_login
    pub async fn cancel_codex_login(&self, pending_id: &str) -> Result<AppSnapshot, ErrorPayload> {
        let done_notify = {
            let guard = self
                .locks
                .codex_login_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(active) = guard.as_ref() else {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            };
            if active.pending_id != pending_id {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            }
            let _ = active.cancel_tx.send(true);
            Arc::clone(&active.done_notify)
        };

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        wait_for_lock_release(&done_notify, deadline, || {
            self.locks
                .codex_login_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
        })
        .await;

        self.get_snapshot().await
    }

    /// CMD-08: reorder_codex_queue
    pub async fn reorder_codex_queue(
        &self,
        ordered_ids: Vec<String>,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let telemetry = self.runtime.telemetry.get().and_then(|producer| producer.begin());
        let mut seen = HashSet::new();
        for id in &ordered_ids {
            validate_account_id(id)?;
            if !seen.insert(id.clone()) {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrValidation,
                    "Duplicate accountId in orderedAccountIds",
                ));
            }
        }

        let updated = self
            .update_state_async(move |st| {
                let existing_ids: HashSet<String> =
                    st.codex_accounts.iter().map(|a| a.id.clone()).collect();
                for id in &ordered_ids {
                    if !existing_ids.contains(id) {
                        anyhow::bail!("NOT_FOUND:{id}");
                    }
                }
                if ordered_ids.len() != st.codex_accounts.len() {
                    anyhow::bail!("VALIDATION_LEN");
                }
                let mut reordered = Vec::with_capacity(ordered_ids.len());
                for (idx, id) in ordered_ids.iter().enumerate() {
                    if let Some(mut acc) = st.codex_accounts.iter().find(|a| &a.id == id).cloned() {
                        acc.order = (idx + 1) as u32;
                        reordered.push(acc);
                    }
                }
                st.codex_accounts = reordered;
                Ok(st.clone())
            })
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("NOT_FOUND:") {
                    ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)
                } else if msg.contains("VALIDATION_LEN") {
                    ErrorPayload::new(
                        ErrorCode::ErrValidation,
                        "orderedAccountIds must cover all Codex accounts",
                    )
                } else {
                    ErrorPayload::new(ErrorCode::ErrUpstream, msg)
                }
            })?;

        self.runtime.clear_affinity_all();
        sync_serving_account(
            &updated,
            &self.runtime,
            self.sink.as_ref(),
            FailoverReason::QueueReordered,
            None,
            true,
            telemetry.as_ref(),
        );

        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-09: set_codex_pool_enabled
    pub async fn set_codex_pool_enabled(
        &self,
        req: SetPoolEnabledRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let telemetry = self.runtime.telemetry.get().and_then(|producer| producer.begin());
        validate_account_id(&req.account_id)?;

        let updated = self
            .update_state_async(move |st| {
                let Some(acc) = st.codex_accounts.iter_mut().find(|a| a.id == req.account_id) else {
                    anyhow::bail!("NOT_FOUND");
                };
                if req.enabled
                    && (acc.state == AccountState::NeedsLogin
                        || acc
                            .weekly_lock
                            .as_ref()
                            .is_some_and(|w| w.enabled && w.locked))
                {
                    anyhow::bail!("INVALID_STATE");
                }
                acc.pool_enabled = req.enabled;
                Ok(st.clone())
            })
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("NOT_FOUND") {
                    ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)
                } else if msg.contains("INVALID_STATE") {
                    ErrorPayload::new(
                        ErrorCode::ErrInvalidState,
                        "Cần tắt Weekly Lock hoặc đăng nhập lại tài khoản trước khi đưa vào pool.",
                    )
                } else {
                    ErrorPayload::new(ErrorCode::ErrUpstream, msg)
                }
            })?;

        sync_serving_account(
            &updated,
            &self.runtime,
            self.sink.as_ref(),
            FailoverReason::PoolDisabled,
            None,
            false,
            telemetry.as_ref(),
        );
        crate::alerts::refresh(self).await;
        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-10: set_codex_weekly_lock
    pub async fn set_codex_weekly_lock(
        &self,
        req: SetWeeklyLockRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let telemetry = self.runtime.telemetry.get().and_then(|producer| producer.begin());
        validate_account_id(&req.account_id)?;
        validate_weekly_threshold(req.remaining_threshold)?;

        let updated = self
            .update_state_async(move |st| {
                let Some(acc) = st.codex_accounts.iter_mut().find(|a| a.id == req.account_id) else {
                    anyhow::bail!("NOT_FOUND");
                };
                let prev_locked = acc.weekly_lock.as_ref().is_some_and(|w| w.locked);
                let new_locked = if !req.enabled {
                    false
                } else if let Some(w_pct) = acc
                    .quota
                    .as_ref()
                    .filter(|q| q.error.is_none())
                    .and_then(|q| q.weekly.remaining_pct)
                {
                    w_pct <= f64::from(req.remaining_threshold)
                } else {
                    prev_locked
                };
                acc.weekly_lock = Some(WeeklyLock {
                    enabled: req.enabled,
                    remaining_threshold: req.remaining_threshold,
                    locked: new_locked,
                });
                Ok(st.clone())
            })
            .await
            .map_err(|e| {
                if e.to_string().contains("NOT_FOUND") {
                    ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)
                } else {
                    ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())
                }
            })?;

        sync_serving_account(
            &updated,
            &self.runtime,
            self.sink.as_ref(),
            FailoverReason::WeeklyLock,
            None,
            false,
            telemetry.as_ref(),
        );
        crate::alerts::refresh(self).await;
        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-11: prime_codex_now
    pub async fn prime_codex_now(
        &self,
        account_id: &str,
    ) -> Result<PrimeNowAcceptedResponse, ErrorPayload> {
        validate_account_id(account_id)?;
        let state = self.load_state_async().await?;
        let acc = state
            .codex_accounts
            .iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND))?;

        if acc.state == AccountState::NeedsLogin
            || acc
                .weekly_lock
                .as_ref()
                .is_some_and(|w| w.enabled && w.locked)
            || self.runtime.serving_id().as_deref() == Some(account_id)
        {
            return Err(ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                "Tài khoản hiện không đủ điều kiện Prime now.",
            ));
        }

        let config_dir = resolve_codex_config_dir(&self.store, &state, acc)?;
        let guard = PrimeLockGuard::try_acquire(Arc::clone(&self.locks), account_id)?;
        let job = PrimeNowJob {
            account_id: acc.id.clone(),
            account_name: acc.name.clone(),
            config_dir,
            is_default: acc.is_default,
            auto_refresh_codex_oauth: state.settings.auto_refresh_codex_oauth,
        };

        let mut shutdown_rx = self.runtime.subscribe_shutdown();
        let deps = PrimeJobDeps {
            store: self.store.clone(),
            runtime: Arc::clone(&self.runtime),
            locks: Arc::clone(&self.locks),
            sink: Arc::clone(&self.sink),
            agy_backend: Arc::clone(&self.agy_backend),
        };
        self.register_background_worker(tauri::async_runtime::spawn(async move {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {}
                _ = run_prime_now_job(
                    guard,
                    deps,
                    job,
                    PrimeTimingConfig::default(),
                ) => {}
            }
        }));

        Ok(PrimeNowAcceptedResponse {
            kind: "pending".to_string(),
            message: format!("Đang mở cửa sổ 5 giờ cho {}...", acc.name),
        })
    }

    /// CMD-12: rename_account
    pub async fn rename_account(
        &self,
        req: RenameAccountRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        validate_account_id(&req.account_id)?;
        let clean_name = validate_account_name(&req.name)?;

        let updated = self
            .update_state_async(move |st| {
                match req.tool_id {
                    ToolId::Codex => {
                        let Some(acc) =
                            st.codex_accounts.iter_mut().find(|a| a.id == req.account_id)
                        else {
                            anyhow::bail!("NOT_FOUND");
                        };
                        acc.name = clean_name;
                    }
                    ToolId::Antigravity => {
                        let Some(acc) = st
                            .antigravity_accounts
                            .iter_mut()
                            .find(|a| a.id == req.account_id)
                        else {
                            anyhow::bail!("NOT_FOUND");
                        };
                        acc.name = clean_name.clone();
                        acc.initials = compute_initials(&clean_name);
                    }
                }
                Ok(st.clone())
            })
            .await
            .map_err(|e| {
                if e.to_string().contains("NOT_FOUND") {
                    ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)
                } else {
                    ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())
                }
            })?;

        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-13: delete_account
    pub async fn delete_account(
        &self,
        req: DeleteAccountRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let telemetry = self.runtime.telemetry.get().and_then(|producer| producer.begin());
        validate_account_id(&req.account_id)?;
        let _ops_guard = self.ops_account_lock.lock().await;

        match req.tool_id {
            ToolId::Codex => {
                if self.locks.is_codex_account_locked(&req.account_id) {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        "Đang có tiến trình đăng nhập Codex khác đang mở, vui lòng hoàn tất hoặc hủy trước.",
                    ));
                }
                if self.locks.is_priming_account(&req.account_id) {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        "Đang có tác vụ Prime now khác đang chạy, vui lòng đợi hoàn tất.",
                    ));
                }

                let acc_id_del = req.account_id.clone();
                let (updated, removed_name, was_default) = self
                    .update_state_async(move |st| {
                        let Some(pos) = st.codex_accounts.iter().position(|a| a.id == acc_id_del)
                        else {
                            anyhow::bail!("NOT_FOUND");
                        };
                        let removed = st.codex_accounts.remove(pos);
                        for (idx, acc) in st.codex_accounts.iter_mut().enumerate() {
                            acc.order = (idx + 1) as u32;
                        }
                        Ok((st.clone(), removed.name, removed.is_default))
                    })
                    .await
                    .map_err(|e| {
                        if e.to_string().contains("NOT_FOUND") {
                            ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)
                        } else {
                            ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())
                        }
                    })?;

                self.runtime.clear_account_runtime(&req.account_id);
                sync_serving_account(
                    &updated,
                    &self.runtime,
                    self.sink.as_ref(),
                    FailoverReason::AccountRemoved,
                    Some((&req.account_id, &removed_name)),
                    false,
                    telemetry.as_ref(),
                );
                self.reconcile_ops_accounts(updated.clone()).await;

                if req.delete_profile_data && !was_default {
                    let dir = self.store.account_dir(&ToolId::Codex, &req.account_id)?;
                    let acc_mtx = self.locks.account_mutex(&req.account_id);
                    let _guard = acc_mtx.lock().await;
                    let _ = tokio::task::spawn_blocking(move || safe_remove_dir_tree(&dir)).await;
                }
            }
            ToolId::Antigravity => {
                if self.locks.is_agy_auth_busy() {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        "Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi, vui lòng đợi hoàn tất.",
                    ));
                }

                let acc_id_del = req.account_id.clone();
                let _ = self
                    .update_state_async(move |st| {
                        let Some(pos) = st
                            .antigravity_accounts
                            .iter()
                            .position(|a| a.id == acc_id_del)
                        else {
                            anyhow::bail!("NOT_FOUND");
                        };
                        st.antigravity_accounts.remove(pos);
                        if st.active_antigravity_account_id.as_deref()
                            == Some(acc_id_del.as_str())
                        {
                            st.active_antigravity_account_id = None;
                        }
                        Ok(st.clone())
                    })
                    .await
                    .map_err(|e| {
                        if e.to_string().contains("NOT_FOUND") {
                            ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)
                        } else {
                            ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())
                        }
                    })?;

                let dir = self
                    .store
                    .account_dir(&ToolId::Antigravity, &req.account_id)?;
                let _ = tokio::task::spawn_blocking(move || safe_remove_dir_tree(&dir)).await;
            }
        }

        let store_scan = self.store.clone();
        let rt_scan = Arc::clone(&self.runtime);
        let locks_scan = Arc::clone(&self.locks);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = scan_orphan_profile_dirs(&store_scan, &rt_scan, &locks_scan);
        })
        .await;

        let snap = self.get_snapshot().await?;
        self.sink.emit_snapshot_changed(&snap);
        self.sink.rebuild_tray();
        Ok(snap)
    }

    async fn start_proxy_internal(&self, state: &StoredState) -> Result<(), ErrorPayload> {
        let _control = self.proxy_control_lock.lock().await;
        if !self.runtime.proxy_desired.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut handle_guard = self.proxy_handle.write().await;
        if self.runtime.is_running()
            && handle_guard
                .as_ref()
                .is_some_and(|handle| handle.owns_loopback(state.proxy_config.port))
        {
            return Ok(());
        }

        {
            let _rot_guard = self.rotate_key_lock.lock().await;
            let store = self.store.clone();
            let vault_backend = Arc::clone(&self.vault_backend);
            let key_loaded =
                tokio::task::spawn_blocking(move || vault_backend.load_or_init(&store))
                    .await
                    .map_err(|e| ErrorPayload::new(ErrorCode::ErrCredentialStore, e.to_string()))?;

            match key_loaded {
                Ok(loaded) => {
                    self.runtime.set_api_key_secret(loaded.into_secret());
                }
                Err(e) => {
                    self.runtime
                        .set_status(ProxyServerState::Errored, Some(e.message.clone()));
                    return Err(e);
                }
            }
        }

        let port = state.proxy_config.port;
        self.runtime.port.store(port, Ordering::Release);
        self.runtime.max_body_bytes.store(
            state.proxy_config.max_body_bytes as usize,
            Ordering::Release,
        );
        self.runtime
            .failover_remaining_pct
            .store(state.proxy_config.failover_remaining_pct, Ordering::Release);

        let router_state = match ProxyRouterState::new(
            self.store.clone(),
            Arc::clone(&self.runtime),
            Arc::clone(&self.locks),
            Arc::clone(&self.sink),
        ) {
            Ok(rs) => rs,
            Err(e) => {
                self.runtime
                    .set_status(ProxyServerState::Errored, Some(e.message.clone()));
                return Err(e);
            }
        };

        if !self.runtime.proxy_desired.load(Ordering::Acquire) {
            return Ok(());
        }
        let listener = match ProxyServerHandle::bind_loopback(port).await {
            Ok(l) => l,
            Err(e) => {
                self.runtime
                    .set_status(ProxyServerState::Errored, Some(e.message.clone()));
                return Err(e);
            }
        };

        let server_handle = ProxyServerHandle::spawn_with_listener(listener, router_state);
        *handle_guard = Some(server_handle);

        self.runtime.set_status(ProxyServerState::Running, None);
        let eligible = crate::runtime::eligible_codex_accounts(
            state,
            &self.runtime,
            &HashSet::new(),
            Utc::now(),
        );
        self.runtime
            .set_serving_id(eligible.first().map(|a| a.id.clone()));
        self.runtime.enabled_pool_count.store(
            crate::models::compute_stored_enabled_pool_count(&state.codex_accounts),
            Ordering::Release,
        );

        Ok(())
    }

    /// CMD-14: start_codex_proxy
    pub async fn start_codex_proxy(&self) -> Result<AppSnapshot, ErrorPayload> {
        self.runtime.proxy_desired.store(true, Ordering::Release);
        let state = self.load_state_async().await?;

        let res = self.start_proxy_internal(&state).await;
        let snap = build_app_snapshot(&state, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&state, &self.runtime, self.sink.as_ref());
        res?;
        Ok(snap)
    }

    /// CMD-15: stop_codex_proxy
    pub async fn stop_codex_proxy(&self) -> Result<AppSnapshot, ErrorPayload> {
        self.runtime.proxy_desired.store(false, Ordering::Release);
        let _control = self.proxy_control_lock.lock().await;
        if self.runtime.proxy_desired.load(Ordering::Acquire) {
            return self.get_snapshot().await;
        }
        let mut handle_guard = self.proxy_handle.write().await;
        if let Some(mut handle) = handle_guard.take() {
            handle.stop().await;
        }
        self.runtime.set_status(ProxyServerState::Stopped, None);
        self.runtime.set_serving_id(None);
        self.runtime.clear_affinity_all();

        let snap = self.get_snapshot().await?;
        self.sink.emit_snapshot_changed(&snap);
        self.sink.rebuild_tray();
        Ok(snap)
    }

    pub(crate) async fn recover_proxy_listener(&self) -> Result<(), ErrorPayload> {
        let state = self.load_state_async().await?;
        self.start_proxy_internal(&state).await
    }
    /// CMD-16: set_proxy_failover_threshold
    pub async fn set_proxy_failover_threshold(
        &self,
        req: SetFailoverRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let telemetry = self.runtime.telemetry.get().and_then(|producer| producer.begin());
        validate_failover_pct(req.failover_remaining_pct)?;

        let pct = req.failover_remaining_pct;
        let updated = self
            .update_state_async(move |st| {
                st.proxy_config.failover_remaining_pct = pct;
                Ok(st.clone())
            })
            .await
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;

        self.runtime
            .failover_remaining_pct
            .store(req.failover_remaining_pct, Ordering::Release);

        sync_serving_account(
            &updated,
            &self.runtime,
            self.sink.as_ref(),
            FailoverReason::QuotaThreshold,
            None,
            false,
            telemetry.as_ref(),
        );

        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-17: reveal_proxy_api_key
    pub async fn reveal_proxy_api_key(&self) -> Result<RevealProxyKeyResponse, ErrorPayload> {
        let _rotate_guard = self.rotate_key_lock.lock().await;
        let store = self.store.clone();
        let vault = Arc::clone(&self.vault_backend);
        let secret = tokio::task::spawn_blocking(move || vault.read(&store))
            .await
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrCredentialStore, e.to_string()))??;
        Ok(RevealProxyKeyResponse { secret })
    }

    /// CMD-18: rotate_proxy_api_key
    pub async fn rotate_proxy_api_key(&self) -> Result<RotateProxyKeyResponse, ErrorPayload> {
        let _rotate_guard = self.rotate_key_lock.lock().await;
        let store = self.store.clone();
        let vault = Arc::clone(&self.vault_backend);

        let (secret, updated_state) = tokio::task::spawn_blocking(move || {
            let mut rotated = vault.rotate(&store)?;
            let new_last4 = rotated.key_last4.clone();
            let new_prefix = rotated.key_prefix.clone();

            let save_res = store.update_state(|st| {
                st.proxy_config.key_last4 = new_last4;
                st.proxy_config.key_prefix = new_prefix;
                Ok(st.clone())
            });

            match save_res {
                Ok(st) => {
                    let secret = std::mem::take(&mut rotated.secret);
                    Ok((secret, st))
                }
                Err(err) => {
                    let _ = vault.restore(&store, rotated.previous_cipher_bytes.as_deref());
                    Err(ErrorPayload::new(ErrorCode::ErrCredentialStore, err.to_string()))
                }
            }
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrCredentialStore, e.to_string()))??;

        self.runtime.set_api_key_secret(secret.clone());
        let snap = build_app_snapshot(&updated_state, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated_state, &self.runtime, self.sink.as_ref());

        Ok(RotateProxyKeyResponse {
            secret,
            snapshot: snap,
        })
    }

    pub async fn get_antigravity_login_status(
        &self,
    ) -> Result<AntigravityManualStatus, ErrorPayload> {
        let state = self.load_state_async().await?;
        let setup = &state.tool_setups.antigravity;
        let Some(bin_str) = setup.binary_path.as_deref().filter(|_| setup.detected) else {
            return Ok(AntigravityManualStatus {
                installed: false,
                version: setup.version.clone(),
                logged_in: false,
                email: None,
                message: Some(
                    "Chưa tìm thấy agy CLI. Kiểm tra đường dẫn trong Settings.".to_string(),
                ),
            });
        };

        let bin_path = PathBuf::from(bin_str);
        let version = setup.version.clone();
        let agy_backend = Arc::clone(&self.agy_backend);
        let status = tokio::task::spawn_blocking(move || agy_backend.login_status(&bin_path))
            .await
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        Ok(match status {
            Some(email) => AntigravityManualStatus {
                installed: true,
                version,
                logged_in: true,
                email: Some(email),
                message: None,
            },
            None => AntigravityManualStatus {
                installed: true,
                version,
                logged_in: false,
                email: None,
                message: Some(
                    "Chưa đăng nhập Antigravity CLI. Nhấn Sign in hoặc chạy `agy login`."
                        .to_string(),
                ),
            },
        })
    }

    /// CMD-19: swap_antigravity_account
    pub async fn swap_antigravity_account(
        &self,
        req: SwapAntigravityRequest,
    ) -> Result<SwapAntigravityResponse, ErrorPayload> {
        #[cfg(target_os = "macos")]
        {
            let _ = req;
            Err(ErrorPayload::new(
                ErrorCode::UnsupportedPlatform,
                "Antigravity automatic account switching is not supported on macOS.",
            ))
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.swap_antigravity_account_windows(req).await
        }
    }

    #[cfg(not(target_os = "macos"))]
    async fn swap_antigravity_account_windows(
        &self,
        req: SwapAntigravityRequest,
    ) -> Result<SwapAntigravityResponse, ErrorPayload> {
        validate_account_id(&req.account_id)?;
        let state = self.load_state_async().await?;

        let target = state
            .antigravity_accounts
            .iter()
            .find(|a| a.id == req.account_id)
            .cloned()
            .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND))?;

        if state.active_antigravity_account_id.as_deref() == Some(req.account_id.as_str()) {
            return Err(ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                "Tài khoản này hiện đã được kích hoạt trong agy CLI.",
            ));
        }

        let bin_path = state
            .tool_setups
            .antigravity
            .binary_path
            .as_deref()
            .filter(|_| state.tool_setups.antigravity.detected)
            .map(PathBuf::from)
            .ok_or_else(|| {
                ErrorPayload::new(
                    ErrorCode::ErrCliMissing,
                    "Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings.",
                )
            })?;

        let _lock_guard = AgyAuthLockGuard::try_acquire_swap(Arc::clone(&self.locks))?;

        let store = self.store.clone();
        let runtime = Arc::clone(&self.runtime);
        let sink = Arc::clone(&self.sink);
        let agy_backend = Arc::clone(&self.agy_backend);
        let target_id = target.id.clone();
        let target_email = target.email.clone();

        let updated_state = tokio::task::spawn_blocking(move || {
            // 1. Backup / auto-capture current active session if signed in (fail-closed on backup/login_status Err!)
            let mut prior_cred: Option<_> = None;
            match agy_backend.login_status(&bin_path) {
                Ok(Some(prior_email)) => {
                    let Some(rec) = agy_backend.cred_read()? else {
                        return Err(ErrorPayload::new(
                            ErrorCode::ErrCredentialStore,
                            MSG17_CREDENTIAL_STORE,
                        ));
                    };
                    prior_cred = Some(rec.clone());
                    let now = Utc::now().to_rfc3339();
                    let mut save_err: Option<ErrorPayload> = None;
                    let update_res = store.update_state(|st| {
                        let pid = upsert_antigravity_account(st, &prior_email, &now);
                        if let Err(err) = save_agy_cred_dpapi(&store, &pid, &rec) {
                            save_err = Some(err);
                            return Err(anyhow::anyhow!(
                                "Failed backing up active Antigravity credential"
                            ));
                        }
                        Ok(())
                    });
                    if let Some(err) = save_err {
                        return Err(err);
                    }
                    update_res.map_err(|e| {
                        ErrorPayload::new(ErrorCode::ErrCredentialStore, e.to_string())
                    })?;
                }
                Ok(None) => {}
                Err(err) => return Err(err),
            }

            // 2. Decrypt target cred.dpapi; on failure persist needs-login + snapshot-changed + rebuild tray BEFORE returning Err!
            let target_cred = match load_agy_cred_dpapi(&store, &target_id) {
                Ok(c) => c,
                Err(e) => {
                    if let Ok(updated) = store.update_state(|st| {
                        if let Some(acc) =
                            st.antigravity_accounts.iter_mut().find(|a| a.id == target_id)
                        {
                            acc.state = AccountState::NeedsLogin;
                        }
                        Ok(st.clone())
                    }) {
                        emit_snapshot_and_tray(&updated, &runtime, sink.as_ref());
                    }
                    return Err(e);
                }
            };

            // 3. Write target credential to Windows Credential Manager
            if let Err(e) = agy_backend.cred_write(&target_cred) {
                match prior_cred {
                    Some(ref prev) => {
                        let _ = agy_backend.cred_write(prev);
                    }
                    None => {
                        let _ = agy_backend.cred_delete();
                    }
                }
                return Err(e);
            }

            // 4. Verify agy login --status matches target email
            let verified_email = agy_backend
                .login_status(&bin_path)
                .ok()
                .flatten()
                .map(|e| e.trim().to_ascii_lowercase());
            if verified_email.as_deref() != Some(target_email.as_str()) {
                match prior_cred {
                    Some(ref prev) => {
                        let _ = agy_backend.cred_write(prev);
                    }
                    None => {
                        let _ = agy_backend.cred_delete();
                    }
                }
                return Err(ErrorPayload::new(
                    ErrorCode::ErrCredentialStore,
                    MSG17_CREDENTIAL_STORE,
                ));
            }

            // 5. Persist activeAntigravityAccountId & lastUsedAt
            let now = Utc::now().to_rfc3339();
            store
                .update_state(|st| {
                    st.active_antigravity_account_id = Some(target_id.clone());
                    if let Some(acc) =
                        st.antigravity_accounts.iter_mut().find(|a| a.id == target_id)
                    {
                        acc.last_used_at = Some(now);
                        acc.state = AccountState::Idle;
                    }
                    Ok(st.clone())
                })
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        let snap = build_app_snapshot(&updated_state, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated_state, &self.runtime, self.sink.as_ref());

        Ok(SwapAntigravityResponse {
            snapshot: snap,
            handoff_reminder: format!(
                "Đã chuyển agy CLI sang {}. Hãy chạy Synara Handoff để áp dụng ở lượt mới.",
                target.email
            ),
        })
    }

    /// CMD-20: start_antigravity_login
    pub async fn start_antigravity_login(
        &self,
        req: StartAgyLoginRequest,
    ) -> Result<LoginStartedResponse, ErrorPayload> {
        let state = self.load_state_async().await?;

        #[cfg(target_os = "macos")]
        if req.mode == StartAgyLoginMode::Reauth {
            return Err(ErrorPayload::new(
                ErrorCode::UnsupportedPlatform,
                "Re-authenticating saved Antigravity sessions is not supported on macOS.",
            ));
        }

        let bin_path = state
            .tool_setups
            .antigravity
            .binary_path
            .as_deref()
            .filter(|_| state.tool_setups.antigravity.detected)
            .map(PathBuf::from)
            .ok_or_else(|| {
                ErrorPayload::new(
                    ErrorCode::ErrCliMissing,
                    "Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings.",
                )
            })?;

        let target_account_id = if req.mode == StartAgyLoginMode::Reauth {
            let raw_id = req.account_id.as_deref().unwrap_or("");
            let id = validate_account_id(raw_id)?.to_string();
            if !state.antigravity_accounts.iter().any(|a| a.id == id) {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            }
            Some(id)
        } else {
            None
        };

        let pending_id = format!("agy_login_{}", Uuid::new_v4().simple());
        let (guard, cancel_rx) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&self.locks),
            pending_id.clone(),
            target_account_id.clone(),
            None,
        )?;

        // Auto-capture / backup active session before launching login on Windows only.
        #[cfg(not(target_os = "macos"))]
        let previous_account_id = {
            let store_cap = self.store.clone();
            let agy_backend_cap = Arc::clone(&self.agy_backend);
            let bin_cap = bin_path.clone();
            tokio::task::spawn_blocking(move || -> Result<Option<String>, ErrorPayload> {
                let Ok(Some(raw_email)) = agy_backend_cap.login_status(&bin_cap) else {
                    return Ok(None);
                };
                let rec = agy_backend_cap.cred_read()?;
                let now = Utc::now().to_rfc3339();
                let prev_id = store_cap
                    .update_state(|st| {
                        let id = upsert_antigravity_account(st, &raw_email, &now);
                        if let Some(ref cred_rec) = rec {
                            save_agy_cred_dpapi(&store_cap, &id, cred_rec)
                                .map_err(|e| anyhow::anyhow!(e.message))?;
                        }
                        Ok(id)
                    })
                    .map_err(|e| ErrorPayload::new(ErrorCode::ErrCredentialStore, e.to_string()))?;
                Ok(Some(prev_id))
            })
            .await
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??
        };
        #[cfg(target_os = "macos")]
        let previous_account_id: Option<String> = None;

        // Update previous_account_id inside lock entry
        if let Some(ref mut slot) = *self
            .locks
            .agy_auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            if let AgyAuthKind::Login {
                previous_account_id: ref mut prev_slot,
                ..
            } = slot.kind
            {
                *prev_slot = previous_account_id.clone();
            }
        }

        let job = AgyLoginWatchJob {
            pending_id: pending_id.clone(),
            mode: req.mode,
            target_account_id,
            previous_account_id: previous_account_id.clone(),
            binary_path: bin_path,
            timeout: DEFAULT_LOGIN_WATCH_TIMEOUT,
            poll_interval: DEFAULT_LOGIN_POLL_INTERVAL,
        };

        tokio::spawn(run_agy_login_watcher(
            guard,
            cancel_rx,
            LoginWatchDeps {
                store: self.store.clone(),
                runtime: Arc::clone(&self.runtime),
                locks: Arc::clone(&self.locks),
                sink: Arc::clone(&self.sink),
                agy_backend: Arc::clone(&self.agy_backend),
                proc_backend: Arc::clone(&self.proc_backend),
            },
            job,
        ));

        Ok(LoginStartedResponse {
            pending_id,
            previous_account_id,
        })
    }

    /// CMD-21: cancel_antigravity_login
    pub async fn cancel_antigravity_login(
        &self,
        pending_id: &str,
    ) -> Result<AppSnapshot, ErrorPayload> {
        let done_notify = {
            let guard = self
                .locks
                .agy_auth_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(ActiveAgyAuth {
                kind:
                    AgyAuthKind::Login {
                        pending_id: ref active_pid,
                        ref cancel_tx,
                        ref done_notify,
                        ..
                    },
            }) = guard.as_ref()
            else {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            };
            if active_pid != pending_id {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            }
            let _ = cancel_tx.send(true);
            Arc::clone(done_notify)
        };

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        wait_for_lock_release(&done_notify, deadline, || {
            self.locks
                .agy_auth_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
        })
        .await;

        self.get_snapshot().await
    }

    /// CMD-22: detect_cli_setups
    pub async fn detect_cli_setups(&self) -> Result<AppSnapshot, ErrorPayload> {
        let store = self.store.clone();
        let cli_detect_backend = Arc::clone(&self.cli_detect_backend);
        let mut updated = tokio::task::spawn_blocking(move || {
            store
                .update_state(|st| {
                    st.tool_setups = cli_detect_backend.detect(Some(&st.tool_setups));
                    Ok(st.clone())
                })
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        if updated.tool_setups.codex.detected {
            if let Ok(ver_client) =
                build_no_redirect_http_client(Duration::from_secs(5), Duration::from_secs(8))
            {
                if let Some(latest_ver) = fetch_codex_latest_version(
                    &ver_client,
                    &self.runtime.endpoints.codex_npm_latest_url,
                )
                .await
                {
                    let store_ver = self.store.clone();
                    let checked_at = Utc::now().to_rfc3339();
                    if let Ok(Ok(next_st)) = tokio::task::spawn_blocking(move || {
                        store_ver.update_state(|st| {
                            st.tool_setups.codex.latest_version = Some(latest_ver.clone());
                            st.tool_setups.codex.version_checked_at = Some(checked_at);
                            st.tool_setups.codex.update_available = is_version_outdated(
                                st.tool_setups.codex.version.as_deref(),
                                Some(latest_ver.as_str()),
                            );
                            Ok(st.clone())
                        })
                    })
                    .await
                    {
                        updated = next_st;
                    }
                }
            }
        }

        let snap = build_app_snapshot(&updated, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-23: update_app_settings
    pub async fn update_app_settings(
        &self,
        req: UpdateSettingsRequest,
    ) -> Result<AppSnapshot, ErrorPayload> {
        // 1. Fail-fast validation
        if let Some(port) = req.proxy_port {
            validate_proxy_port(port)?;
        }
        let validated_max_body_bytes = if let Some(mb) = req.proxy_max_body_mb {
            Some(validate_max_body_mb(mb)?)
        } else {
            None
        };

        let current_state = self.load_state_async().await?;

        let codex_patch = req.codex_binary_patch.clone();
        let agy_patch = req.agy_binary_patch.clone();
        let current_setups = current_state.tool_setups.clone();

        let (next_codex_setup, next_agy_setup) = tokio::task::spawn_blocking(move || {
            let resolve_patch = |tool_id: ToolId,
                                 existing: &CliSetupInfo,
                                 patch: Option<BinaryPathPatch>|
             -> Result<CliSetupInfo, ErrorPayload> {
                match patch {
                    None | Some(BinaryPathPatch::Keep) => Ok(existing.clone()),
                    Some(BinaryPathPatch::Auto) => {
                        let mut setup = cli::detect_single_tool_auto(tool_id);
                        if tool_id == ToolId::Codex && setup.detected {
                            setup.latest_version = existing.latest_version.clone();
                            setup.version_checked_at = existing.version_checked_at.clone();
                            setup.update_available = is_version_outdated(
                                setup.version.as_deref(),
                                setup.latest_version.as_deref(),
                            );
                        }
                        Ok(setup)
                    }
                    Some(BinaryPathPatch::Manual { path }) => {
                        let validated = cli::validate_manual_cli_path(&path)?;
                        let version = cli::probe_cli_version(tool_id, &validated)?;
                        let (latest_version, version_checked_at) = if tool_id == ToolId::Codex {
                            (
                                existing.latest_version.clone(),
                                existing.version_checked_at.clone(),
                            )
                        } else {
                            (None, None)
                        };
                        let update_available =
                            is_version_outdated(Some(&version), latest_version.as_deref());
                        Ok(CliSetupInfo {
                            tool_id,
                            binary_path: Some(validated.to_string_lossy().to_string()),
                            default_config_dir: existing.default_config_dir.clone().or_else(|| {
                                if tool_id == ToolId::Codex {
                                    cli::default_codex_config_dir()
                                } else {
                                    None
                                }
                            }),
                            detected: true,
                            version: Some(version),
                            source: CliSetupSource::Manual,
                            latest_version,
                            update_available,
                            version_checked_at,
                        })
                    }
                }
            };
            let c = resolve_patch(ToolId::Codex, &current_setups.codex, codex_patch)?;
            let a = resolve_patch(ToolId::Antigravity, &current_setups.antigravity, agy_patch)?;
            Ok::<(CliSetupInfo, CliSetupInfo), ErrorPayload>((c, a))
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        let old_port = current_state.proxy_config.port;
        let new_port = req.proxy_port.unwrap_or(old_port);
        let port_changed = new_port != old_port;

        // 2. If port changed while proxy is running and still desired, bind new listener first under proxy_control_lock.
        let _control = if port_changed {
            Some(self.proxy_control_lock.lock().await)
        } else {
            None
        };
        let should_rebind = port_changed
            && self.runtime.proxy_desired.load(Ordering::Acquire)
            && !*self.runtime.subscribe_shutdown().borrow()
            && {
                let guard = self.proxy_handle.read().await;
                self.runtime.is_running() && guard.is_some()
            };
        let pending_server_parts = if should_rebind {
            let listener = ProxyServerHandle::bind_loopback(new_port).await?;
            let router_state = ProxyRouterState::new(
                self.store.clone(),
                Arc::clone(&self.runtime),
                Arc::clone(&self.locks),
                Arc::clone(&self.sink),
            )?;
            Some((listener, router_state))
        } else {
            None
        };

        // 3. Apply Registry startup change if requested
        let old_launch = current_state.settings.launch_on_startup;
        let new_launch = req.launch_on_startup.unwrap_or(old_launch);
        let launch_changed = new_launch != old_launch;
        if launch_changed {
            let startup = Arc::clone(&self.startup_backend);
            if let Err(e) =
                tokio::task::spawn_blocking(move || startup.set_launch_on_startup(new_launch))
                    .await
                    .map_err(|e| ErrorPayload::new(ErrorCode::ErrInvalidState, e.to_string()))
                    .and_then(|r| r)
            {
                drop(pending_server_parts);
                return Err(e);
            }
        }

        // 4. Atomically write state.json; on failure rollback new_listener and Registry!
        let store_save = self.store.clone();
        let save_res = tokio::task::spawn_blocking(move || {
            store_save
                .update_state(|st| {
                    st.tool_setups.codex = next_codex_setup;
                    st.tool_setups.antigravity = next_agy_setup;
                    st.proxy_config.port = new_port;
                    if let Some(max_b) = validated_max_body_bytes {
                        st.proxy_config.max_body_bytes = max_b;
                    }
                    if let Some(v) = req.auto_start_proxy {
                        st.settings.auto_start_proxy = v;
                    }
                    if let Some(v) = req.auto_refresh_codex_oauth {
                        st.settings.auto_refresh_codex_oauth = v;
                    }
                    if let Some(v) = req.launch_on_startup {
                        st.settings.launch_on_startup = v;
                    }
                    if let Some(v) = req.minimize_to_tray_on_close {
                        st.settings.minimize_to_tray_on_close = v;
                    }
                    Ok(st.clone())
                })
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
        .and_then(|r| r);

        let updated_state = match save_res {
            Ok(st) => st,
            Err(err) => {
                drop(pending_server_parts);
                if launch_changed {
                    let startup = Arc::clone(&self.startup_backend);
                    let _ = tokio::task::spawn_blocking(move || {
                        startup.set_launch_on_startup(old_launch)
                    })
                    .await;
                }
                return Err(err);
            }
        };

        // 5. Only AFTER state.json succeeded: hot-update RAM & swap listener if port changed
        self.runtime.max_body_bytes.store(
            updated_state.proxy_config.max_body_bytes as usize,
            Ordering::Release,
        );
        self.runtime
            .port
            .store(updated_state.proxy_config.port, Ordering::Release);
        self.runtime.minimize_to_tray_on_close.store(
            updated_state.settings.minimize_to_tray_on_close,
            Ordering::Release,
        );

        if let Some((new_listener, router_state)) = pending_server_parts {
            let old_handle = if self.runtime.proxy_desired.load(Ordering::Acquire)
                && !*self.runtime.subscribe_shutdown().borrow()
            {
                let mut handle_guard = self.proxy_handle.write().await;
                if self.runtime.is_running() && handle_guard.is_some() {
                    let old_handle = handle_guard.take();
                    let new_handle =
                        ProxyServerHandle::spawn_with_listener(new_listener, router_state);
                    *handle_guard = Some(new_handle);
                    old_handle
                } else {
                    drop(new_listener);
                    None
                }
            } else {
                drop(new_listener);
                None
            };
            if let Some(mut old) = old_handle {
                old.stop().await;
            }
        }
        drop(_control);

        let snap = build_app_snapshot(&updated_state, &self.runtime, Vec::new());
        emit_snapshot_and_tray(&updated_state, &self.runtime, self.sink.as_ref());
        Ok(snap)
    }

    /// CMD-24: scan_orphan_profile_dirs
    pub async fn scan_orphan_profile_dirs(&self) -> Result<OrphanScanResponse, ErrorPayload> {
        let store = self.store.clone();
        let runtime = Arc::clone(&self.runtime);
        let locks = Arc::clone(&self.locks);
        let res = tokio::task::spawn_blocking(move || {
            scan_orphan_profile_dirs(&store, &runtime, &locks)
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        let snap = self.get_snapshot().await?;
        self.sink.emit_snapshot_changed(&snap);
        Ok(res)
    }

    /// CMD-25: delete_orphan_profile_dir
    pub async fn delete_orphan_profile_dir(
        &self,
        req: DeleteOrphanRequest,
    ) -> Result<OrphanScanResponse, ErrorPayload> {
        validate_account_id(&req.id)?;
        let store = self.store.clone();
        let runtime = Arc::clone(&self.runtime);
        let locks = Arc::clone(&self.locks);

        let res = tokio::task::spawn_blocking(move || {
            let state = store
                .load_state_resilient()
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?
                .state;
            let in_state = match req.tool_id {
                ToolId::Codex => state.codex_accounts.iter().any(|a| a.id == req.id),
                ToolId::Antigravity => state.antigravity_accounts.iter().any(|a| a.id == req.id),
            };
            if in_state {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            }
            if req.tool_id == ToolId::Codex
                && locks.active_new_profile_codex_id().as_deref() == Some(req.id.as_str())
            {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrConflict,
                    "Đang có tiến trình đăng nhập Codex khác đang mở, vui lòng hoàn tất hoặc hủy trước.",
                ));
            }

            let dir = store.account_dir(&req.tool_id, &req.id)?;
            if fs::symlink_metadata(&dir).is_err() {
                return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
            }

            let stats = scan_dir_stats_no_follow(&dir, None)
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;
            if stats.in_use {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrConflict,
                    "Thư mục profile vừa có hoạt động gần đây (< 15 phút) nên tạm khóa thao tác xóa.",
                ));
            }

            safe_remove_dir_tree(&dir)
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;

            scan_orphan_profile_dirs(&store, &runtime, &locks)
        })
        .await
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

        let snap = self.get_snapshot().await?;
        self.sink.emit_snapshot_changed(&snap);
        Ok(res)
    }

    pub async fn shutdown_gracefully(&self) {
        let mut done = self.shutdown_lock.lock().await;
        if *done {
            return;
        }
        self.runtime.signal_shutdown();

        let mut codex_notify = None;
        {
            let guard = self
                .locks
                .codex_login_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(active) = guard.as_ref() {
                let _ = active.cancel_tx.send(true);
                codex_notify = Some(Arc::clone(&active.done_notify));
            }
        }
        let mut agy_notify = None;
        {
            let guard = self
                .locks
                .agy_auth_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ActiveAgyAuth {
                kind:
                    AgyAuthKind::Login {
                        ref cancel_tx,
                        ref done_notify,
                        ..
                    },
            }) = guard.as_ref()
            {
                let _ = cancel_tx.send(true);
                agy_notify = Some(Arc::clone(done_notify));
            }
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        if let Some(notify) = codex_notify {
            wait_for_lock_release(&notify, deadline, || {
                self.locks
                    .codex_login_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
            })
            .await;
        }
        if let Some(notify) = agy_notify {
            wait_for_lock_release(&notify, deadline, || {
                self.locks
                    .agy_auth_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
            })
            .await;
        }

        let _ = self.stop_codex_proxy().await;
        let mut workers = {
            let mut guard = self
                .background_workers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let _ = tokio::time::timeout(
            Duration::from_millis(2500),
            futures_util::future::join_all(workers.iter_mut()),
        )
        .await;
        let mut aborted = Vec::new();
        for worker in workers {
            if !worker.inner().is_finished() {
                worker.abort();
                aborted.push(worker);
            }
        }
        if !aborted.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                futures_util::future::join_all(aborted),
            )
            .await;
        }
        if let Some(telemetry) = self.runtime.telemetry.get() {
            let _ = telemetry.shutdown().await;
        }
        let telemetry_writer = self
            .telemetry_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut writer) = telemetry_writer {
            if tokio::time::timeout(Duration::from_millis(500), &mut writer)
                .await
                .is_err()
            {
                writer.abort();
                let _ = writer.await;
            }
        }
        let store = self.store.clone();
        let runtime = Arc::clone(&self.runtime);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = runtime.flush_last_used_to_store(&store);
        })
        .await;
        self.runtime
            .wait_pending_usage_writes(Duration::from_secs(3))
            .await;
        *done = true;
        self.shutdown_complete.store(true, Ordering::Release);
    }

    /// CMD-26: window_control (non-Tauri helper + full Tauri window dispatch in lib.rs/tray.rs)
    pub fn build_navigate_event(
        initial_tab: Option<AppTab>,
        focus_account_id: Option<String>,
    ) -> Option<NavigateTabEvent> {
        initial_tab.map(|tab| NavigateTabEvent {
            tab,
            focus_account_id,
        })
    }

    pub async fn handle_window_control_headless(
        &self,
        req: WindowControlRequest,
    ) -> Result<EmptyResponse, ErrorPayload> {
        match req.action {
            WindowControlAction::OpenMain => {
                if let Some(ev) = Self::build_navigate_event(req.initial_tab, req.focus_account_id)
                {
                    self.sink.emit_navigate_tab(&ev);
                }
            }
            WindowControlAction::QuitApp => {
                self.shutdown_gracefully().await;
            }
            WindowControlAction::Close => {
                if !self.should_minimize_to_tray_on_close() {
                    self.shutdown_gracefully().await;
                }
            }
            WindowControlAction::Minimize
            | WindowControlAction::MaximizeToggle
            | WindowControlAction::HideTray
            | WindowControlAction::HideToTray => {}
        }
        Ok(EmptyResponse {})
    }

    /// CMD-27: update_cli_tool
    pub async fn update_cli_tool(
        &self,
        req: UpdateCliRequest,
    ) -> Result<UpdateCliResponse, ErrorPayload> {
        let _update_guard = CliUpdateLockGuard::try_acquire(&self.locks, req.tool_id)?;
        let initial_state = self.load_state_async().await?;

        match req.tool_id {
            ToolId::Codex => {
                if self
                    .locks
                    .codex_login_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        "Đang có tiến trình đăng nhập Codex khác đang mở, vui lòng hoàn tất hoặc hủy trước.",
                    ));
                }

                let previous_version = initial_state.tool_setups.codex.version.clone();
                let prev_latest = initial_state.tool_setups.codex.latest_version.clone();
                let prev_checked_at = initial_state.tool_setups.codex.version_checked_at.clone();
                    let codex_bin = initial_state
                    .tool_setups
                    .codex
                    .binary_path
                    .as_deref()
                    .map(PathBuf::from);

                #[cfg(target_os = "macos")]
                {
                    let source = cli::detect_codex_install_source(codex_bin.as_deref());
                    if !matches!(source, CodexInstallSource::Npm) {
                        return Err(ErrorPayload::new(
                            ErrorCode::UnsupportedPlatform,
                            manual_update_hint(ToolId::Codex, source).unwrap_or_else(|| {
                                "Tự cập nhật Codex CLI không khả dụng cho phương thức cài đặt hiện tại trên macOS."
                                    .to_string()
                            }),
                        ));
                    }
                }

                let update_backend = Arc::clone(&self.cli_update_backend);
                tokio::task::spawn_blocking(move || {
                    update_backend.update_codex(codex_bin.as_deref())
                })
                .await
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

                let detect_backend = Arc::clone(&self.cli_detect_backend);
                let setups_snapshot = initial_state.tool_setups.clone();
                let re_detected = tokio::task::spawn_blocking(move || {
                    detect_backend.detect(Some(&setups_snapshot))
                })
                .await
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;

                let fetched_latest = match build_no_redirect_http_client(
                    Duration::from_secs(5),
                    Duration::from_secs(8),
                ) {
                    Ok(client) => fetch_codex_latest_version(
                        &client,
                        &self.runtime.endpoints.codex_npm_latest_url,
                    )
                    .await,
                    Err(_) => None,
                };
                let checked_at = if fetched_latest.is_some() {
                    Some(Utc::now().to_rfc3339())
                } else {
                    prev_checked_at
                };
                let effective_latest = fetched_latest.or(prev_latest);

                let discovered_models = if let Some(ref bin_str) = re_detected.codex.binary_path {
                    let bin_path = PathBuf::from(bin_str);
                    let upd_backend = Arc::clone(&self.cli_update_backend);
                    tokio::task::spawn_blocking(move || upd_backend.discover_codex_models(&bin_path))
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };

                let mut next_codex = re_detected.codex;
                if next_codex.detected {
                    next_codex.latest_version = effective_latest;
                    next_codex.version_checked_at = checked_at;
                    next_codex.update_available = is_version_outdated(
                        next_codex.version.as_deref(),
                        next_codex.latest_version.as_deref(),
                    );
                }
                let current_version = next_codex.version.clone();

                let store_save = self.store.clone();
                let models_for_disk = discovered_models.clone();
                let save_now = Utc::now().to_rfc3339();
                let updated_state = tokio::task::spawn_blocking(move || {
                    store_save
                        .update_state(|st| {
                            st.tool_setups.codex = next_codex;
                            if let Some(ref models) = models_for_disk {
                                st.model_registry.tool_id = ToolId::Codex;
                                st.model_registry.models = models.clone();
                                st.model_registry.updated_at = Some(save_now);
                            }
                            Ok(st.clone())
                        })
                        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
                })
                .await
                .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

                if let Some(models) = discovered_models {
                    *self
                        .runtime
                        .model_registry
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = models;
                }

                let updated = previous_version != current_version;
                let ver_label = current_version
                    .as_deref()
                    .and_then(extract_semver_string)
                    .or_else(|| current_version.clone())
                    .unwrap_or_else(|| "latest".to_string());
                let message = if updated {
                    format!("Đã cập nhật Codex CLI thành công ({ver_label}).")
                } else {
                    format!("Codex CLI đã ở phiên bản mới nhất ({ver_label}).")
                };

                let snap = build_app_snapshot(&updated_state, &self.runtime, Vec::new());
                emit_snapshot_and_tray(&updated_state, &self.runtime, self.sink.as_ref());
                Ok(UpdateCliResponse {
                    snapshot: snap,
                    tool_id: ToolId::Codex,
                    previous_version,
                    current_version,
                    updated,
                    message,
                })
            }
            ToolId::Antigravity => {
                #[cfg(target_os = "macos")]
                {
                    let _ = &initial_state;
                    Err(ErrorPayload::new(
                        ErrorCode::UnsupportedPlatform,
                        manual_update_hint(ToolId::Antigravity, CodexInstallSource::Unknown)
                            .unwrap_or_else(|| {
                                "Cập nhật tự động agy CLI không được hỗ trợ trên macOS."
                                    .to_string()
                            }),
                    ))
                }

                #[cfg(not(target_os = "macos"))]
                {
                    let agy_setup = &initial_state.tool_setups.antigravity;
                    let Some(bin_str) = agy_setup.binary_path.as_deref().filter(|_| agy_setup.detected) else {
                        return Err(ErrorPayload::new(
                            ErrorCode::ErrCliMissing,
                            "Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings.",
                        ));
                    };

                    let agy_guard = AgyAuthLockGuard::try_acquire_cli_update(Arc::clone(&self.locks))?;
                    let previous_version = agy_setup.version.clone();
                    let agy_bin = PathBuf::from(bin_str);

                    let update_backend = Arc::clone(&self.cli_update_backend);
                    tokio::task::spawn_blocking(move || update_backend.update_agy(&agy_bin))
                        .await
                        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

                    let detect_backend = Arc::clone(&self.cli_detect_backend);
                    let setups_snapshot = initial_state.tool_setups.clone();
                    let re_detected = tokio::task::spawn_blocking(move || {
                        detect_backend.detect(Some(&setups_snapshot))
                    })
                    .await
                    .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;

                    let next_agy = re_detected.antigravity;
                    let current_version = next_agy.version.clone();

                    let store_save = self.store.clone();
                    let updated_state = tokio::task::spawn_blocking(move || {
                        store_save
                            .update_state(|st| {
                                st.tool_setups.antigravity = next_agy;
                                Ok(st.clone())
                            })
                            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
                    })
                    .await
                    .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

                    drop(agy_guard);

                    let updated = previous_version != current_version;
                    let ver_label = current_version
                        .as_deref()
                        .and_then(extract_semver_string)
                        .or_else(|| current_version.clone())
                        .unwrap_or_else(|| "latest".to_string());
                    let message = if updated {
                        format!("Đã cập nhật Antigravity CLI thành công ({ver_label}).")
                    } else {
                        format!("Antigravity CLI đã ở phiên bản mới nhất ({ver_label}).")
                    };

                    let snap = build_app_snapshot(&updated_state, &self.runtime, Vec::new());
                    emit_snapshot_and_tray(&updated_state, &self.runtime, self.sink.as_ref());
                    Ok(UpdateCliResponse {
                        snapshot: snap,
                        tool_id: ToolId::Antigravity,
                        previous_version,
                        current_version,
                        updated,
                        message,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use crate::models::AntigravityAccount;
    use crate::models::{CliSetupInfo, ToolSetupsSnapshot, MSG22_CORRUPT_STATE};
    use crate::platform::vault::WinCredentialRecord;
    #[cfg(windows)]
    use crate::platform::vault::{dpapi_encrypt, save_agy_cred_dpapi};
    use std::path::Path;
    use std::sync::Mutex as StdMutex;
    #[cfg(windows)]
    use std::ptr;
    #[cfg(windows)]
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
    #[cfg(windows)]
    use windows_sys::Win32::Security::Credentials::{CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC};
    #[cfg(windows)]
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    #[cfg(windows)]
    struct HandleGuard(HANDLE);
    #[cfg(windows)]
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    #[cfg(windows)]
    fn lock_file_no_delete(path: &std::path::Path) -> HandleGuard {
        use std::os::windows::ffi::OsStrExt;
        let w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        assert_ne!(h, INVALID_HANDLE_VALUE);
        HandleGuard(h)
    }

    #[derive(Default)]
    struct TestSink {
        snapshots: StdMutex<Vec<AppSnapshot>>,
    }

    impl AppEventSink for TestSink {
        fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
            self.snapshots.lock().unwrap().push(snapshot.clone());
        }
        fn emit_auto_switched(&self, _event: &crate::models::FailoverEvent) {}
        fn emit_prime_now_done(&self, _event: &crate::models::PrimeNowDoneEvent) {}
        fn emit_codex_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_agy_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_navigate_tab(&self, _event: &NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    struct MockAgy {
        status_results: StdMutex<Vec<Result<Option<String>, ErrorPayload>>>,
        cred: StdMutex<Option<WinCredentialRecord>>,
        cred_write_ok: bool,
        cred_write_calls: std::sync::atomic::AtomicUsize,
        cred_delete_calls: std::sync::atomic::AtomicUsize,
    }

    impl MockAgy {
        fn with_emails(emails: Vec<Option<String>>, cred: Option<WinCredentialRecord>) -> Self {
            Self {
                status_results: StdMutex::new(emails.into_iter().map(Ok).collect()),
                cred: StdMutex::new(cred),
                cred_write_ok: true,
                cred_write_calls: std::sync::atomic::AtomicUsize::new(0),
                cred_delete_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl AgyCliBackend for MockAgy {
        fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
            let mut q = self.status_results.lock().unwrap();
            if q.is_empty() {
                Ok(None)
            } else {
                q.remove(0)
            }
        }
        fn usage_json(&self, _binary_path: &Path) -> Result<serde_json::Value, ErrorPayload> {
            Ok(serde_json::json!({"command":{"data":{"groups":[]}}}))
        }
        fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
            Ok(())
        }
        fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
            Ok(self.cred.lock().unwrap().clone())
        }
        fn cred_write(&self, record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
            self.cred_write_calls.fetch_add(1, Ordering::AcqRel);
            if !self.cred_write_ok {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrCredentialStore,
                    MSG17_CREDENTIAL_STORE,
                ));
            }
            *self.cred.lock().unwrap() = Some(record.clone());
            Ok(())
        }
        fn cred_delete(&self) -> Result<(), ErrorPayload> {
            self.cred_delete_calls.fetch_add(1, Ordering::AcqRel);
            *self.cred.lock().unwrap() = None;
            Ok(())
        }
    }

    #[cfg(windows)]
    struct TestRegistry {
        subkey: String,
    }

    #[cfg(windows)]
    impl Drop for TestRegistry {
        fn drop(&mut self) {
            let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
            let _ = hkcu.delete_subkey_all(&self.subkey);
            let _ = hkcu.delete_subkey(r"Software\AI Account Switcher Test");
        }
    }

    #[cfg(windows)]
    impl StartupRegistryBackend for TestRegistry {
        fn set_launch_on_startup(&self, enabled: bool) -> Result<(), ErrorPayload> {
            let fake_exe = PathBuf::from(r"C:\Program Files\AI Switcher\ai-switcher.exe");
            startup::set_launch_on_startup_at(
                &self.subkey,
                startup::STARTUP_VALUE_NAME,
                &fake_exe,
                enabled,
            )
        }
    }

    struct MockCliDetect;
    impl CliDetectBackend for MockCliDetect {
        fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
            existing.cloned().unwrap_or_default()
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd01_corrupt_proxy_key_degrades_gracefully_without_blocking_app() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd01-corrupt-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.settings.auto_start_proxy = true;
        store.save_state(&state).unwrap();
        fs::write(store.proxy_key_path(), b"corrupt-dpapi-bytes").unwrap();

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = Arc::new(MockAgy::with_emails(vec![], None));
        ctrl.cli_detect_backend = Arc::new(MockCliDetect);

        let snap = ctrl.load_snapshot().await.unwrap();
        assert_eq!(snap.proxy_status.state, ProxyServerState::Errored);
        assert!(snap.warnings.iter().any(|w| w == MSG17_CREDENTIAL_STORE));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cmd01_preserves_msg22_corrupt_state_warning_from_startup_and_caches_tray_setting() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd01-msg22-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        fs::write(store.state_path(), b"{corrupt json").unwrap();

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = Arc::new(MockAgy::with_emails(vec![], None));
        ctrl.cli_detect_backend = Arc::new(MockCliDetect);
        // Disable auto_start_proxy after AppController::new captures MSG22 so test never binds live port 8783.
        store
            .update_state(|st| {
                st.settings.auto_start_proxy = false;
                Ok(())
            })
            .unwrap();

        let snap = ctrl.load_snapshot().await.unwrap();
        assert!(
            snap.warnings.iter().any(|w| w == MSG22_CORRUPT_STATE),
            "warnings must preserve MSG22 from AppController::new: {:?}",
            snap.warnings
        );
        assert!(ctrl.should_minimize_to_tray_on_close());

        ctrl.update_app_settings(UpdateSettingsRequest {
            minimize_to_tray_on_close: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!ctrl.should_minimize_to_tray_on_close());

        ctrl.shutdown_gracefully().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cmd01_emits_snapshot_and_reflects_concurrent_store_updates() {
        struct ConcurrentCliDetect {
            store: Store,
        }

        impl CliDetectBackend for ConcurrentCliDetect {
            fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
                let _ = self.store.update_state(|st| {
                    if let Some(acc) = st.codex_accounts.get_mut(0) {
                        acc.name = "After Concurrent Tick".to_string();
                    }
                    Ok(())
                });
                existing.cloned().unwrap_or_default()
            }
        }

        let dir = std::env::temp_dir().join(format!("aisw-cmd01-sync-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.settings.auto_start_proxy = false;
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_sync1".into(),
            name: "Before Tick".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        });
        store.save_state(&state).unwrap();

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), Arc::clone(&sink) as Arc<dyn AppEventSink>);
        ctrl.agy_backend = Arc::new(MockAgy::with_emails(vec![], None));
        ctrl.cli_detect_backend = Arc::new(ConcurrentCliDetect {
            store: store.clone(),
        });

        let snap = ctrl.load_snapshot().await.unwrap();
        assert_eq!(snap.codex_accounts.len(), 1);
        assert_eq!(snap.codex_accounts[0].name, "After Concurrent Tick");

        {
            let emitted = sink.snapshots.lock().unwrap();
            assert!(
                emitted.len() >= 2,
                "expected early and final snapshot-changed emissions, got {}",
                emitted.len()
            );
            assert_eq!(emitted.last(), Some(&snap));
        }

        ctrl.shutdown_gracefully().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd18_rotate_key_rolls_back_proxy_key_when_state_write_fails() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd18-rb-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let init = load_or_init_proxy_key(&store).unwrap();
        let mut state = StoredState::default();
        state.proxy_config.key_last4 = init.key_last4.clone();
        store.save_state(&state).unwrap();

        let sink = Arc::new(TestSink::default());
        let ctrl = AppController::new(store.clone(), sink);
        ctrl.runtime.set_api_key_secret(init.secret.clone());

        // Lock state.json without FILE_SHARE_DELETE so MoveFileExW fails!
        let _lock = lock_file_no_delete(&store.state_path());
        let err = ctrl.rotate_proxy_api_key().await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrCredentialStore);
        drop(_lock);

        // Key on disk and in RAM must still be the original secret!
        assert_eq!(read_proxy_key(&store).unwrap(), init.secret);
        assert_eq!(
            *ctrl.runtime.api_key_secret.read().unwrap(),
            init.secret
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd19_swap_antigravity_rolls_back_cred_when_status_verify_fails() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd19-rb-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let prior_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("prior@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"prior-blob".to_vec(),
        };
        let target_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("target@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"target-blob".to_vec(),
        };
        save_agy_cred_dpapi(&store, "agy_prior", &prior_cred).unwrap();
        save_agy_cred_dpapi(&store, "agy_target", &target_cred).unwrap();

        let mut state = StoredState::default();
        state.tool_setups = ToolSetupsSnapshot {
            antigravity: CliSetupInfo {
                tool_id: ToolId::Antigravity,
                binary_path: Some(r"C:\fake\agy.exe".into()),
                default_config_dir: None,
                detected: true,
                version: Some("1.5.30".into()),
                source: CliSetupSource::Default,
                ..CliSetupInfo::empty(ToolId::Antigravity)
            },
            ..Default::default()
        };
        state.antigravity_accounts = vec![
            AntigravityAccount {
                id: "agy_prior".into(),
                email: "prior@example.com".into(),
                name: "Prior".into(),
                initials: "PR".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
            AntigravityAccount {
                id: "agy_target".into(),
                email: "target@example.com".into(),
                name: "Target".into(),
                initials: "TA".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
        ];
        state.active_antigravity_account_id = Some("agy_prior".into());
        store.save_state(&state).unwrap();

        // First status call returns prior@example.com, second (verification after CredWriteW) returns wrong email!
        let mock_agy = Arc::new(MockAgy::with_emails(
            vec![
                Some("prior@example.com".into()),
                Some("wrong@example.com".into()),
            ],
            Some(prior_cred.clone()),
        ));
        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = mock_agy.clone();

        let err = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_target".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrCredentialStore);
        // Prior credential must be restored in Credential Manager!
        assert_eq!(
            mock_agy.cred.lock().unwrap().as_ref().unwrap().credential_blob,
            b"prior-blob"
        );
        // Corrupt DPAPI test on CMD-19 persists NeedsLogin before returning ErrCredentialStore
        fs::write(store.antigravity_cred_path("agy_target").unwrap(), b"corrupt").unwrap();
        let mock_agy2 = Arc::new(MockAgy::with_emails(
            vec![Some("prior@example.com".into())],
            Some(prior_cred),
        ));
        ctrl.agy_backend = mock_agy2;
        let err2 = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_target".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err2.code, ErrorCode::ErrCredentialStore);
        let after = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after
                .antigravity_accounts
                .iter()
                .find(|a| a.id == "agy_target")
                .unwrap()
                .state,
            AccountState::NeedsLogin
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd19_swap_antigravity_fails_closed_when_login_status_errors() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd19-fc-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let prior_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("prior@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"prior-active-blob".to_vec(),
        };
        let target_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("target@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"target-blob".to_vec(),
        };
        save_agy_cred_dpapi(&store, "agy_prior", &prior_cred).unwrap();
        save_agy_cred_dpapi(&store, "agy_target", &target_cred).unwrap();

        let mut state = StoredState::default();
        state.tool_setups.antigravity = CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some(r"C:\fake\agy.exe".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: CliSetupSource::Default,
            ..CliSetupInfo::empty(ToolId::Antigravity)
        };
        state.antigravity_accounts = vec![
            AntigravityAccount {
                id: "agy_prior".into(),
                email: "prior@example.com".into(),
                name: "Prior".into(),
                initials: "PR".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
            AntigravityAccount {
                id: "agy_target".into(),
                email: "target@example.com".into(),
                name: "Target".into(),
                initials: "TA".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
        ];
        state.active_antigravity_account_id = Some("agy_prior".into());
        store.save_state(&state).unwrap();

        let mock_agy = Arc::new(MockAgy {
            status_results: StdMutex::new(vec![Err(ErrorPayload::new(
                ErrorCode::ErrUpstream,
                "agy CLI timed out",
            ))]),
            cred: StdMutex::new(Some(prior_cred)),
            cred_write_ok: true,
            cred_write_calls: std::sync::atomic::AtomicUsize::new(0),
            cred_delete_calls: std::sync::atomic::AtomicUsize::new(0),
        });

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = mock_agy.clone();

        let err = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_target".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrUpstream);
        assert_eq!(mock_agy.cred_write_calls.load(Ordering::Acquire), 0);
        assert_eq!(mock_agy.cred_delete_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            mock_agy.cred.lock().unwrap().as_ref().unwrap().credential_blob,
            b"prior-active-blob"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd19_swap_antigravity_aborts_without_cred_write_when_backup_fails() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd19-bkfail-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let prior_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("prior@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"prior-active-blob".to_vec(),
        };
        let target_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("target@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"target-blob".to_vec(),
        };
        save_agy_cred_dpapi(&store, "agy_prior", &prior_cred).unwrap();
        save_agy_cred_dpapi(&store, "agy_target", &target_cred).unwrap();

        let mut state = StoredState::default();
        state.tool_setups.antigravity = CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some(r"C:\fake\agy.exe".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: CliSetupSource::Default,
            ..CliSetupInfo::empty(ToolId::Antigravity)
        };
        state.antigravity_accounts = vec![
            AntigravityAccount {
                id: "agy_prior".into(),
                email: "prior@example.com".into(),
                name: "Prior".into(),
                initials: "PR".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
            AntigravityAccount {
                id: "agy_target".into(),
                email: "target@example.com".into(),
                name: "Target".into(),
                initials: "TA".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
        ];
        state.active_antigravity_account_id = Some("agy_prior".into());
        store.save_state(&state).unwrap();

        // Case 1: save_agy_cred_dpapi fails because cred.dpapi path is locked without FILE_SHARE_DELETE
        let prior_cred_path = store.antigravity_cred_path("agy_prior").unwrap();
        let _cred_lock = lock_file_no_delete(&prior_cred_path);
        let mock_agy1 = Arc::new(MockAgy::with_emails(
            vec![Some("prior@example.com".into())],
            Some(prior_cred.clone()),
        ));
        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = mock_agy1.clone();

        let err1 = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_target".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err1.code, ErrorCode::ErrCredentialStore);
        assert_eq!(mock_agy1.cred_write_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            mock_agy1.cred.lock().unwrap().as_ref().unwrap().credential_blob,
            b"prior-active-blob"
        );
        drop(_cred_lock);

        // Case 2: store.update_state fails because state.json is locked without FILE_SHARE_DELETE
        let _state_lock = lock_file_no_delete(&store.state_path());
        let mock_agy2 = Arc::new(MockAgy::with_emails(
            vec![Some("prior@example.com".into())],
            Some(prior_cred),
        ));
        ctrl.agy_backend = mock_agy2.clone();

        let err2 = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_target".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err2.code, ErrorCode::ErrCredentialStore);
        assert_eq!(mock_agy2.cred_write_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            mock_agy2.cred.lock().unwrap().as_ref().unwrap().credential_blob,
            b"prior-active-blob"
        );
        drop(_state_lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd23_update_settings_rolls_back_port_and_registry_when_state_write_fails() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd23-rb-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let cipher = dpapi_encrypt(b"aisw_Cmd23Key1234567890abcdef1234").unwrap();
        fs::write(store.proxy_key_path(), cipher).unwrap();

        // Pick an ephemeral free port first, then a second free port
        let p1 = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let port1 = p1.local_addr().unwrap().port();
        drop(p1);
        let p2 = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let port2 = p2.local_addr().unwrap().port();
        drop(p2);

        let mut state = StoredState::default();
        state.proxy_config.port = port1;
        state.settings.launch_on_startup = false;
        store.save_state(&state).unwrap();

        let test_subkey = format!(r"Software\AI Account Switcher Test\{}", Uuid::new_v4());
        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.startup_backend = Arc::new(TestRegistry {
            subkey: test_subkey.clone(),
        });

        ctrl.start_codex_proxy().await.unwrap();
        assert_eq!(ctrl.runtime.port.load(Ordering::Acquire), port1);

        // Lock state.json so MoveFileExW fails during CMD-23
        let _lock = lock_file_no_delete(&store.state_path());
        let err = ctrl
            .update_app_settings(UpdateSettingsRequest {
                proxy_port: Some(port2),
                launch_on_startup: Some(true),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrUpstream);
        drop(_lock);

        // Both port1 (proxy still running on port1) AND Registry (still disabled) must be rolled back!
        assert_eq!(ctrl.runtime.port.load(Ordering::Acquire), port1);
        assert!(
            !startup::is_launch_on_startup_enabled_at(
                &test_subkey,
                startup::STARTUP_VALUE_NAME
            )
            .unwrap()
        );
        // Verify port2 was released cleanly when new_listener was dropped!
        let rebind_port2 = ProxyServerHandle::bind_loopback(port2).await;
        assert!(rebind_port2.is_ok());

        ctrl.shutdown_gracefully().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cmd06_junction_guard_blocks_reparse_point_accounts_root_and_ancestor_loops() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd06-junc-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let accounts_root = store.root().join("accounts");
        let prep_dir = store.account_dir(&ToolId::Codex, "cdx_newslot").unwrap();
        fs::create_dir_all(&prep_dir).unwrap();

        // 1. Real safe dir outside accounts -> allowed
        let safe_default = dir.join("user_codex");
        let safe_sub = safe_default.join("sessions");
        fs::create_dir_all(&safe_sub).unwrap();
        assert!(is_safe_codex_junction_source(&safe_sub, &prep_dir, &accounts_root).unwrap());

        // 2. Reparse point (junction) inside user_codex -> blocked!
        let target_real = dir.join("real_target");
        fs::create_dir_all(&target_real).unwrap();
        let reparse_sub = safe_default.join("skills");
        create_directory_junction(&reparse_sub, &target_real).unwrap();
        assert!(!is_safe_codex_junction_source(&reparse_sub, &prep_dir, &accounts_root).unwrap());

        // 3. Source inside {appData}/accounts -> blocked!
        let inside_accounts = store.account_dir(&ToolId::Codex, "cdx_other").unwrap().join("rules");
        fs::create_dir_all(&inside_accounts).unwrap();
        assert!(!is_safe_codex_junction_source(&inside_accounts, &prep_dir, &accounts_root).unwrap());

        // 4. Ancestor of prep_dir -> blocked!
        assert!(!is_safe_codex_junction_source(store.root(), &prep_dir, &accounts_root).unwrap());

        let _ = safe_remove_dir_tree(&reparse_sub);
        let _ = safe_remove_dir_tree(&dir);
    }

    #[tokio::test]
    async fn cmd18_concurrent_rotate_proxy_api_key_serializes_disk_and_ram() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd18-conc-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let init = load_or_init_proxy_key(&store).unwrap();
        let mut state = StoredState::default();
        state.proxy_config.key_last4 = init.key_last4.clone();
        store.save_state(&state).unwrap();

        let sink = Arc::new(TestSink::default());
        let ctrl = Arc::new(AppController::new(store.clone(), sink));
        ctrl.runtime.set_api_key_secret(init.secret.clone());

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let c = Arc::clone(&ctrl);
            tasks.push(tokio::spawn(async move { c.rotate_proxy_api_key().await.unwrap() }));
        }
        for t in tasks {
            let _ = t.await.unwrap();
        }

        let disk_secret = read_proxy_key(&store).unwrap();
        let disk_state = store.load_state_resilient().unwrap().state;
        let ram_secret = ctrl.runtime.api_key_secret.read().unwrap().clone();
        assert_eq!(ram_secret, disk_secret);
        assert_eq!(
            disk_state.proxy_config.key_last4,
            disk_secret[disk_secret.len() - 4..]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_gracefully_cancels_watchers_and_flushes_last_used_to_disk() {
        let dir = std::env::temp_dir().join(format!("aisw-shutdown-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut st = StoredState::default();
        st.codex_accounts.push(StoredCodexAccount {
            id: "cdx_s".into(),
            name: "Shutdown Test".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Active,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        });
        store.save_state(&st).unwrap();

        let sink = Arc::new(TestSink::default());
        let ctrl = AppController::new(store.clone(), sink);
        let mut shutdown_rx = ctrl.runtime.subscribe_shutdown();
        ctrl.runtime
            .record_last_used_ram("cdx_s", "2026-05-01T12:00:00Z".into());

        let (guard, mut cancel_rx) = crate::login_watch::CodexLoginLockGuard::try_acquire(
            Arc::clone(&ctrl.locks),
            "pend_s".into(),
            StartCodexLoginMode::NewProfile,
            "cdx_new".into(),
        )
        .unwrap();

        let watcher_task = tokio::spawn(async move {
            while !*cancel_rx.borrow_and_update() {
                if cancel_rx.changed().await.is_err() {
                    break;
                }
            }
            drop(guard);
        });

        ctrl.shutdown_gracefully().await;
        watcher_task.await.unwrap();

        assert!(*shutdown_rx.borrow_and_update());
        assert!(ctrl.locks.codex_login_lock.lock().unwrap().is_none());
        let persisted = store.load_state_resilient().unwrap().state;
        assert_eq!(
            persisted.codex_accounts[0].last_used_at.as_deref(),
            Some("2026-05-01T12:00:00Z")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd19_swap_antigravity_fails_closed_when_login_status_some_but_cred_read_none() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd19-emptycred-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let target_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("target@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"target-blob".to_vec(),
        };
        save_agy_cred_dpapi(&store, "agy_target", &target_cred).unwrap();

        let mut state = StoredState::default();
        state.tool_setups.antigravity = CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some(r"C:\fake\agy.exe".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: CliSetupSource::Default,
            ..CliSetupInfo::empty(ToolId::Antigravity)
        };
        state.antigravity_accounts = vec![
            AntigravityAccount {
                id: "agy_prior".into(),
                email: "prior@example.com".into(),
                name: "Prior".into(),
                initials: "PR".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
            AntigravityAccount {
                id: "agy_target".into(),
                email: "target@example.com".into(),
                name: "Target".into(),
                initials: "TA".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
        ];
        state.active_antigravity_account_id = Some("agy_prior".into());
        store.save_state(&state).unwrap();

        let mock_agy = Arc::new(MockAgy::with_emails(
            vec![Some("prior@example.com".into())],
            None,
        ));
        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = mock_agy.clone();

        let err = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_target".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrCredentialStore);
        assert_eq!(err.message, MSG17_CREDENTIAL_STORE);
        assert_eq!(mock_agy.cred_write_calls.load(Ordering::Acquire), 0);
        assert_eq!(mock_agy.cred_delete_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            store
                .load_state_resilient()
                .unwrap()
                .state
                .active_antigravity_account_id
                .as_deref(),
            Some("agy_prior")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cmd17_reveal_proxy_api_key_waits_for_rotate_key_lock() {
        let dir = std::env::temp_dir().join(format!("aisw-cmd17-lock-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let init = load_or_init_proxy_key(&store).unwrap();

        let sink = Arc::new(TestSink::default());
        let ctrl = Arc::new(AppController::new(store.clone(), sink));

        let guard = ctrl.rotate_key_lock.lock().await;
        let ctrl_task = Arc::clone(&ctrl);
        let task = tokio::spawn(async move { ctrl_task.reveal_proxy_api_key().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !task.is_finished(),
            "CMD-17 must wait on rotate_key_lock while rotation holds the lock"
        );
        drop(guard);

        let revealed = task.await.unwrap().unwrap();
        assert_eq!(revealed.secret, init.secret);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cmd22_detect_cli_setups_populates_codex_latest_version_and_update_available() {
        use axum::{routing::get, Json, Router};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!("aisw-cmd22-ver-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let mock_app = Router::new().route(
            "/@openai/codex/latest",
            get(|| async {
                Json(serde_json::json!({
                    "name": "@openai/codex",
                    "version": "0.178.0"
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        struct FixedDetect;
        impl CliDetectBackend for FixedDetect {
            fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
                let mut next = existing.cloned().unwrap_or_default();
                next.codex.tool_id = ToolId::Codex;
                next.codex.binary_path = Some(r"C:\fake\codex.cmd".into());
                next.codex.detected = true;
                next.codex.version = Some("codex-cli 0.175.0".into());
                next.codex.source = CliSetupSource::Default;
                next
            }
        }

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.cli_detect_backend = Arc::new(FixedDetect);
        Arc::get_mut(&mut ctrl.runtime)
            .unwrap()
            .endpoints
            .codex_npm_latest_url = format!("http://127.0.0.1:{port}/@openai/codex/latest");

        let snap = ctrl.detect_cli_setups().await.unwrap();
        assert!(snap.tool_setups.codex.detected);
        assert_eq!(
            snap.tool_setups.codex.latest_version.as_deref(),
            Some("0.178.0")
        );
        assert!(snap.tool_setups.codex.update_available);
        assert!(snap.tool_setups.codex.version_checked_at.is_some());

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd27_update_cli_tool_updates_codex_models_and_guards_conflicts() {
        use axum::{routing::get, Json, Router};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!("aisw-cmd27-codex-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let mock_app = Router::new().route(
            "/@openai/codex/latest",
            get(|| async {
                Json(serde_json::json!({
                    "name": "@openai/codex",
                    "version": "0.178.0"
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let mut init_state = StoredState::default();
        init_state.tool_setups.codex = CliSetupInfo {
            tool_id: ToolId::Codex,
            binary_path: Some(r"C:\fake\codex.cmd".into()),
            default_config_dir: None,
            detected: true,
            version: Some("codex-cli 0.175.0".into()),
            source: CliSetupSource::Default,
            latest_version: Some("0.178.0".into()),
            update_available: true,
            version_checked_at: None,
        };
        init_state.tool_setups.antigravity = CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some(r"C:\fake\agy.exe".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: CliSetupSource::Default,
            ..CliSetupInfo::empty(ToolId::Antigravity)
        };
        store.save_state(&init_state).unwrap();

        struct UpgradableDetect {
            codex_upgraded: Arc<std::sync::atomic::AtomicBool>,
            agy_upgraded: Arc<std::sync::atomic::AtomicBool>,
        }
        impl CliDetectBackend for UpgradableDetect {
            fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
                let mut next = existing.cloned().unwrap_or_default();
                if self.codex_upgraded.load(Ordering::Acquire) {
                    next.codex.version = Some("codex-cli 0.178.0".into());
                }
                if self.agy_upgraded.load(Ordering::Acquire) {
                    next.antigravity.version = Some("1.5.31".into());
                }
                next
            }
        }

        struct MockCliUpdate {
            codex_upgraded: Arc<std::sync::atomic::AtomicBool>,
            agy_upgraded: Arc<std::sync::atomic::AtomicBool>,
        }
        impl CliUpdateBackend for MockCliUpdate {
            fn update_codex(&self, _codex_binary_path: Option<&Path>) -> Result<(), ErrorPayload> {
                self.codex_upgraded.store(true, Ordering::Release);
                Ok(())
            }
            fn update_agy(&self, _agy_binary_path: &Path) -> Result<(), ErrorPayload> {
                self.agy_upgraded.store(true, Ordering::Release);
                Ok(())
            }
            fn discover_codex_models(&self, _codex_binary_path: &Path) -> Option<Vec<String>> {
                Some(vec!["gpt-6.3-astra".into(), "gpt-6.2-sol".into()])
            }
        }

        let codex_upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let agy_upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.cli_detect_backend = Arc::new(UpgradableDetect {
            codex_upgraded: Arc::clone(&codex_upgraded),
            agy_upgraded: Arc::clone(&agy_upgraded),
        });
        ctrl.cli_update_backend = Arc::new(MockCliUpdate {
            codex_upgraded: Arc::clone(&codex_upgraded),
            agy_upgraded: Arc::clone(&agy_upgraded),
        });
        Arc::get_mut(&mut ctrl.runtime)
            .unwrap()
            .endpoints
            .codex_npm_latest_url = format!("http://127.0.0.1:{port}/@openai/codex/latest");

        // 1. Concurrent update flag conflict returns ERR_CONFLICT (MSG30)
        ctrl.locks.cli_update_in_flight[AppLocks::tool_index(ToolId::Codex)]
            .store(true, Ordering::Release);
        let busy_err = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Codex,
            })
            .await
            .unwrap_err();
        assert_eq!(busy_err.code, ErrorCode::ErrConflict);
        assert_eq!(busy_err.message, MSG30_CLI_UPDATE_BUSY);
        ctrl.locks.cli_update_in_flight[AppLocks::tool_index(ToolId::Codex)]
            .store(false, Ordering::Release);

        // 2. CodexLoginLock active blocks Codex update with ERR_CONFLICT
        let (login_guard, _rx) = CodexLoginLockGuard::try_acquire(
            Arc::clone(&ctrl.locks),
            "pend_u".into(),
            StartCodexLoginMode::NewProfile,
            "cdx_u".into(),
        )
        .unwrap();
        let login_err = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Codex,
            })
            .await
            .unwrap_err();
        assert_eq!(login_err.code, ErrorCode::ErrConflict);
        drop(login_guard);

        // 3. Successful Codex update bumps version, clears update_available, and updates model_registry
        let res = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Codex,
            })
            .await
            .unwrap();
        assert!(res.updated);
        assert_eq!(res.previous_version.as_deref(), Some("codex-cli 0.175.0"));
        assert_eq!(res.current_version.as_deref(), Some("codex-cli 0.178.0"));
        assert!(!res.snapshot.tool_setups.codex.update_available);
        assert_eq!(
            res.snapshot.tool_setups.codex.latest_version.as_deref(),
            Some("0.178.0")
        );
        assert_eq!(
            *ctrl.runtime.model_registry.lock().unwrap(),
            vec!["gpt-6.3-astra".to_string(), "gpt-6.2-sol".to_string()]
        );
        let persisted = store.load_state_resilient().unwrap().state;
        assert_eq!(
            persisted.model_registry.models,
            vec!["gpt-6.3-astra".to_string(), "gpt-6.2-sol".to_string()]
        );

        // 4. AgyAuthLock active blocks Antigravity update with ERR_CONFLICT
        let agy_swap_guard = AgyAuthLockGuard::try_acquire_swap(Arc::clone(&ctrl.locks)).unwrap();
        let agy_busy_err = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Antigravity,
            })
            .await
            .unwrap_err();
        assert_eq!(agy_busy_err.code, ErrorCode::ErrConflict);
        drop(agy_swap_guard);

        // 5. Successful Antigravity update bumps version and agy_auth_epoch
        let epoch_before = ctrl.locks.current_agy_auth_epoch();
        let agy_res = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Antigravity,
            })
            .await
            .unwrap();
        assert!(agy_res.updated);
        assert_eq!(agy_res.previous_version.as_deref(), Some("1.5.30"));
        assert_eq!(agy_res.current_version.as_deref(), Some("1.5.31"));
        assert!(ctrl.locks.current_agy_auth_epoch() > epoch_before);

        // 6. Missing Antigravity CLI returns ERR_CLI_MISSING
        store
            .update_state(|st| {
                st.tool_setups.antigravity.detected = false;
                st.tool_setups.antigravity.binary_path = None;
                Ok(())
            })
            .unwrap();
        let missing_err = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Antigravity,
            })
            .await
            .unwrap_err();
        assert_eq!(missing_err.code, ErrorCode::ErrCliMissing);

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn app_state_hide_to_tray_keeps_workers_running_and_quit_stops_all_background_workers() {
        let dir = std::env::temp_dir().join(format!("aisw-workers-quit-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let ctrl = Arc::new(AppController::new(store, Arc::new(TestSink::default())));
        let mut shutdown_rx = ctrl.runtime.subscribe_shutdown();

        let alerts_handle = tauri::async_runtime::JoinHandle::Tokio(tokio::spawn(
            crate::alerts::run(Arc::clone(&ctrl)),
        ));
        let scheduler_handle = tauri::async_runtime::JoinHandle::Tokio(tokio::spawn(
            crate::scheduler::run(Arc::clone(&ctrl)),
        ));
        ctrl.register_background_worker(alerts_handle);
        ctrl.register_background_worker(scheduler_handle);

        ctrl.handle_window_control_headless(WindowControlRequest {
            action: WindowControlAction::HideToTray,
            initial_tab: None,
            focus_account_id: None,
        })
        .await
        .unwrap();
        assert!(!*shutdown_rx.borrow());
        assert_eq!(ctrl.background_workers.lock().unwrap().len(), 2);

        tokio::join!(ctrl.shutdown_gracefully(), ctrl.shutdown_gracefully());
        assert!(*shutdown_rx.borrow_and_update());
        assert!(ctrl.background_workers.lock().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_gracefully_drains_workers_concurrently_without_starvation_and_aborts_children() {
        let dir = std::env::temp_dir().join(format!("aisw-workers-concurrent-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let ctrl = Arc::new(AppController::new(store, Arc::new(TestSink::default())));

        let fast_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fast_flag = Arc::clone(&fast_finished);
        let mut fast_shutdown = ctrl.runtime.subscribe_shutdown();
        let fast_worker = tauri::async_runtime::JoinHandle::Tokio(tokio::spawn(async move {
            let _ = fast_shutdown.changed().await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            fast_flag.store(true, Ordering::Release);
        }));

        // Stuck first worker must not starve the second worker from finishing concurrently.
        let slow_worker = tauri::async_runtime::JoinHandle::Tokio(tokio::spawn(async move {
            futures_util::future::pending::<()>().await;
        }));
        ctrl.register_background_worker(slow_worker);
        ctrl.register_background_worker(fast_worker);

        let (child_aborted_tx, child_aborted_rx) = tokio::sync::oneshot::channel::<()>();
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }
        let signal = DropSignal(Some(child_aborted_tx));
        let child_guard = crate::runtime::AbortOnDrop(Some(tokio::spawn(async move {
            let _keep = signal;
            futures_util::future::pending::<()>().await;
        })));
        drop(child_guard);
        assert!(tokio::time::timeout(Duration::from_secs(1), child_aborted_rx)
            .await
            .is_ok());

        ctrl.shutdown_gracefully().await;
        assert!(fast_finished.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cmd05_import_and_cmd01_self_heal_extract_codex_emails_offline() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        fn jwt_with(payload: serde_json::Value) -> String {
            let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
            let pay = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
            format!("{hdr}.{pay}.sig")
        }

        let dir = std::env::temp_dir().join(format!("aisw-cmd01-email-heal-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let default_dir = dir.join("default_codex");
        fs::create_dir_all(&default_dir).unwrap();
        fs::write(
            default_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": jwt_with(serde_json::json!({"exp": 4_102_444_800_i64})),
                    "id_token": jwt_with(serde_json::json!({"email": "Default.User@Company.VN"}))
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let isolated_dir = store.account_dir(&ToolId::Codex, "cdx_heal1").unwrap();
        fs::create_dir_all(&isolated_dir).unwrap();
        fs::write(
            isolated_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": jwt_with(serde_json::json!({
                        "exp": 4_102_444_800_i64,
                        "https://api.openai.com/profile": { "email": "Iso.Slot@Company.VN" }
                    }))
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut st = StoredState::default();
        st.settings.auto_start_proxy = false;
        st.tool_setups.codex.default_config_dir = Some(default_dir.to_string_lossy().to_string());
        st.codex_accounts = vec![
            StoredCodexAccount {
                id: "cdx_heal1".into(),
                name: "Missing Email Slot".into(),
                email: None,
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
                id: "cdx_missing_file".into(),
                name: "No Auth File".into(),
                email: None,
                plan: None,
                is_default: false,
                order: 2,
                state: AccountState::NeedsLogin,
                pool_enabled: true,
                weekly_lock: None,
                quota: None,
                last_used_at: None,
            },
        ];
        store.save_state(&st).unwrap();

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), Arc::clone(&sink) as Arc<dyn AppEventSink>);
        ctrl.agy_backend = Arc::new(MockAgy::with_emails(vec![], None));
        struct FixedCliDetect(CliSetupInfo);
        impl CliDetectBackend for FixedCliDetect {
            fn detect(&self, prev: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
                let mut out = prev.cloned().unwrap_or_default();
                out.codex = self.0.clone();
                out
            }
        }
        ctrl.cli_detect_backend = Arc::new(FixedCliDetect(st.tool_setups.codex.clone()));

        let snap = ctrl.load_snapshot().await.unwrap();
        assert_eq!(
            snap.codex_accounts[0].email.as_deref(),
            Some("iso.slot@company.vn")
        );
        assert_eq!(snap.codex_accounts[1].email, None);

        let after_import = ctrl
            .import_default_codex_account(ImportDefaultCodexRequest {
                name: "Machine Default".into(),
            })
            .await
            .unwrap();
        let def = after_import
            .codex_accounts
            .iter()
            .find(|a| a.id == "default-codex")
            .unwrap();
        assert_eq!(def.email.as_deref(), Some("default.user@company.vn"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    struct ImmutableFileGuard(PathBuf);

    #[cfg(target_os = "macos")]
    impl ImmutableFileGuard {
        fn lock(file_path: &Path) -> Self {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let c_path = CString::new(file_path.as_os_str().as_bytes()).unwrap();
            let rc = unsafe { libc::chflags(c_path.as_ptr(), libc::UF_IMMUTABLE) };
            assert_eq!(rc, 0, "chflags(UF_IMMUTABLE) failed");
            Self(file_path.to_path_buf())
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for ImmutableFileGuard {
        fn drop(&mut self) {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            if let Ok(c_path) = CString::new(self.0.as_os_str().as_bytes()) {
                unsafe {
                    libc::chflags(c_path.as_ptr(), 0);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cmd01_locked_keychain_degrades_gracefully_without_blocking_app() {
        let dir = std::env::temp_dir().join(format!("aisw-mac-kc-lock-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.settings.auto_start_proxy = true;
        store.save_state(&state).unwrap();

        crate::platform::vault::set_test_keychain_locked(&store, true);

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = Arc::new(MockAgy::with_emails(vec![], None));
        ctrl.cli_detect_backend = Arc::new(MockCliDetect);

        let snap = ctrl.load_snapshot().await.unwrap();
        assert_eq!(snap.proxy_status.state, ProxyServerState::Errored);
        assert!(snap
            .warnings
            .iter()
            .any(|w| w == crate::platform::types::MSG_MACOS_KEYCHAIN_ERR));
        assert!(
            !store.proxy_key_path().exists(),
            "macOS Keychain failure must NEVER fall back to plaintext key file on disk"
        );

        crate::platform::vault::set_test_keychain_locked(&store, false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cmd18_macos_rotate_key_rolls_back_keychain_when_state_write_fails() {
        let dir = std::env::temp_dir().join(format!("aisw-mac-cmd18-rb-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let init = load_or_init_proxy_key(&store).unwrap();
        let mut state = StoredState::default();
        state.proxy_config.key_last4 = init.key_last4.clone();
        state.proxy_config.key_prefix = init.key_prefix.clone();
        store.save_state(&state).unwrap();

        let sink = Arc::new(TestSink::default());
        let ctrl = AppController::new(store.clone(), sink);
        ctrl.runtime.set_api_key_secret(init.secret.clone());

        let ro_guard = ImmutableFileGuard::lock(&store.state_path());
        let err = ctrl.rotate_proxy_api_key().await.unwrap_err();
        drop(ro_guard);
        assert_eq!(err.code, ErrorCode::ErrCredentialStore);

        assert_eq!(read_proxy_key(&store).unwrap(), init.secret);
        assert_eq!(*ctrl.runtime.api_key_secret.read().unwrap(), init.secret);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cmd19_cmd20_macos_unsupported_platform_and_manual_status_tests() {
        let dir = std::env::temp_dir().join(format!("aisw-mac-agy-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.settings.auto_start_proxy = false;
        state.tool_setups.antigravity = CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some("/usr/local/bin/agy".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: CliSetupSource::Default,
            ..CliSetupInfo::empty(ToolId::Antigravity)
        };
        store.save_state(&state).unwrap();

        let sink = Arc::new(TestSink::default());
        let mut ctrl = AppController::new(store.clone(), sink);
        ctrl.agy_backend = Arc::new(MockAgy::with_emails(
            vec![Some("mac.user@example.com".into())],
            None,
        ));

        let status = ctrl.get_antigravity_login_status().await.unwrap();
        assert!(status.installed);
        assert!(status.logged_in);
        assert_eq!(status.email.as_deref(), Some("mac.user@example.com"));
        assert_eq!(status.version.as_deref(), Some("1.5.30"));

        let swap_err = ctrl
            .swap_antigravity_account(SwapAntigravityRequest {
                account_id: "agy_any".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(swap_err.code, ErrorCode::UnsupportedPlatform);

        let reauth_err = ctrl
            .start_antigravity_login(StartAgyLoginRequest {
                mode: StartAgyLoginMode::Reauth,
                account_id: Some("agy_any".into()),
            })
            .await
            .unwrap_err();
        assert_eq!(reauth_err.code, ErrorCode::UnsupportedPlatform);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cmd23_macos_update_settings_rolls_back_port_and_launchagent_when_state_write_fails() {
        struct MockStartup(Arc<std::sync::atomic::AtomicBool>);
        impl StartupRegistryBackend for MockStartup {
            fn set_launch_on_startup(&self, enabled: bool) -> Result<(), ErrorPayload> {
                self.0.store(enabled, Ordering::Release);
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("aisw-mac-cmd23-rb-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let _init = load_or_init_proxy_key(&store).unwrap();

        let p1 = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let port1 = p1.local_addr().unwrap().port();
        drop(p1);
        let p2 = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let port2 = p2.local_addr().unwrap().port();
        drop(p2);

        let mut state = StoredState::default();
        state.proxy_config.port = port1;
        state.settings.launch_on_startup = false;
        store.save_state(&state).unwrap();

        let launch_state = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = Arc::new(TestSink::default());
        let ctrl = AppController::new(store.clone(), sink)
            .with_startup_backend(Arc::new(MockStartup(Arc::clone(&launch_state))));

        ctrl.start_codex_proxy().await.unwrap();
        assert_eq!(ctrl.runtime.port.load(Ordering::Acquire), port1);

        let ro_guard = ImmutableFileGuard::lock(&store.state_path());
        let err = ctrl
            .update_app_settings(UpdateSettingsRequest {
                proxy_port: Some(port2),
                launch_on_startup: Some(true),
                ..Default::default()
            })
            .await
            .unwrap_err();
        drop(ro_guard);
        assert_eq!(err.code, ErrorCode::ErrUpstream);

        assert_eq!(ctrl.runtime.port.load(Ordering::Acquire), port1);
        assert!(!launch_state.load(Ordering::Acquire));
        assert!(ProxyServerHandle::bind_loopback(port2).await.is_ok());

        ctrl.shutdown_gracefully().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cmd27_macos_update_cli_tool_allows_npm_codex_and_blocks_non_npm_and_agy() {
        use axum::{routing::get, Json, Router};
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!("aisw-mac-cmd27-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let mock_app = Router::new().route(
            "/@openai/codex/latest",
            get(|| async {
                Json(serde_json::json!({
                    "name": "@openai/codex",
                    "version": "0.178.0"
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let npm_root = dir.join("lib/node_modules/@openai/codex/bin");
        let npm_bin_dir = dir.join("bin");
        fs::create_dir_all(&npm_root).unwrap();
        fs::create_dir_all(&npm_bin_dir).unwrap();
        let codex_target = npm_root.join("codex");
        let npm_cli = npm_bin_dir.join("npm");
        fs::write(&codex_target, "#!/bin/sh\necho codex-cli 0.175.0\n").unwrap();
        fs::write(&npm_cli, "#!/bin/sh\nexit 0\n").unwrap();
        for p in [&codex_target, &npm_cli] {
            let mut perms = fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(p, perms).unwrap();
        }
        let npm_codex_symlink = npm_bin_dir.join("codex");
        std::os::unix::fs::symlink(&codex_target, &npm_codex_symlink).unwrap();

        let mut init_state = StoredState::default();
        init_state.tool_setups.codex = CliSetupInfo {
            tool_id: ToolId::Codex,
            binary_path: Some(npm_codex_symlink.to_string_lossy().to_string()),
            default_config_dir: None,
            detected: true,
            version: Some("codex-cli 0.175.0".into()),
            source: CliSetupSource::Default,
            latest_version: Some("0.178.0".into()),
            update_available: true,
            version_checked_at: None,
        };
        init_state.tool_setups.antigravity = CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some("/usr/local/bin/agy".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: CliSetupSource::Default,
            ..CliSetupInfo::empty(ToolId::Antigravity)
        };
        store.save_state(&init_state).unwrap();

        struct MockDetect(Arc<std::sync::atomic::AtomicBool>);
        impl CliDetectBackend for MockDetect {
            fn detect(&self, existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
                let mut next = existing.cloned().unwrap_or_default();
                if self.0.load(Ordering::Acquire) {
                    next.codex.version = Some("codex-cli 0.178.0".into());
                }
                next
            }
        }
        struct MockUpdate(Arc<std::sync::atomic::AtomicBool>);
        impl CliUpdateBackend for MockUpdate {
            fn update_codex(&self, _bin: Option<&Path>) -> Result<(), ErrorPayload> {
                self.0.store(true, Ordering::Release);
                Ok(())
            }
            fn update_agy(&self, _bin: &Path) -> Result<(), ErrorPayload> {
                unreachable!("Antigravity update must be rejected before backend call on macOS")
            }
            fn discover_codex_models(&self, _bin: &Path) -> Option<Vec<String>> {
                Some(vec!["gpt-6.3-astra".into()])
            }
        }

        let upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut ctrl = AppController::new(store.clone(), Arc::new(TestSink::default()));
        ctrl.cli_detect_backend = Arc::new(MockDetect(Arc::clone(&upgraded)));
        ctrl.cli_update_backend = Arc::new(MockUpdate(Arc::clone(&upgraded)));
        Arc::get_mut(&mut ctrl.runtime)
            .unwrap()
            .endpoints
            .codex_npm_latest_url = format!("http://127.0.0.1:{port}/@openai/codex/latest");

        let ok = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Codex,
            })
            .await
            .unwrap();
        assert!(ok.updated);
        assert_eq!(ok.current_version.as_deref(), Some("codex-cli 0.178.0"));

        // Non-npm Codex (e.g. Homebrew) -> UnsupportedPlatform with manual hint
        store
            .update_state(|st| {
                st.tool_setups.codex.binary_path = Some("/opt/homebrew/bin/codex".into());
                Ok(())
            })
            .unwrap();
        let hb_err = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Codex,
            })
            .await
            .unwrap_err();
        assert_eq!(hb_err.code, ErrorCode::UnsupportedPlatform);
        assert!(hb_err.message.contains("brew upgrade codex"));

        // Antigravity -> UnsupportedPlatform on macOS
        let agy_err = ctrl
            .update_cli_tool(UpdateCliRequest {
                tool_id: ToolId::Antigravity,
            })
            .await
            .unwrap_err();
        assert_eq!(agy_err.code, ErrorCode::UnsupportedPlatform);

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
