use crate::models::{
    compute_initials, AccountState, AntigravityAccount, AppEventSink, ErrorCode, ErrorPayload,
    LoginDoneEvent, LoginStatus, OrphanAccountDir, OrphanScanResponse, OrphanSummary,
    StartAgyLoginMode, StartCodexLoginMode, StoredCodexAccount, ToolId, MSG17_CREDENTIAL_STORE,
};
use crate::quota::{
    parse_agy_usage_json, preserve_quota_on_error, run_quota_tick, AgyCliBackend, QuotaTrigger,
    WorkerQuotaTickPayload,
};
use crate::refresh::read_codex_auth_info;
use crate::runtime::{
    build_app_snapshot, ActiveAgyAuth, ActiveCodexLogin, AgyAuthKind, AppLocks, ProxyRuntimeState,
};
use crate::store::Store;
use crate::win_cli;
use crate::win_junction::{format_size_label, safe_remove_dir_tree, scan_dir_stats_no_follow};
use crate::win_vault::save_agy_cred_dpapi;
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;
use uuid::Uuid;

pub const DEFAULT_LOGIN_WATCH_TIMEOUT: Duration = Duration::from_secs(180);
pub const DEFAULT_LOGIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub trait ManagedChild: Send {
    fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error>;
    fn kill_and_wait(&mut self);
}

impl ManagedChild for Child {
    fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
        match self.try_wait()? {
            Some(status) => Ok(Some(status.success())),
            None => Ok(None),
        }
    }

    fn kill_and_wait(&mut self) {
        let _ = self.kill();
        let _ = self.wait();
    }
}

pub trait LoginProcessBackend: Send + Sync {
    fn spawn_codex_login(
        &self,
        binary_path: &Path,
        codex_home: &Path,
    ) -> Result<Box<dyn ManagedChild>, ErrorPayload>;
    fn spawn_agy_login(&self, binary_path: &Path) -> Result<Box<dyn ManagedChild>, ErrorPayload>;
}

#[derive(Default)]
pub struct RealLoginProcessBackend;

impl LoginProcessBackend for RealLoginProcessBackend {
    fn spawn_codex_login(
        &self,
        binary_path: &Path,
        codex_home: &Path,
    ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
        let child = win_cli::spawn_codex_login(binary_path, codex_home)?;
        Ok(Box::new(child))
    }

    fn spawn_agy_login(&self, binary_path: &Path) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
        let child = win_cli::spawn_agy_login(binary_path)?;
        Ok(Box::new(child))
    }
}

pub struct CodexLoginLockGuard {
    locks: Arc<AppLocks>,
    finished: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
}

impl CodexLoginLockGuard {
    pub fn try_acquire(
        locks: Arc<AppLocks>,
        pending_id: String,
        mode: StartCodexLoginMode,
        account_id: String,
    ) -> Result<(Self, Arc<AtomicBool>, Arc<Notify>), ErrorPayload> {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let done_notify = Arc::new(Notify::new());
        let finished = Arc::new(AtomicBool::new(false));

        let mut slot = locks
            .codex_login_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return Err(ErrorPayload::new(
                ErrorCode::ErrConflict,
                "Đang có tiến trình đăng nhập Codex khác đang mở, vui lòng hoàn tất hoặc hủy trước.",
            ));
        }
        *slot = Some(ActiveCodexLogin {
            pending_id,
            mode,
            account_id,
            cancel_flag: Arc::clone(&cancel_flag),
            cancel_notify: Arc::clone(&cancel_notify),
            done_notify: Arc::clone(&done_notify),
        });
        drop(slot);
        Ok((
            Self {
                locks,
                finished,
                done_notify,
            },
            cancel_flag,
            cancel_notify,
        ))
    }
}

impl Drop for CodexLoginLockGuard {
    fn drop(&mut self) {
        *self
            .locks
            .codex_login_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.finished.store(true, Ordering::Release);
        self.done_notify.notify_waiters();
    }
}

pub struct AgyAuthLockGuard {
    locks: Arc<AppLocks>,
    finished: Arc<AtomicBool>,
    done_notify: Option<Arc<Notify>>,
}

impl AgyAuthLockGuard {
    pub fn try_acquire_swap(locks: Arc<AppLocks>) -> Result<Self, ErrorPayload> {
        let mut slot = locks
            .agy_auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return Err(ErrorPayload::new(
                ErrorCode::ErrConflict,
                "Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi, vui lòng đợi hoàn tất.",
            ));
        }
        *slot = Some(ActiveAgyAuth {
            kind: AgyAuthKind::Swap,
        });
        drop(slot);
        Ok(Self {
            locks,
            finished: Arc::new(AtomicBool::new(false)),
            done_notify: None,
        })
    }

    pub fn try_acquire_login(
        locks: Arc<AppLocks>,
        pending_id: String,
        target_account_id: Option<String>,
        previous_account_id: Option<String>,
    ) -> Result<(Self, Arc<AtomicBool>, Arc<Notify>), ErrorPayload> {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let done_notify = Arc::new(Notify::new());
        let finished = Arc::new(AtomicBool::new(false));

        let mut slot = locks
            .agy_auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return Err(ErrorPayload::new(
                ErrorCode::ErrConflict,
                "Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi, vui lòng đợi hoàn tất.",
            ));
        }
        *slot = Some(ActiveAgyAuth {
            kind: AgyAuthKind::Login {
                pending_id,
                target_account_id,
                previous_account_id,
                cancel_flag: Arc::clone(&cancel_flag),
                cancel_notify: Arc::clone(&cancel_notify),
                done_notify: Arc::clone(&done_notify),
            },
        });
        drop(slot);
        Ok((
            Self {
                locks,
                finished,
                done_notify: Some(done_notify),
            },
            cancel_flag,
            cancel_notify,
        ))
    }
}

impl Drop for AgyAuthLockGuard {
    fn drop(&mut self) {
        *self
            .locks
            .agy_auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.finished.store(true, Ordering::Release);
        if let Some(ref notify) = self.done_notify {
            notify.notify_waiters();
        }
    }
}

#[derive(Clone, Debug)]
pub struct AgyLoginWatchJob {
    pub pending_id: String,
    pub mode: StartAgyLoginMode,
    pub target_account_id: Option<String>,
    pub previous_account_id: Option<String>,
    pub binary_path: PathBuf,
    pub timeout: Duration,
    pub poll_interval: Duration,
}

#[derive(Clone, Debug)]
pub struct CodexLoginWatchJob {
    pub pending_id: String,
    pub mode: StartCodexLoginMode,
    pub account_id: String,
    pub account_name: Option<String>,
    pub config_dir: PathBuf,
    pub binary_path: PathBuf,
    pub timeout: Duration,
    pub poll_interval: Duration,
}

fn emit_snapshot_and_tray(store: &Store, runtime: &ProxyRuntimeState, sink: &dyn AppEventSink) {
    if let Ok(outcome) = store.load_state_resilient() {
        let snap = build_app_snapshot(&outcome.state, runtime, Vec::new());
        sink.emit_snapshot_changed(&snap);
        sink.rebuild_tray();
    }
}

pub struct LoginWatchDeps {
    pub store: Store,
    pub runtime: Arc<ProxyRuntimeState>,
    pub locks: Arc<AppLocks>,
    pub sink: Arc<dyn AppEventSink>,
    pub agy_backend: Arc<dyn AgyCliBackend>,
    pub proc_backend: Arc<dyn LoginProcessBackend>,
}

pub async fn run_agy_login_watcher(
    _guard: AgyAuthLockGuard,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    deps: LoginWatchDeps,
    job: AgyLoginWatchJob,
) {
    let LoginWatchDeps {
        store,
        runtime,
        sink,
        agy_backend,
        proc_backend,
        ..
    } = deps;
    let bin = job.binary_path.clone();
    let backend = Arc::clone(&agy_backend);
    let pre_status = tokio::task::spawn_blocking(move || backend.login_status(&bin)).await;

    if let Ok(Ok(Some(_))) = pre_status {
        let bin2 = job.binary_path.clone();
        let backend2 = Arc::clone(&agy_backend);
        let logout_res = tokio::task::spawn_blocking(move || backend2.logout(&bin2)).await;
        match logout_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                sink.emit_agy_login_done(&LoginDoneEvent {
                    pending_id: job.pending_id,
                    tool_id: ToolId::Antigravity,
                    status: LoginStatus::Error,
                    account_id: None,
                    previous_account_id: job.previous_account_id,
                    error_code: Some(ErrorCode::ErrUpstream),
                    message: e.message,
                });
                return;
            }
            Err(e) => {
                sink.emit_agy_login_done(&LoginDoneEvent {
                    pending_id: job.pending_id,
                    tool_id: ToolId::Antigravity,
                    status: LoginStatus::Error,
                    account_id: None,
                    previous_account_id: job.previous_account_id,
                    error_code: Some(ErrorCode::ErrUpstream),
                    message: e.to_string(),
                });
                return;
            }
        }
    }

    let _ = store.update_state(|st| {
        st.active_antigravity_account_id = None;
        Ok(())
    });
    emit_snapshot_and_tray(&store, &runtime, sink.as_ref());

    let mut child = match proc_backend.spawn_agy_login(&job.binary_path) {
        Ok(c) => c,
        Err(e) => {
            sink.emit_agy_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Antigravity,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: job.previous_account_id,
                error_code: Some(e.code),
                message: e.message,
            });
            return;
        }
    };

    let started = Instant::now();
    loop {
        if cancel_flag.load(Ordering::Acquire) {
            child.kill_and_wait();
            let bin_chk = job.binary_path.clone();
            let backend_chk = Arc::clone(&agy_backend);
            let logged_in = tokio::task::spawn_blocking(move || backend_chk.login_status(&bin_chk))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
            if logged_in.is_none() {
                let _ = store.update_state(|st| {
                    st.active_antigravity_account_id = None;
                    Ok(())
                });
            }
            emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
            sink.emit_agy_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Antigravity,
                status: LoginStatus::Cancelled,
                account_id: None,
                previous_account_id: job.previous_account_id,
                error_code: None,
                message: "Login cancelled".to_string(),
            });
            return;
        }

        if started.elapsed() >= job.timeout {
            child.kill_and_wait();
            let _ = store.update_state(|st| {
                st.active_antigravity_account_id = None;
                Ok(())
            });
            emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
            sink.emit_agy_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Antigravity,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: job.previous_account_id,
                error_code: Some(ErrorCode::ErrUpstream),
                message: "Login timed out after 180s".to_string(),
            });
            return;
        }

        let bin_poll = job.binary_path.clone();
        let backend_poll = Arc::clone(&agy_backend);
        let status_email = tokio::task::spawn_blocking(move || backend_poll.login_status(&bin_poll))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();

        if let Some(raw_email) = status_email {
            let norm_email = raw_email.trim().to_ascii_lowercase();
            let backend_cred = Arc::clone(&agy_backend);
            let cred_res = tokio::task::spawn_blocking(move || backend_cred.cred_read()).await;
            let cred = match cred_res {
                Ok(Ok(Some(c))) => c,
                _ => {
                    child.kill_and_wait();
                    let _ = store.update_state(|st| {
                        st.active_antigravity_account_id = None;
                        Ok(())
                    });
                    emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
                    sink.emit_agy_login_done(&LoginDoneEvent {
                        pending_id: job.pending_id,
                        tool_id: ToolId::Antigravity,
                        status: LoginStatus::Error,
                        account_id: None,
                        previous_account_id: job.previous_account_id,
                        error_code: Some(ErrorCode::ErrCredentialStore),
                        message: MSG17_CREDENTIAL_STORE.to_string(),
                    });
                    return;
                }
            };

            child.kill_and_wait();

            let now = Utc::now();
            let bin_usage = job.binary_path.clone();
            let backend_usage = Arc::clone(&agy_backend);
            let usage_res = tokio::task::spawn_blocking(move || {
                backend_usage
                    .usage_json(&bin_usage)
                    .and_then(|val| parse_agy_usage_json(&val, now))
            })
            .await
            .unwrap_or_else(|e| Err(ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())));

            let mut reauth_mismatch = false;
            let mut synced_id = String::new();
            let saved_res = store.update_state(|st| {
                let target_email = job.target_account_id.as_ref().and_then(|tid| {
                    st.antigravity_accounts
                        .iter()
                        .find(|a| &a.id == tid)
                        .map(|a| a.email.clone())
                });
                if job.mode == StartAgyLoginMode::Reauth {
                    if let Some(ref expected_email) = target_email {
                        if !expected_email.eq_ignore_ascii_case(&norm_email) {
                            reauth_mismatch = true;
                        }
                    }
                }

                let existing_idx = st
                    .antigravity_accounts
                    .iter()
                    .position(|a| a.email.eq_ignore_ascii_case(&norm_email));
                synced_id = if let Some(idx) = existing_idx {
                    st.antigravity_accounts[idx].id.clone()
                } else {
                    let new_id = format!("agy_{}", &Uuid::new_v4().simple().to_string()[..8]);
                    st.antigravity_accounts.push(AntigravityAccount {
                        id: new_id.clone(),
                        email: norm_email.clone(),
                        name: norm_email.clone(),
                        initials: compute_initials(&norm_email),
                        plan: None,
                        state: AccountState::Idle,
                        quota: None,
                        last_used_at: Some(now.to_rfc3339()),
                    });
                    new_id
                };

                save_agy_cred_dpapi(&store, &synced_id, &cred)
                    .map_err(|e| anyhow::anyhow!(e.message))?;

                if let Some(acc) = st
                    .antigravity_accounts
                    .iter_mut()
                    .find(|a| a.id == synced_id)
                {
                    acc.state = AccountState::Idle;
                    acc.last_used_at = Some(now.to_rfc3339());
                    match &usage_res {
                        Ok(q) => {
                            acc.plan = q.plan.clone().or_else(|| acc.plan.clone());
                            acc.quota = Some(q.clone());
                        }
                        Err(e) => {
                            let preserved = preserve_quota_on_error(
                                acc.quota.as_ref(),
                                &e.message,
                                None,
                                now,
                                true,
                            );
                            acc.quota = Some(preserved);
                        }
                    }
                }
                st.active_antigravity_account_id = Some(synced_id.clone());
                Ok(st.clone())
            });

            match saved_res {
                Ok(saved) => {
                    let snap = build_app_snapshot(&saved, &runtime, Vec::new());
                    sink.emit_snapshot_changed(&snap);
                    sink.rebuild_tray();
                    if reauth_mismatch {
                        sink.emit_agy_login_done(&LoginDoneEvent {
                            pending_id: job.pending_id,
                            tool_id: ToolId::Antigravity,
                            status: LoginStatus::Error,
                            account_id: job.target_account_id,
                            previous_account_id: job.previous_account_id,
                            error_code: Some(ErrorCode::ErrConflict),
                            message: "Tài khoản Google vừa đăng nhập khác với tài khoản cần xác thực lại (phiên mới đã được lưu riêng).".to_string(),
                        });
                    } else {
                        sink.emit_agy_login_done(&LoginDoneEvent {
                            pending_id: job.pending_id,
                            tool_id: ToolId::Antigravity,
                            status: LoginStatus::Success,
                            account_id: Some(synced_id),
                            previous_account_id: job.previous_account_id,
                            error_code: None,
                            message: "Đăng nhập Antigravity thành công.".to_string(),
                        });
                    }
                }
                Err(e) => {
                    sink.emit_agy_login_done(&LoginDoneEvent {
                        pending_id: job.pending_id,
                        tool_id: ToolId::Antigravity,
                        status: LoginStatus::Error,
                        account_id: None,
                        previous_account_id: job.previous_account_id,
                        error_code: Some(ErrorCode::ErrCredentialStore),
                        message: e.to_string(),
                    });
                }
            }
            return;
        }

        tokio::select! {
            _ = cancel_notify.notified() => {}
            _ = tokio::time::sleep(job.poll_interval) => {}
        }
    }
}

pub fn is_codex_auth_ready(
    config_dir: &Path,
    mode: StartCodexLoginMode,
    started_at: SystemTime,
) -> bool {
    let auth_path = config_dir.join("auth.json");
    let Some(info) = read_codex_auth_info(config_dir) else {
        return false;
    };
    if info.access_token.is_none() {
        return false;
    }
    if mode == StartCodexLoginMode::Relogin {
        let Ok(meta) = fs::metadata(&auth_path) else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return false;
        };
        return modified >= started_at;
    }
    true
}

pub async fn run_codex_login_watcher(
    _guard: CodexLoginLockGuard,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    deps: LoginWatchDeps,
    job: CodexLoginWatchJob,
) {
    let LoginWatchDeps {
        store,
        runtime,
        locks,
        sink,
        agy_backend,
        proc_backend,
    } = deps;
    let started_at = SystemTime::now();
    let mut child = match proc_backend.spawn_codex_login(&job.binary_path, &job.config_dir) {
        Ok(c) => c,
        Err(e) => {
            if job.mode == StartCodexLoginMode::NewProfile {
                let _ = safe_remove_dir_tree(&job.config_dir);
            }
            emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
            sink.emit_codex_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Codex,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: None,
                error_code: Some(e.code),
                message: e.message,
            });
            return;
        }
    };

    let started = Instant::now();
    loop {
        if cancel_flag.load(Ordering::Acquire) {
            child.kill_and_wait();
            if job.mode == StartCodexLoginMode::NewProfile {
                let _ = safe_remove_dir_tree(&job.config_dir);
            }
            emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
            sink.emit_codex_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Codex,
                status: LoginStatus::Cancelled,
                account_id: None,
                previous_account_id: None,
                error_code: None,
                message: "Login cancelled".to_string(),
            });
            return;
        }

        if is_codex_auth_ready(&job.config_dir, job.mode, started_at) {
            child.kill_and_wait();
            finalize_codex_login_success(
                &store,
                &runtime,
                &locks,
                sink.as_ref(),
                agy_backend.as_ref(),
                &job,
            )
            .await;
            return;
        }

        if let Ok(Some(_)) = child.try_wait_exited() {
            // Re-check auth.json once after exit in case it was written just before exiting
            if is_codex_auth_ready(&job.config_dir, job.mode, started_at) {
                finalize_codex_login_success(
                    &store,
                    &runtime,
                    &locks,
                    sink.as_ref(),
                    agy_backend.as_ref(),
                    &job,
                )
                .await;
                return;
            }
            if job.mode == StartCodexLoginMode::NewProfile {
                let _ = safe_remove_dir_tree(&job.config_dir);
            }
            emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
            sink.emit_codex_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Codex,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: None,
                error_code: Some(ErrorCode::ErrUpstream),
                message: "Tiến trình codex login đã thoát trước khi hoàn tất xác thực.".to_string(),
            });
            return;
        }

        if started.elapsed() >= job.timeout {
            child.kill_and_wait();
            if job.mode == StartCodexLoginMode::NewProfile {
                let _ = safe_remove_dir_tree(&job.config_dir);
            }
            emit_snapshot_and_tray(&store, &runtime, sink.as_ref());
            sink.emit_codex_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Codex,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: None,
                error_code: Some(ErrorCode::ErrUpstream),
                message: "Login timed out after 180s".to_string(),
            });
            return;
        }

        tokio::select! {
            _ = cancel_notify.notified() => {}
            _ = tokio::time::sleep(job.poll_interval) => {}
        }
    }
}

async fn finalize_codex_login_success(
    store: &Store,
    runtime: &ProxyRuntimeState,
    locks: &AppLocks,
    sink: &dyn AppEventSink,
    agy_backend: &dyn AgyCliBackend,
    job: &CodexLoginWatchJob,
) {
    runtime.clear_errored_and_cooldown(&job.account_id);
    let saved = store.update_state(|st| {
        match job.mode {
            StartCodexLoginMode::NewProfile => {
                if !st.codex_accounts.iter().any(|a| a.id == job.account_id) {
                    let max_order = st.codex_accounts.iter().map(|a| a.order).max().unwrap_or(0);
                    st.codex_accounts.push(StoredCodexAccount {
                        id: job.account_id.clone(),
                        name: job
                            .account_name
                            .clone()
                            .unwrap_or_else(|| "Codex Account".to_string()),
                        plan: None,
                        is_default: false,
                        order: max_order + 1,
                        state: AccountState::Idle,
                        pool_enabled: true,
                        weekly_lock: None,
                        quota: None,
                        last_used_at: None,
                    });
                }
            }
            StartCodexLoginMode::Relogin => {
                if let Some(acc) = st.codex_accounts.iter_mut().find(|a| a.id == job.account_id) {
                    acc.state = AccountState::Idle;
                }
            }
        }
        Ok(st.clone())
    });

    if let Ok(st) = saved {
        if runtime.is_running() && runtime.serving_id().is_none() {
            if let Some(first) = crate::runtime::eligible_codex_accounts(
                &st,
                runtime,
                &HashSet::new(),
                Utc::now(),
            )
            .first()
            {
                runtime.set_serving_id(Some(first.id.clone()));
            }
        }
    }

    let _ = run_quota_tick(
        store,
        runtime,
        locks,
        sink,
        agy_backend,
        WorkerQuotaTickPayload {
            tool_id: Some(ToolId::Codex),
            account_id: Some(job.account_id.clone()),
            trigger: QuotaTrigger::AccountAdded,
            force: true,
            discover_models: job.mode == StartCodexLoginMode::NewProfile,
        },
    )
    .await;

    emit_snapshot_and_tray(store, runtime, sink);
    sink.emit_codex_login_done(&LoginDoneEvent {
        pending_id: job.pending_id.clone(),
        tool_id: ToolId::Codex,
        status: LoginStatus::Success,
        account_id: Some(job.account_id.clone()),
        previous_account_id: None,
        error_code: None,
        message: "Đăng nhập Codex thành công.".to_string(),
    });
}

pub fn scan_orphan_profile_dirs(
    store: &Store,
    runtime: &ProxyRuntimeState,
    locks: &AppLocks,
) -> Result<OrphanScanResponse, ErrorPayload> {
    let state = store
        .load_state_resilient()
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?
        .state;

    let known_codex: HashSet<String> = state.codex_accounts.iter().map(|a| a.id.clone()).collect();
    let known_agy: HashSet<String> = state
        .antigravity_accounts
        .iter()
        .map(|a| a.id.clone())
        .collect();
    let active_new_codex = locks.active_new_profile_codex_id();

    let mut items = Vec::new();
    for (tool_id, known_set) in [
        (ToolId::Codex, &known_codex),
        (ToolId::Antigravity, &known_agy),
    ] {
        let root = store.tool_accounts_root(&tool_id);
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().to_string();
            if known_set.contains(&id) {
                continue;
            }
            if tool_id == ToolId::Codex && active_new_codex.as_deref() == Some(id.as_str()) {
                continue;
            }
            let stats = scan_dir_stats_no_follow(&path, None).unwrap_or(crate::win_junction::DirScanStats {
                size_bytes: 0,
                latest_mtime: None,
                in_use: true,
            });
            items.push(OrphanAccountDir {
                tool_id,
                id,
                path: path.to_string_lossy().to_string(),
                size_bytes: stats.size_bytes,
                size_label: format_size_label(stats.size_bytes),
                in_use: stats.in_use,
            });
        }
    }

    items.sort_by(|a, b| {
        a.tool_id
            .as_str()
            .cmp(b.tool_id.as_str())
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_size_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    let summary = OrphanSummary {
        count: items.len(),
        total_size_bytes,
        total_size_label: format_size_label(total_size_bytes),
    };
    *runtime
        .orphan_summary
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = summary.clone();

    Ok(OrphanScanResponse { items, summary })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AppSnapshot;
    use crate::store::StoredState;
    use crate::win_junction::create_directory_junction;
    use crate::win_vault::{load_agy_cred_dpapi, WinCredentialRecord};
    use serde_json::Value;
    use std::sync::Mutex as StdMutex;
    use windows_sys::Win32::Security::Credentials::{CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC};

    #[derive(Default)]
    struct TestSink {
        agy_done: StdMutex<Vec<LoginDoneEvent>>,
        codex_done: StdMutex<Vec<LoginDoneEvent>>,
        snapshots: StdMutex<Vec<AppSnapshot>>,
    }

    impl AppEventSink for TestSink {
        fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
            self.snapshots.lock().unwrap().push(snapshot.clone());
        }
        fn emit_auto_switched(&self, _event: &crate::models::FailoverEvent) {}
        fn emit_prime_now_done(&self, _event: &crate::models::PrimeNowDoneEvent) {}
        fn emit_codex_login_done(&self, event: &LoginDoneEvent) {
            self.codex_done.lock().unwrap().push(event.clone());
        }
        fn emit_agy_login_done(&self, event: &LoginDoneEvent) {
            self.agy_done.lock().unwrap().push(event.clone());
        }
        fn emit_navigate_tab(&self, _event: &crate::models::NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    struct MockAgy {
        email_after_polls: StdMutex<(usize, Option<String>)>,
        cred: StdMutex<Option<WinCredentialRecord>>,
        usage_res: StdMutex<Result<Value, ErrorPayload>>,
    }

    impl AgyCliBackend for MockAgy {
        fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
            let mut guard = self.email_after_polls.lock().unwrap();
            if guard.0 > 0 {
                guard.0 -= 1;
                return Ok(None);
            }
            Ok(guard.1.clone())
        }
        fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
            self.usage_res.lock().unwrap().clone()
        }
        fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
            Ok(())
        }
        fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
            Ok(self.cred.lock().unwrap().clone())
        }
        fn cred_write(&self, record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
            *self.cred.lock().unwrap() = Some(record.clone());
            Ok(())
        }
        fn cred_delete(&self) -> Result<(), ErrorPayload> {
            *self.cred.lock().unwrap() = None;
            Ok(())
        }
    }

    struct FakeChild {
        exited: Option<bool>,
    }

    impl ManagedChild for FakeChild {
        fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
            Ok(self.exited)
        }
        fn kill_and_wait(&mut self) {
            self.exited = Some(false);
        }
    }

    struct FakeProcBackend {
        codex_early_exit: bool,
    }

    impl LoginProcessBackend for FakeProcBackend {
        fn spawn_codex_login(
            &self,
            _binary_path: &Path,
            _codex_home: &Path,
        ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
            Ok(Box::new(FakeChild {
                exited: if self.codex_early_exit {
                    Some(false)
                } else {
                    None
                },
            }))
        }
        fn spawn_agy_login(
            &self,
            _binary_path: &Path,
        ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
            Ok(Box::new(FakeChild { exited: None }))
        }
    }

    #[tokio::test]
    async fn agy_reauth_email_mismatch_preserves_target_dpapi_and_emits_err_conflict() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk04-agy-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let target_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("target@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"target-original-secret".to_vec(),
        };
        save_agy_cred_dpapi(&store, "agy_target01", &target_cred).unwrap();

        let mut state = StoredState::default();
        state.antigravity_accounts.push(AntigravityAccount {
            id: "agy_target01".into(),
            email: "target@example.com".into(),
            name: "Target".into(),
            initials: "TA".into(),
            plan: None,
            state: AccountState::NeedsLogin,
            quota: None,
            last_used_at: None,
        });
        store.save_state(&state).unwrap();

        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());

        let new_cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "gemini:antigravity-unified".into(),
            user_name: Some("other@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"other-user-secret".to_vec(),
        };
        let agy_backend = Arc::new(MockAgy {
            // 0 = pre-status returns None (already logged out), then 0 polls -> returns other@example.com
            email_after_polls: StdMutex::new((1, Some("other@example.com".into()))),
            cred: StdMutex::new(Some(new_cred)),
            usage_res: StdMutex::new(Err(ErrorPayload::new(ErrorCode::ErrUpstream, "usage err"))),
        });
        let proc_backend: Arc<dyn LoginProcessBackend> = Arc::new(FakeProcBackend {
            codex_early_exit: false,
        });

        let (guard, cancel_flag, cancel_notify) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&locks),
            "pend_1".into(),
            Some("agy_target01".into()),
            None,
        )
        .unwrap();

        run_agy_login_watcher(
            guard,
            cancel_flag,
            cancel_notify,
            LoginWatchDeps {
                store: store.clone(),
                runtime: Arc::clone(&runtime),
                locks: Arc::new(AppLocks::default()),
                sink: sink.clone(),
                agy_backend,
                proc_backend,
            },
            AgyLoginWatchJob {
                pending_id: "pend_1".into(),
                mode: StartAgyLoginMode::Reauth,
                target_account_id: Some("agy_target01".into()),
                previous_account_id: None,
                binary_path: PathBuf::from(r"C:\fake\agy.exe"),
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
            },
        )
        .await;

        let done_events = sink.agy_done.lock().unwrap();
        assert_eq!(done_events.len(), 1);
        assert_eq!(done_events[0].status, LoginStatus::Error);
        assert_eq!(done_events[0].error_code, Some(ErrorCode::ErrConflict));
        assert_eq!(done_events[0].account_id.as_deref(), Some("agy_target01"));

        // Target's DPAPI credential must NOT be overwritten!
        let preserved = load_agy_cred_dpapi(&store, "agy_target01").unwrap();
        assert_eq!(preserved.credential_blob, b"target-original-secret");

        // New email was saved separately and became active
        let updated = store.load_state_resilient().unwrap().state;
        assert_eq!(updated.antigravity_accounts.len(), 2);
        let new_acc = updated
            .antigravity_accounts
            .iter()
            .find(|a| a.email == "other@example.com")
            .unwrap();
        assert_eq!(
            updated.active_antigravity_account_id.as_deref(),
            Some(new_acc.id.as_str())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn codex_early_exit_cleans_junction_and_profile_dir_and_orphan_scanner_skips_active_login() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk04-cdx-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let state = StoredState::default();
        store.save_state(&state).unwrap();

        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
            email_after_polls: StdMutex::new((0, None)),
            cred: StdMutex::new(None),
            usage_res: StdMutex::new(Err(ErrorPayload::new(ErrorCode::ErrUpstream, "unused"))),
        });
        let proc_backend: Arc<dyn LoginProcessBackend> = Arc::new(FakeProcBackend {
            codex_early_exit: true,
        });

        let target_sessions = dir.join("user_codex_sessions");
        fs::create_dir_all(&target_sessions).unwrap();
        let sentinel = target_sessions.join("keep.jsonl");
        fs::write(&sentinel, b"important").unwrap();

        let profile_dir = store.account_dir(&ToolId::Codex, "cdx_new123").unwrap();
        fs::create_dir_all(&profile_dir).unwrap();
        create_directory_junction(&profile_dir.join("sessions"), &target_sessions).unwrap();

        // Also create an unowned orphan dir
        let orphan_dir = store.account_dir(&ToolId::Codex, "cdx_orphan1").unwrap();
        fs::create_dir_all(&orphan_dir).unwrap();
        fs::write(orphan_dir.join("stale.txt"), b"123").unwrap();

        let (guard, cancel_flag, cancel_notify) = CodexLoginLockGuard::try_acquire(
            Arc::clone(&locks),
            "pend_cdx".into(),
            StartCodexLoginMode::NewProfile,
            "cdx_new123".into(),
        )
        .unwrap();

        // While CodexLoginLock(NewProfile) is held, orphan scanner MUST skip cdx_new123!
        let scan = scan_orphan_profile_dirs(&store, &runtime, &locks).unwrap();
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "cdx_orphan1");

        run_codex_login_watcher(
            guard,
            cancel_flag,
            cancel_notify,
            LoginWatchDeps {
                store: store.clone(),
                runtime: Arc::clone(&runtime),
                locks: Arc::clone(&locks),
                sink: sink.clone(),
                agy_backend,
                proc_backend,
            },
            CodexLoginWatchJob {
                pending_id: "pend_cdx".into(),
                mode: StartCodexLoginMode::NewProfile,
                account_id: "cdx_new123".into(),
                account_name: Some("New Slot".into()),
                config_dir: profile_dir.clone(),
                binary_path: PathBuf::from(r"C:\fake\codex.exe"),
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
            },
        )
        .await;

        let events = sink.codex_done.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, LoginStatus::Error);
        assert_eq!(events[0].error_code, Some(ErrorCode::ErrUpstream));
        assert!(!profile_dir.exists(), "failed new_profile dir must be removed");
        assert!(sentinel.exists(), "junction target sentinel must survive!");

        let _ = fs::remove_dir_all(&dir);
    }
}
