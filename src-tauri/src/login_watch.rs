use crate::models::{
    AccountState, AppEventSink, ErrorCode, ErrorPayload, LoginDoneEvent, LoginStatus,
    OrphanAccountDir, OrphanScanResponse, OrphanSummary, StartAgyLoginMode, StartCodexLoginMode,
    StoredCodexAccount, ToolId,
};
#[cfg(not(target_os = "macos"))]
use crate::models::MSG17_CREDENTIAL_STORE;
#[cfg(not(target_os = "macos"))]
use crate::platform::vault::save_agy_cred_dpapi;
use crate::platform::{
    cli,
    filesystem::{format_size_label, safe_remove_dir_tree, scan_dir_stats_no_follow},
    process::{kill_process_tree, ManagedProcess},
    DirScanStats,
};
#[cfg(not(target_os = "macos"))]
use crate::quota::{parse_agy_usage_json, preserve_quota_on_error};
use crate::quota::{run_quota_tick, AgyCliBackend, QuotaTrigger, WorkerQuotaTickPayload};
use crate::refresh::read_codex_auth_info;
#[cfg(not(target_os = "macos"))]
use crate::runtime::{emit_snapshot_and_tray, upsert_antigravity_account};
use crate::runtime::{
    emit_latest_snapshot_and_tray_async, ActiveAgyAuth, ActiveCodexLogin, AgyAuthKind, AppLocks,
    ProxyRuntimeState,
};
use crate::store::Store;
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{watch, Notify};

pub const DEFAULT_LOGIN_WATCH_TIMEOUT: Duration = Duration::from_secs(180);
pub const DEFAULT_LOGIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub trait ManagedChild: Send {
    fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error>;
    fn kill_and_wait(&mut self);
    fn take_stderr_tail(&mut self) -> Option<String> {
        None
    }
}

impl ManagedChild for Child {
    fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
        match self.try_wait()? {
            Some(status) => Ok(Some(status.success())),
            None => Ok(None),
        }
    }

    fn kill_and_wait(&mut self) {
        kill_process_tree(self, None);
    }
}

impl ManagedChild for ManagedProcess {
    fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
        ManagedProcess::try_wait_exited(self)
    }

    fn kill_and_wait(&mut self) {
        ManagedProcess::kill_and_wait(self);
    }

    fn take_stderr_tail(&mut self) -> Option<String> {
        ManagedProcess::take_stderr_tail(self)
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
        let proc_handle = cli::spawn_codex_login(binary_path, codex_home)?;
        Ok(Box::new(proc_handle))
    }

    fn spawn_agy_login(&self, binary_path: &Path) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
        let proc_handle = cli::spawn_agy_login(binary_path)?;
        Ok(Box::new(proc_handle))
    }
}

pub struct CodexLoginLockGuard {
    locks: Arc<AppLocks>,
    done_notify: Arc<Notify>,
}

impl CodexLoginLockGuard {
    pub fn try_acquire(
        locks: Arc<AppLocks>,
        pending_id: String,
        mode: StartCodexLoginMode,
        account_id: String,
    ) -> Result<(Self, watch::Receiver<bool>), ErrorPayload> {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let done_notify = Arc::new(Notify::new());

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
            cancel_tx,
            done_notify: Arc::clone(&done_notify),
        });
        drop(slot);
        Ok((
            Self {
                locks,
                done_notify,
            },
            cancel_rx,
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
        self.done_notify.notify_waiters();
    }
}

pub struct AgyAuthLockGuard {
    locks: Arc<AppLocks>,
    done_notify: Option<Arc<Notify>>,
}

impl AgyAuthLockGuard {
    pub fn try_acquire_swap(locks: Arc<AppLocks>) -> Result<Self, ErrorPayload> {
        Self::try_acquire_kind(locks, AgyAuthKind::Swap)
    }

    pub fn try_acquire_cli_update(locks: Arc<AppLocks>) -> Result<Self, ErrorPayload> {
        Self::try_acquire_kind(locks, AgyAuthKind::CliUpdate)
    }

    fn try_acquire_kind(locks: Arc<AppLocks>, kind: AgyAuthKind) -> Result<Self, ErrorPayload> {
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
        locks.bump_agy_auth_epoch();
        *slot = Some(ActiveAgyAuth { kind });
        drop(slot);
        Ok(Self {
            locks,
            done_notify: None,
        })
    }

    pub fn try_acquire_login(
        locks: Arc<AppLocks>,
        pending_id: String,
        target_account_id: Option<String>,
        previous_account_id: Option<String>,
    ) -> Result<(Self, watch::Receiver<bool>), ErrorPayload> {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let done_notify = Arc::new(Notify::new());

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
        locks.bump_agy_auth_epoch();
        *slot = Some(ActiveAgyAuth {
            kind: AgyAuthKind::Login {
                pending_id,
                target_account_id,
                previous_account_id,
                cancel_tx,
                done_notify: Arc::clone(&done_notify),
            },
        });
        drop(slot);
        Ok((
            Self {
                locks,
                done_notify: Some(done_notify),
            },
            cancel_rx,
        ))
    }
}

impl Drop for AgyAuthLockGuard {
    fn drop(&mut self) {
        self.locks.bump_agy_auth_epoch();
        *self
            .locks
            .agy_auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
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

pub struct LoginWatchDeps {
    pub store: Store,
    pub runtime: Arc<ProxyRuntimeState>,
    pub locks: Arc<AppLocks>,
    pub sink: Arc<dyn AppEventSink>,
    pub agy_backend: Arc<dyn AgyCliBackend>,
    pub proc_backend: Arc<dyn LoginProcessBackend>,
}

#[cfg(not(target_os = "macos"))]
async fn finish_agy_cancelled(
    child: Option<Box<dyn ManagedChild>>,
    store: &Store,
    runtime: &ProxyRuntimeState,
    sink: &dyn AppEventSink,
    agy_backend: &Arc<dyn AgyCliBackend>,
    job: &AgyLoginWatchJob,
) {
    let bin_chk = job.binary_path.clone();
    let backend_chk = Arc::clone(agy_backend);
    let st_chk = store.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Some(mut c) = child {
            c.kill_and_wait();
        }
        let logged_in = backend_chk.login_status(&bin_chk).ok().flatten();
        if logged_in.is_none() {
            let _ = st_chk.update_state(|st| {
                st.active_antigravity_account_id = None;
                Ok(())
            });
        }
    })
    .await;
    emit_latest_snapshot_and_tray_async(store, runtime, sink).await;
    sink.emit_agy_login_done(&LoginDoneEvent {
        pending_id: job.pending_id.clone(),
        tool_id: ToolId::Antigravity,
        status: LoginStatus::Cancelled,
        account_id: None,
        previous_account_id: job.previous_account_id.clone(),
        error_code: None,
        message: "Login cancelled".to_string(),
    });
}

pub async fn run_agy_login_watcher(
    _guard: AgyAuthLockGuard,
    mut cancel_rx: watch::Receiver<bool>,
    deps: LoginWatchDeps,
    job: AgyLoginWatchJob,
) {
    #[cfg(target_os = "macos")]
    {
        run_agy_login_watcher_macos(&mut cancel_rx, &deps, &job).await;
    }

    #[cfg(not(target_os = "macos"))]
    {
        run_agy_login_watcher_windows(&mut cancel_rx, deps, job).await;
    }
}

#[cfg(target_os = "macos")]
async fn abort_and_emit_agy_cancelled_macos(
    child: Option<Box<dyn ManagedChild>>,
    sink: &dyn AppEventSink,
    job: &AgyLoginWatchJob,
) {
    if let Some(mut c) = child {
        let _ = tokio::task::spawn_blocking(move || {
            c.kill_and_wait();
        })
        .await;
    }
    sink.emit_agy_login_done(&LoginDoneEvent {
        pending_id: job.pending_id.clone(),
        tool_id: ToolId::Antigravity,
        status: LoginStatus::Cancelled,
        account_id: None,
        previous_account_id: job.previous_account_id.clone(),
        error_code: None,
        message: "Login cancelled".to_string(),
    });
}

#[cfg(target_os = "macos")]
async fn poll_agy_email_cancellable_macos(
    cancel_rx: &mut watch::Receiver<bool>,
    agy_backend: &Arc<dyn AgyCliBackend>,
    binary_path: &Path,
) -> Result<Option<String>, ()> {
    if *cancel_rx.borrow_and_update() {
        return Err(());
    }
    let bin = binary_path.to_path_buf();
    let backend = Arc::clone(agy_backend);
    let mut poll_task = tokio::task::spawn_blocking(move || backend.login_status(&bin));
    let raw = tokio::select! {
        biased;
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow_and_update() {
                poll_task.abort();
                return Err(());
            }
            (&mut poll_task).await.ok().and_then(Result::ok).flatten()
        }
        res = &mut poll_task => res.ok().and_then(Result::ok).flatten(),
    };
    Ok(raw.map(|s| s.trim().to_ascii_lowercase()))
}

#[cfg(target_os = "macos")]
async fn run_agy_login_watcher_macos(
    cancel_rx: &mut watch::Receiver<bool>,
    deps: &LoginWatchDeps,
    job: &AgyLoginWatchJob,
) {
    let sink = deps.sink.as_ref();
    let agy_backend = &deps.agy_backend;
    let proc_backend = &deps.proc_backend;

    let Ok(pre_email) =
        poll_agy_email_cancellable_macos(cancel_rx, agy_backend, &job.binary_path).await
    else {
        abort_and_emit_agy_cancelled_macos(None, sink, job).await;
        return;
    };

    let proc_clone = Arc::clone(proc_backend);
    let spawn_bin = job.binary_path.clone();
    let mut child = match tokio::task::spawn_blocking(move || proc_clone.spawn_agy_login(&spawn_bin))
        .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            sink.emit_agy_login_done(&LoginDoneEvent {
                pending_id: job.pending_id.clone(),
                tool_id: ToolId::Antigravity,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: job.previous_account_id.clone(),
                error_code: Some(e.code),
                message: e.message,
            });
            return;
        }
        Err(e) => {
            sink.emit_agy_login_done(&LoginDoneEvent {
                pending_id: job.pending_id.clone(),
                tool_id: ToolId::Antigravity,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: job.previous_account_id.clone(),
                error_code: Some(ErrorCode::ErrUpstream),
                message: e.to_string(),
            });
            return;
        }
    };

    let started = Instant::now();
    loop {
        if *cancel_rx.borrow_and_update() {
            abort_and_emit_agy_cancelled_macos(Some(child), sink, job).await;
            return;
        }

        if let Ok(Some(exited_ok)) = child.try_wait_exited() {
            let stderr_tail = child.take_stderr_tail();
            let Ok(post_email) =
                poll_agy_email_cancellable_macos(cancel_rx, agy_backend, &job.binary_path).await
            else {
                abort_and_emit_agy_cancelled_macos(None, sink, job).await;
                return;
            };

            let changed_or_newly_logged_in = post_email
                .as_deref()
                .is_some_and(|cur| pre_email.as_deref() != Some(cur));
            if exited_ok || changed_or_newly_logged_in {
                let message = match post_email {
                    Some(_) => "Đăng nhập Antigravity thành công.".to_string(),
                    None => "Tiến trình agy login đã hoàn tất. Nhấn Refresh status để kiểm tra trạng thái.".to_string(),
                };
                sink.emit_agy_login_done(&LoginDoneEvent {
                    pending_id: job.pending_id.clone(),
                    tool_id: ToolId::Antigravity,
                    status: LoginStatus::Success,
                    account_id: None,
                    previous_account_id: job.previous_account_id.clone(),
                    error_code: None,
                    message,
                });
            } else {
                let detail = stderr_tail
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("Tiến trình agy login đã thoát trước khi hoàn tất xác thực ({s})."))
                    .unwrap_or_else(|| {
                        "Tiến trình agy login đã thoát trước khi hoàn tất xác thực.".to_string()
                    });
                sink.emit_agy_login_done(&LoginDoneEvent {
                    pending_id: job.pending_id.clone(),
                    tool_id: ToolId::Antigravity,
                    status: LoginStatus::Error,
                    account_id: None,
                    previous_account_id: job.previous_account_id.clone(),
                    error_code: Some(ErrorCode::ErrUpstream),
                    message: detail,
                });
            }
            return;
        }

        if started.elapsed() >= job.timeout {
            let _ = tokio::task::spawn_blocking(move || {
                child.kill_and_wait();
            })
            .await;
            sink.emit_agy_login_done(&LoginDoneEvent {
                pending_id: job.pending_id.clone(),
                tool_id: ToolId::Antigravity,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: job.previous_account_id.clone(),
                error_code: Some(ErrorCode::ErrUpstream),
                message: "Login timed out after 180s".to_string(),
            });
            return;
        }

        let Ok(polled) =
            poll_agy_email_cancellable_macos(cancel_rx, agy_backend, &job.binary_path).await
        else {
            abort_and_emit_agy_cancelled_macos(Some(child), sink, job).await;
            return;
        };

        if let Some(ref cur_email) = polled {
            let changed_or_newly_logged_in = pre_email.as_deref() != Some(cur_email.as_str());
            if changed_or_newly_logged_in {
                let _ = tokio::task::spawn_blocking(move || {
                    child.kill_and_wait();
                })
                .await;
                sink.emit_agy_login_done(&LoginDoneEvent {
                    pending_id: job.pending_id.clone(),
                    tool_id: ToolId::Antigravity,
                    status: LoginStatus::Success,
                    account_id: None,
                    previous_account_id: job.previous_account_id.clone(),
                    error_code: None,
                    message: "Đăng nhập Antigravity thành công.".to_string(),
                });
                return;
            }
        }

        tokio::select! {
            biased;
            _ = cancel_rx.changed() => {}
            _ = tokio::time::sleep(job.poll_interval) => {}
        }
    }
}

#[cfg(not(target_os = "macos"))]
async fn run_agy_login_watcher_windows(
    cancel_rx: &mut watch::Receiver<bool>,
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

    if *cancel_rx.borrow_and_update() {
        finish_agy_cancelled(None, &store, &runtime, sink.as_ref(), &agy_backend, &job).await;
        return;
    }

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

    let st_clear = store.clone();
    let _ = tokio::task::spawn_blocking(move || {
        st_clear.update_state(|st| {
            st.active_antigravity_account_id = None;
            Ok(())
        })
    })
    .await;
    emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;

    if *cancel_rx.borrow_and_update() {
        finish_agy_cancelled(None, &store, &runtime, sink.as_ref(), &agy_backend, &job).await;
        return;
    }

    let proc_clone = Arc::clone(&proc_backend);
    let spawn_bin = job.binary_path.clone();
    let mut child = match tokio::task::spawn_blocking(move || proc_clone.spawn_agy_login(&spawn_bin))
        .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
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
    };

    let started = Instant::now();
    loop {
        if *cancel_rx.borrow_and_update() {
            finish_agy_cancelled(
                Some(child),
                &store,
                &runtime,
                sink.as_ref(),
                &agy_backend,
                &job,
            )
            .await;
            return;
        }

        if started.elapsed() >= job.timeout {
            let st_to = store.clone();
            let _ = tokio::task::spawn_blocking(move || {
                child.kill_and_wait();
                let _ = st_to.update_state(|st| {
                    st.active_antigravity_account_id = None;
                    Ok(())
                });
            })
            .await;
            emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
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
                    let st_err = store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        child.kill_and_wait();
                        let _ = st_err.update_state(|st| {
                            st.active_antigravity_account_id = None;
                            Ok(())
                        });
                    })
                    .await;
                    emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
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

            let now = Utc::now();
            let bin_usage = job.binary_path.clone();
            let backend_usage = Arc::clone(&agy_backend);
            let mut child = match tokio::task::spawn_blocking(move || {
                child.kill_and_wait();
                child
            })
            .await
            {
                Ok(c) => c,
                Err(_) => {
                    sink.emit_agy_login_done(&LoginDoneEvent {
                        pending_id: job.pending_id,
                        tool_id: ToolId::Antigravity,
                        status: LoginStatus::Error,
                        account_id: None,
                        previous_account_id: job.previous_account_id,
                        error_code: Some(ErrorCode::ErrUpstream),
                        message: "Failed stopping login helper process".to_string(),
                    });
                    return;
                }
            };

            if *cancel_rx.borrow_and_update() {
                finish_agy_cancelled(
                    Some(child),
                    &store,
                    &runtime,
                    sink.as_ref(),
                    &agy_backend,
                    &job,
                )
                .await;
                return;
            }

            let usage_res = tokio::task::spawn_blocking(move || {
                backend_usage
                    .usage_json(&bin_usage)
                    .and_then(|val| parse_agy_usage_json(&val, now))
            })
            .await
            .unwrap_or_else(|e| Err(ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string())));

            if *cancel_rx.borrow_and_update() {
                finish_agy_cancelled(
                    Some(child),
                    &store,
                    &runtime,
                    sink.as_ref(),
                    &agy_backend,
                    &job,
                )
                .await;
                return;
            }

            // Ensure child is dropped cleanly after all cancel checkpoints
            let _ = &mut child;
            let st_save = store.clone();
            let target_acc_id = job.target_account_id.clone();
            let mode = job.mode;
            let saved_res = tokio::task::spawn_blocking(move || {
                let mut reauth_mismatch = false;
                let mut synced_id = String::new();
                let saved = st_save.update_state(|st| {
                    let target_email = target_acc_id.as_ref().and_then(|tid| {
                        st.antigravity_accounts
                            .iter()
                            .find(|a| &a.id == tid)
                            .map(|a| a.email.clone())
                    });
                    if mode == StartAgyLoginMode::Reauth {
                        if let Some(ref expected_email) = target_email {
                            if !expected_email.eq_ignore_ascii_case(&norm_email) {
                                reauth_mismatch = true;
                            }
                        }
                    }

                    synced_id = upsert_antigravity_account(st, &norm_email, &now.to_rfc3339());
                    save_agy_cred_dpapi(&st_save, &synced_id, &cred)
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
                })?;
                Ok::<_, anyhow::Error>((saved, reauth_mismatch, synced_id))
            })
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))
            .and_then(|r| r);

            match saved_res {
                Ok((saved, reauth_mismatch, synced_id)) => {
                    emit_snapshot_and_tray(&saved, &runtime, sink.as_ref());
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
            biased;
            _ = cancel_rx.changed() => {}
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

async fn finish_codex_cancelled(
    child: Option<Box<dyn ManagedChild>>,
    store: &Store,
    runtime: &ProxyRuntimeState,
    sink: &dyn AppEventSink,
    job: CodexLoginWatchJob,
) {
    let cfg_dir = job.config_dir.clone();
    let is_new = job.mode == StartCodexLoginMode::NewProfile;
    let _ = tokio::task::spawn_blocking(move || {
        if let Some(mut c) = child {
            c.kill_and_wait();
        }
        if is_new {
            let _ = safe_remove_dir_tree(&cfg_dir);
        }
    })
    .await;
    emit_latest_snapshot_and_tray_async(store, runtime, sink).await;
    sink.emit_codex_login_done(&LoginDoneEvent {
        pending_id: job.pending_id,
        tool_id: ToolId::Codex,
        status: LoginStatus::Cancelled,
        account_id: None,
        previous_account_id: None,
        error_code: None,
        message: "Login cancelled".to_string(),
    });
}

pub async fn run_codex_login_watcher(
    _guard: CodexLoginLockGuard,
    mut cancel_rx: watch::Receiver<bool>,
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

    if *cancel_rx.borrow_and_update() {
        finish_codex_cancelled(None, &store, &runtime, sink.as_ref(), job).await;
        return;
    }

    let started_at = SystemTime::now();
    let proc_clone = Arc::clone(&proc_backend);
    let bin_spawn = job.binary_path.clone();
    let dir_spawn = job.config_dir.clone();
    let mut child = match tokio::task::spawn_blocking(move || {
        proc_clone.spawn_codex_login(&bin_spawn, &dir_spawn)
    })
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            if job.mode == StartCodexLoginMode::NewProfile {
                let cfg_dir = job.config_dir.clone();
                let _ = tokio::task::spawn_blocking(move || safe_remove_dir_tree(&cfg_dir)).await;
            }
            emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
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
        Err(e) => {
            if job.mode == StartCodexLoginMode::NewProfile {
                let cfg_dir = job.config_dir.clone();
                let _ = tokio::task::spawn_blocking(move || safe_remove_dir_tree(&cfg_dir)).await;
            }
            emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
            sink.emit_codex_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Codex,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: None,
                error_code: Some(ErrorCode::ErrUpstream),
                message: e.to_string(),
            });
            return;
        }
    };

    let started = Instant::now();
    loop {
        if *cancel_rx.borrow_and_update() {
            finish_codex_cancelled(Some(child), &store, &runtime, sink.as_ref(), job).await;
            return;
        }

        let cfg_chk = job.config_dir.clone();
        let mode_chk = job.mode;
        let ready = tokio::task::spawn_blocking(move || {
            is_codex_auth_ready(&cfg_chk, mode_chk, started_at)
        })
        .await
        .unwrap_or(false);

        if ready {
            let mut child = match tokio::task::spawn_blocking(move || {
                child.kill_and_wait();
                child
            })
            .await
            {
                Ok(c) => c,
                Err(_) => return,
            };
            if *cancel_rx.borrow_and_update() {
                finish_codex_cancelled(Some(child), &store, &runtime, sink.as_ref(), job).await;
                return;
            }
            let _ = &mut child;
            finalize_codex_login_success(
                &store,
                &runtime,
                &locks,
                sink.as_ref(),
                &agy_backend,
                &job,
            )
            .await;
            return;
        }

        if let Ok(Some(_)) = child.try_wait_exited() {
            let cfg_rechk = job.config_dir.clone();
            let mode_rechk = job.mode;
            let ready_after = tokio::task::spawn_blocking(move || {
                is_codex_auth_ready(&cfg_rechk, mode_rechk, started_at)
            })
            .await
            .unwrap_or(false);
            if ready_after {
                if *cancel_rx.borrow_and_update() {
                    finish_codex_cancelled(Some(child), &store, &runtime, sink.as_ref(), job).await;
                    return;
                }
                finalize_codex_login_success(
                    &store,
                    &runtime,
                    &locks,
                    sink.as_ref(),
                    &agy_backend,
                    &job,
                )
                .await;
                return;
            }
            let stderr_tail = child.take_stderr_tail();
            if job.mode == StartCodexLoginMode::NewProfile {
                let cfg_dir = job.config_dir.clone();
                let _ = tokio::task::spawn_blocking(move || safe_remove_dir_tree(&cfg_dir)).await;
            }
            emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
            let detail = stderr_tail
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let lower = s.to_ascii_lowercase();
                    if lower.contains("credentials_store")
                        || lower.contains("keychain")
                        || lower.contains("keyring")
                        || lower.contains("policy")
                    {
                        format!(
                            "Codex CLI từ chối lưu credential dạng tệp trong hồ sơ riêng ({s}). AI Switcher không tự thay đổi chính sách của Codex."
                        )
                    } else {
                        format!("Tiến trình codex login đã thoát trước khi hoàn tất xác thực ({s}).")
                    }
                })
                .unwrap_or_else(|| {
                    "Tiến trình codex login đã thoát trước khi hoàn tất xác thực.".to_string()
                });
            sink.emit_codex_login_done(&LoginDoneEvent {
                pending_id: job.pending_id,
                tool_id: ToolId::Codex,
                status: LoginStatus::Error,
                account_id: None,
                previous_account_id: None,
                error_code: Some(ErrorCode::ErrUpstream),
                message: detail,
            });
            return;
        }

        if started.elapsed() >= job.timeout {
            let cfg_dir = job.config_dir.clone();
            let is_new = job.mode == StartCodexLoginMode::NewProfile;
            let _ = tokio::task::spawn_blocking(move || {
                child.kill_and_wait();
                if is_new {
                    let _ = safe_remove_dir_tree(&cfg_dir);
                }
            })
            .await;
            emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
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
            biased;
            _ = cancel_rx.changed() => {}
            _ = tokio::time::sleep(job.poll_interval) => {}
        }
    }
}

async fn finalize_codex_login_success(
    store: &Store,
    runtime: &ProxyRuntimeState,
    locks: &Arc<AppLocks>,
    sink: &dyn AppEventSink,
    agy_backend: &Arc<dyn AgyCliBackend>,
    job: &CodexLoginWatchJob,
) {
    runtime.clear_errored_and_cooldown(&job.account_id);
    let st_save = store.clone();
    let mode = job.mode;
    let acc_id = job.account_id.clone();
    let acc_name = job.account_name.clone();
    let config_dir = job.config_dir.clone();
    let saved = tokio::task::spawn_blocking(move || {
        let detected_email =
            crate::refresh::read_codex_auth_info(&config_dir).and_then(|a| a.email.clone());
        st_save.update_state(|st| {
            match mode {
                StartCodexLoginMode::NewProfile => {
                    if !st.codex_accounts.iter().any(|a| a.id == acc_id) {
                        let max_order = st.codex_accounts.iter().map(|a| a.order).max().unwrap_or(0);
                        st.codex_accounts.push(StoredCodexAccount {
                            id: acc_id.clone(),
                            name: acc_name.unwrap_or_else(|| "Codex Account".to_string()),
                            email: detected_email.clone(),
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
                    if let Some(acc) = st.codex_accounts.iter_mut().find(|a| a.id == acc_id) {
                        acc.state = AccountState::Idle;
                        if let Some(ref email) = detected_email {
                            acc.email = Some(email.clone());
                        }
                    }
                }
            }
            Ok(st.clone())
        })
    })
    .await;

    if let Ok(Ok(st)) = saved {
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

    emit_latest_snapshot_and_tray_async(store, runtime, sink).await;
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
            let stats = scan_dir_stats_no_follow(&path, None).unwrap_or(DirScanStats {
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
    #[cfg(windows)]
    use crate::models::AntigravityAccount;
    use crate::models::AppSnapshot;
    use crate::platform::filesystem::create_directory_junction;
    #[cfg(windows)]
    use crate::platform::vault::load_agy_cred_dpapi;
    use crate::platform::vault::WinCredentialRecord;
    use crate::store::StoredState;
    use serde_json::Value;
    use std::sync::Mutex as StdMutex;
    use uuid::Uuid;
    #[cfg(windows)]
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

    #[cfg(windows)]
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

        let (guard, cancel_rx) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&locks),
            "pend_1".into(),
            Some("agy_target01".into()),
            None,
        )
        .unwrap();

        run_agy_login_watcher(
            guard,
            cancel_rx,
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

        let (guard, cancel_rx) = CodexLoginLockGuard::try_acquire(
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
            cancel_rx,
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

    #[tokio::test]
    async fn agy_pre_signaled_watch_cancel_never_loses_wakeup_and_skips_spawn() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk04-cancel-{}", Uuid::new_v4()));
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

        struct FailIfSpawnedProc;
        impl LoginProcessBackend for FailIfSpawnedProc {
            fn spawn_codex_login(&self, _: &Path, _: &Path) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
                panic!("codex login must not spawn when already cancelled");
            }
            fn spawn_agy_login(&self, _: &Path) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
                panic!("agy login must not spawn when already cancelled");
            }
        }
        let proc_backend: Arc<dyn LoginProcessBackend> = Arc::new(FailIfSpawnedProc);

        let (guard, cancel_rx) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&locks),
            "pend_pre".into(),
            None,
            None,
        )
        .unwrap();

        // Signal cancel BEFORE watcher starts!
        {
            let lock = locks.agy_auth_lock.lock().unwrap();
            if let Some(ActiveAgyAuth {
                kind: AgyAuthKind::Login { ref cancel_tx, .. },
            }) = *lock
            {
                let _ = cancel_tx.send(true);
            }
        }

        run_agy_login_watcher(
            guard,
            cancel_rx,
            LoginWatchDeps {
                store: store.clone(),
                runtime: Arc::clone(&runtime),
                locks: Arc::clone(&locks),
                sink: sink.clone(),
                agy_backend,
                proc_backend,
            },
            AgyLoginWatchJob {
                pending_id: "pend_pre".into(),
                mode: StartAgyLoginMode::AddNew,
                target_account_id: None,
                previous_account_id: None,
                binary_path: PathBuf::from(r"C:\fake\agy.exe"),
                timeout: Duration::from_secs(30),
                poll_interval: Duration::from_secs(10),
            },
        )
        .await;

        let events = sink.agy_done.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, LoginStatus::Cancelled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn finalize_codex_login_captures_email_on_new_profile_and_updates_on_relogin() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        fn jwt_email(email: &str) -> String {
            let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&serde_json::json!({ "email": email })).unwrap(),
            );
            format!("{hdr}.{pay}.sig")
        }

        let dir = std::env::temp_dir().join(format!("aisw-wrk04-email-{}", Uuid::new_v4()));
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

        let acc_dir = store.account_dir(&ToolId::Codex, "cdx_login1").unwrap();
        fs::create_dir_all(&acc_dir).unwrap();
        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": "tok1",
                    "id_token": jwt_email("First.Login@Company.VN")
                }
            }))
            .unwrap(),
        )
        .unwrap();

        finalize_codex_login_success(
            &store,
            &runtime,
            &locks,
            sink.as_ref(),
            &agy_backend,
            &CodexLoginWatchJob {
                pending_id: "p1".into(),
                mode: StartCodexLoginMode::NewProfile,
                account_id: "cdx_login1".into(),
                account_name: Some("Login Slot".into()),
                config_dir: acc_dir.clone(),
                binary_path: PathBuf::from(r"C:\fake\codex.exe"),
                timeout: Duration::from_secs(10),
                poll_interval: Duration::from_secs(1),
            },
        )
        .await;

        let after_new = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_new.codex_accounts[0].email.as_deref(),
            Some("first.login@company.vn")
        );

        // Relogin with omitted email preserves previous email; with new email updates it.
        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": { "access_token": "tok2_no_jwt" }
            }))
            .unwrap(),
        )
        .unwrap();
        finalize_codex_login_success(
            &store,
            &runtime,
            &locks,
            sink.as_ref(),
            &agy_backend,
            &CodexLoginWatchJob {
                pending_id: "p2".into(),
                mode: StartCodexLoginMode::Relogin,
                account_id: "cdx_login1".into(),
                account_name: None,
                config_dir: acc_dir.clone(),
                binary_path: PathBuf::from(r"C:\fake\codex.exe"),
                timeout: Duration::from_secs(10),
                poll_interval: Duration::from_secs(1),
            },
        )
        .await;
        let after_relogin_keep = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_relogin_keep.codex_accounts[0].email.as_deref(),
            Some("first.login@company.vn")
        );

        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": "tok3",
                    "id_token": jwt_email("Updated.Login@Company.VN")
                }
            }))
            .unwrap(),
        )
        .unwrap();
        finalize_codex_login_success(
            &store,
            &runtime,
            &locks,
            sink.as_ref(),
            &agy_backend,
            &CodexLoginWatchJob {
                pending_id: "p3".into(),
                mode: StartCodexLoginMode::Relogin,
                account_id: "cdx_login1".into(),
                account_name: None,
                config_dir: acc_dir,
                binary_path: PathBuf::from(r"C:\fake\codex.exe"),
                timeout: Duration::from_secs(10),
                poll_interval: Duration::from_secs(1),
            },
        )
        .await;
        let after_relogin_update = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_relogin_update.codex_accounts[0].email.as_deref(),
            Some("updated.login@company.vn")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn agy_manual_login_watcher_completes_without_touching_state_or_keychain() {
        use std::sync::atomic::AtomicBool;

        struct ManualMockAgy {
            polls: StdMutex<u32>,
            forbidden_called: Arc<AtomicBool>,
        }
        impl AgyCliBackend for ManualMockAgy {
            fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
                let mut g = self.polls.lock().unwrap();
                *g += 1;
                if *g == 1 {
                    Ok(None)
                } else {
                    Ok(Some("manual.mac@example.com".into()))
                }
            }
            fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
                self.forbidden_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(serde_json::json!({}))
            }
            fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
                self.forbidden_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
            fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
                self.forbidden_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(None)
            }
            fn cred_write(&self, _record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
                self.forbidden_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
            fn cred_delete(&self) -> Result<(), ErrorPayload> {
                self.forbidden_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("aisw-mac-agy-man-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let state = StoredState::default();
        store.save_state(&state).unwrap();

        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let forbidden = Arc::new(AtomicBool::new(false));
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(ManualMockAgy {
            polls: StdMutex::new(0),
            forbidden_called: Arc::clone(&forbidden),
        });
        let proc_backend: Arc<dyn LoginProcessBackend> = Arc::new(FakeProcBackend {
            codex_early_exit: false,
        });

        let (guard, cancel_rx) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&locks),
            "pend_mac_manual".into(),
            None,
            None,
        )
        .unwrap();

        run_agy_login_watcher(
            guard,
            cancel_rx,
            LoginWatchDeps {
                store: store.clone(),
                runtime: Arc::clone(&runtime),
                locks: Arc::clone(&locks),
                sink: sink.clone(),
                agy_backend,
                proc_backend,
            },
            AgyLoginWatchJob {
                pending_id: "pend_mac_manual".into(),
                mode: StartAgyLoginMode::AddNew,
                target_account_id: None,
                previous_account_id: None,
                binary_path: PathBuf::from("/usr/local/bin/agy"),
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
            },
        )
        .await;

        let events = sink.agy_done.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, LoginStatus::Success);
        assert_eq!(events[0].account_id, None);
        assert!(
            !forbidden.load(std::sync::atomic::Ordering::SeqCst),
            "macOS manual watcher must never call logout/cred_read/cred_write/cred_delete/usage_json"
        );
        let after = store.load_state_resilient().unwrap().state;
        assert!(after.antigravity_accounts.is_empty());
        assert_eq!(after.active_antigravity_account_id, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn agy_manual_login_watcher_emits_error_when_cli_fails_with_unchanged_preexisting_session()
    {
        struct PreExistingAgy;
        impl AgyCliBackend for PreExistingAgy {
            fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
                Ok(Some("Existing@example.com".into()))
            }
            fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
                Ok(serde_json::json!({}))
            }
            fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
                Ok(())
            }
            fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
                Ok(None)
            }
            fn cred_write(&self, _record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
                Ok(())
            }
            fn cred_delete(&self) -> Result<(), ErrorPayload> {
                Ok(())
            }
        }

        struct FailedChild;
        impl ManagedChild for FailedChild {
            fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
                Ok(Some(false))
            }
            fn kill_and_wait(&mut self) {}
            fn take_stderr_tail(&mut self) -> Option<String> {
                Some("oauth login rejected".to_string())
            }
        }

        struct FailedProc;
        impl LoginProcessBackend for FailedProc {
            fn spawn_codex_login(
                &self,
                _binary_path: &Path,
                _codex_home: &Path,
            ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
                unreachable!()
            }
            fn spawn_agy_login(
                &self,
                _binary_path: &Path,
            ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
                Ok(Box::new(FailedChild))
            }
        }

        let dir = std::env::temp_dir().join(format!("aisw-mac-agy-fail-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let state = StoredState::default();
        store.save_state(&state).unwrap();
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());

        let (guard, cancel_rx) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&locks),
            "pend_mac_fail".into(),
            None,
            None,
        )
        .unwrap();

        run_agy_login_watcher(
            guard,
            cancel_rx,
            LoginWatchDeps {
                store: store.clone(),
                runtime,
                locks,
                sink: sink.clone(),
                agy_backend: Arc::new(PreExistingAgy),
                proc_backend: Arc::new(FailedProc),
            },
            AgyLoginWatchJob {
                pending_id: "pend_mac_fail".into(),
                mode: StartAgyLoginMode::AddNew,
                target_account_id: None,
                previous_account_id: None,
                binary_path: PathBuf::from("/usr/local/bin/agy"),
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
            },
        )
        .await;

        let events = sink.agy_done.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, LoginStatus::Error);
        assert!(events[0].message.contains("oauth login rejected"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn agy_manual_login_watcher_cancel_interrupts_slow_poll_and_kills_child() {
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering as AtomicOrdering};

        struct SlowPollAgy {
            calls: AtomicU32,
            poll_entered: Arc<tokio::sync::Notify>,
        }
        impl AgyCliBackend for SlowPollAgy {
            fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
                let n = self.calls.fetch_add(1, AtomicOrdering::SeqCst);
                if n == 0 {
                    return Ok(None);
                }
                self.poll_entered.notify_waiters();
                std::thread::sleep(Duration::from_secs(3));
                Ok(None)
            }
            fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
                Ok(serde_json::json!({}))
            }
            fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
                Ok(())
            }
            fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
                Ok(None)
            }
            fn cred_write(&self, _record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
                Ok(())
            }
            fn cred_delete(&self) -> Result<(), ErrorPayload> {
                Ok(())
            }
        }

        struct KillTrackChild(Arc<AtomicBool>);
        impl ManagedChild for KillTrackChild {
            fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
                Ok(None)
            }
            fn kill_and_wait(&mut self) {
                self.0.store(true, AtomicOrdering::SeqCst);
            }
        }

        struct KillTrackProc(Arc<AtomicBool>);
        impl LoginProcessBackend for KillTrackProc {
            fn spawn_codex_login(
                &self,
                _binary_path: &Path,
                _codex_home: &Path,
            ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
                unreachable!()
            }
            fn spawn_agy_login(
                &self,
                _binary_path: &Path,
            ) -> Result<Box<dyn ManagedChild>, ErrorPayload> {
                Ok(Box::new(KillTrackChild(Arc::clone(&self.0))))
            }
        }

        let dir = std::env::temp_dir().join(format!("aisw-mac-agy-slowc-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let state = StoredState::default();
        store.save_state(&state).unwrap();
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let poll_entered = Arc::new(tokio::sync::Notify::new());
        let killed = Arc::new(AtomicBool::new(false));

        let (guard, cancel_rx) = AgyAuthLockGuard::try_acquire_login(
            Arc::clone(&locks),
            "pend_mac_slow_cancel".into(),
            None,
            None,
        )
        .unwrap();

        let locks_cancel = Arc::clone(&locks);
        let entered_wait = Arc::clone(&poll_entered);
        tokio::spawn(async move {
            entered_wait.notified().await;
            let guard = locks_cancel.agy_auth_lock.lock().unwrap();
            if let Some(ActiveAgyAuth {
                kind: AgyAuthKind::Login { cancel_tx, .. },
            }) = guard.as_ref()
            {
                let _ = cancel_tx.send(true);
            }
        });

        let t0 = Instant::now();
        run_agy_login_watcher(
            guard,
            cancel_rx,
            LoginWatchDeps {
                store,
                runtime,
                locks,
                sink: sink.clone(),
                agy_backend: Arc::new(SlowPollAgy {
                    calls: AtomicU32::new(0),
                    poll_entered,
                }),
                proc_backend: Arc::new(KillTrackProc(Arc::clone(&killed))),
            },
            AgyLoginWatchJob {
                pending_id: "pend_mac_slow_cancel".into(),
                mode: StartAgyLoginMode::AddNew,
                target_account_id: None,
                previous_account_id: None,
                binary_path: PathBuf::from("/usr/local/bin/agy"),
                timeout: Duration::from_secs(10),
                poll_interval: Duration::from_millis(10),
            },
        )
        .await;

        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(killed.load(AtomicOrdering::SeqCst));
        let events = sink.agy_done.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, LoginStatus::Cancelled);
        let _ = fs::remove_dir_all(&dir);
    }
}
