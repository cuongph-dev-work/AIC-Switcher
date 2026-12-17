#![cfg(target_os = "macos")]

use ai_account_switcher_lib::app_state::AppController;
use ai_account_switcher_lib::login_watch::{
    run_agy_login_watcher, AgyAuthLockGuard, AgyLoginWatchJob, LoginWatchDeps,
    RealLoginProcessBackend,
};
use ai_account_switcher_lib::models::{
    AppEventSink, AppSnapshot, CliSetupInfo, CliSetupSource, ErrorCode, FailoverEvent,
    LoginDoneEvent, LoginStatus, NavigateTabEvent, PrimeNowDoneEvent, StartAgyLoginMode,
    StartAgyLoginRequest, SwapAntigravityRequest, ToolId, UpdateCliRequest,
};
use ai_account_switcher_lib::quota::RealAgyCliBackend;
use ai_account_switcher_lib::runtime::{AppLocks, ProxyRuntimeState};
use ai_account_switcher_lib::store::{Store, StoredState};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("aisw-agy-mock-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct CaptureSink {
    agy_done: Mutex<Vec<LoginDoneEvent>>,
    notify: Notify,
}

impl AppEventSink for CaptureSink {
    fn emit_snapshot_changed(&self, _snapshot: &AppSnapshot) {}
    fn emit_auto_switched(&self, _event: &FailoverEvent) {}
    fn emit_prime_now_done(&self, _event: &PrimeNowDoneEvent) {}
    fn emit_codex_login_done(&self, _event: &LoginDoneEvent) {}
    fn emit_agy_login_done(&self, event: &LoginDoneEvent) {
        self.agy_done.lock().unwrap().push(event.clone());
        self.notify.notify_waiters();
    }
    fn emit_navigate_tab(&self, _event: &NavigateTabEvent) {}
    fn rebuild_tray(&self) {}
}

fn write_fake_agy(dir: &Path, state_file: &Path, login_sleep_secs: Option<&str>) -> PathBuf {
    let bin = dir.join("agy");
    let sleep_stmt = login_sleep_secs
        .map(|s| format!("sleep {s}"))
        .unwrap_or_else(|| {
            format!(
                "printf 'Signed in as mock.macos@example.com\\n' > \"{}\"\nexit 0",
                state_file.display()
            )
        });
    let script = format!(
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.30"
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "--status" ]; then
  if [ -f "{state}" ]; then
    cat "{state}"
    exit 0
  fi
  echo "Not signed in."
  exit 1
fi
if [ "$1" = "login" ]; then
  {sleep_stmt}
  exit 0
fi
if [ "$1" = "logout" ] || [ "$1" = "usage" ] || [ "$1" = "update" ]; then
  echo "UNEXPECTED_FORBIDDEN_CALL: $1" >&2
  exit 99
fi
exit 1
"#,
        state = state_file.display(),
        sleep_stmt = sleep_stmt,
    );
    fs::write(&bin, script).unwrap();
    let mut perms = fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms).unwrap();
    bin
}

fn make_state_with_agy(bin: Option<&Path>) -> StoredState {
    let mut st = StoredState::default();
    st.settings.auto_start_proxy = false;
    st.tool_setups.antigravity = CliSetupInfo {
        tool_id: ToolId::Antigravity,
        binary_path: bin.map(|p| p.to_string_lossy().to_string()),
        default_config_dir: None,
        detected: bin.is_some(),
        version: bin.map(|_| "1.5.30".to_string()),
        source: CliSetupSource::Manual,
        ..CliSetupInfo::empty(ToolId::Antigravity)
    };
    st
}

#[tokio::test]
async fn get_antigravity_login_status_handles_missing_logged_out_and_signed_in_fake_cli() {
    let tmp = TempDir::new("status");
    let store = Store::for_test(tmp.path().join("store")).unwrap();
    let state_file = tmp.path().join("agy_status.txt");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_agy = write_fake_agy(&bin_dir, &state_file, None);

    // 1. CLI not installed -> installed: false
    store.save_state(&make_state_with_agy(None)).unwrap();
    let ctrl = AppController::new(store.clone(), Arc::new(CaptureSink::default()));
    let uninstalled = ctrl.get_antigravity_login_status().await.unwrap();
    assert!(!uninstalled.installed);
    assert!(!uninstalled.logged_in);
    assert_eq!(uninstalled.email, None);

    // 2. Installed & signed out -> logged_in: false
    store
        .save_state(&make_state_with_agy(Some(&fake_agy)))
        .unwrap();
    let signed_out = ctrl.get_antigravity_login_status().await.unwrap();
    assert!(signed_out.installed);
    assert!(!signed_out.logged_in);
    assert_eq!(signed_out.email, None);

    // 3. Installed & signed in -> logged_in: true with parsed email
    fs::write(&state_file, "Signed in as Mock.Mac@Example.com (Pro).\n").unwrap();
    let signed_in = ctrl.get_antigravity_login_status().await.unwrap();
    assert!(signed_in.installed);
    assert!(signed_in.logged_in);
    assert_eq!(signed_in.email.as_deref(), Some("mock.mac@example.com"));
    assert_eq!(signed_in.version.as_deref(), Some("1.5.30"));
}

#[tokio::test]
async fn manual_login_success_cancel_and_unsupported_commands_with_fake_cli() {
    let tmp = TempDir::new("flow");
    let store = Store::for_test(tmp.path().join("store")).unwrap();
    let state_file = tmp.path().join("agy_status.txt");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // 1. Start login success via fake `agy login`
    let fake_agy_ok = write_fake_agy(&bin_dir, &state_file, None);
    store
        .save_state(&make_state_with_agy(Some(&fake_agy_ok)))
        .unwrap();

    let sink = Arc::new(CaptureSink::default());
    let ctrl = AppController::new(store.clone(), Arc::clone(&sink) as Arc<dyn AppEventSink>);

    let started = ctrl
        .start_antigravity_login(StartAgyLoginRequest {
            mode: StartAgyLoginMode::AddNew,
            account_id: None,
        })
        .await
        .unwrap();
    assert_eq!(started.previous_account_id, None);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !sink.agy_done.lock().unwrap().is_empty() {
                break;
            }
            sink.notify.notified().await;
        }
    })
    .await
    .expect("timed out waiting for agy-login-done success");

    {
        let events = sink.agy_done.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].pending_id, started.pending_id);
        assert_eq!(events[0].status, LoginStatus::Success);
        assert_eq!(events[0].account_id, None);
    }

    // State must NOT accumulate Windows-style Antigravity accounts on macOS.
    let saved_after_login = store.load_state_resilient().unwrap().state;
    assert!(saved_after_login.antigravity_accounts.is_empty());
    assert_eq!(saved_after_login.active_antigravity_account_id, None);

    // Refresh status now reflects fake signed-in email
    let post_status = ctrl.get_antigravity_login_status().await.unwrap();
    assert!(post_status.logged_in);
    assert_eq!(post_status.email.as_deref(), Some("mock.macos@example.com"));

    // 2. UnsupportedPlatform commands always reject on macOS
    let swap_err = ctrl
        .swap_antigravity_account(SwapAntigravityRequest {
            account_id: "agy_slot1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(swap_err.code, ErrorCode::UnsupportedPlatform);

    let reauth_err = ctrl
        .start_antigravity_login(StartAgyLoginRequest {
            mode: StartAgyLoginMode::Reauth,
            account_id: Some("agy_slot1".into()),
        })
        .await
        .unwrap_err();
    assert_eq!(reauth_err.code, ErrorCode::UnsupportedPlatform);

    let update_err = ctrl
        .update_cli_tool(UpdateCliRequest {
            tool_id: ToolId::Antigravity,
        })
        .await
        .unwrap_err();
    assert_eq!(update_err.code, ErrorCode::UnsupportedPlatform);

    // 3. Start login cancel cleanly kills fake `agy login` and emits Cancelled
    let _ = fs::remove_file(&state_file);
    let _fake_agy_slow = write_fake_agy(&bin_dir, &state_file, Some("30"));
    sink.agy_done.lock().unwrap().clear();

    let started_cancel = ctrl
        .start_antigravity_login(StartAgyLoginRequest {
            mode: StartAgyLoginMode::AddNew,
            account_id: None,
        })
        .await
        .unwrap();
    ctrl.cancel_antigravity_login(&started_cancel.pending_id)
        .await
        .unwrap();

    let events_after_cancel = sink.agy_done.lock().unwrap();
    assert_eq!(events_after_cancel.len(), 1);
    assert_eq!(events_after_cancel[0].status, LoginStatus::Cancelled);
}

#[tokio::test]
async fn manual_login_watcher_times_out_and_terminates_fake_cli_process_group() {
    let tmp = TempDir::new("timeout");
    let store = Store::for_test(tmp.path().join("store")).unwrap();
    let state_file = tmp.path().join("agy_status.txt");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_agy_slow = write_fake_agy(&bin_dir, &state_file, Some("30"));

    let st = make_state_with_agy(Some(&fake_agy_slow));
    store.save_state(&st).unwrap();
    let runtime = Arc::new(ProxyRuntimeState::from_stored(&st, "aisw_test123456".into()));
    let locks = Arc::new(AppLocks::default());
    let sink = Arc::new(CaptureSink::default());

    let (guard, cancel_rx) =
        AgyAuthLockGuard::try_acquire_login(Arc::clone(&locks), "pend_timeout".into(), None, None)
            .unwrap();

    run_agy_login_watcher(
        guard,
        cancel_rx,
        LoginWatchDeps {
            store,
            runtime,
            locks,
            sink: Arc::clone(&sink) as Arc<dyn AppEventSink>,
            agy_backend: Arc::new(RealAgyCliBackend),
            proc_backend: Arc::new(RealLoginProcessBackend),
        },
        AgyLoginWatchJob {
            pending_id: "pend_timeout".into(),
            mode: StartAgyLoginMode::AddNew,
            target_account_id: None,
            previous_account_id: None,
            binary_path: fake_agy_slow,
            timeout: Duration::from_millis(250),
            poll_interval: Duration::from_millis(40),
        },
    )
    .await;

    let events = sink.agy_done.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].status, LoginStatus::Error);
    assert_eq!(events[0].error_code, Some(ErrorCode::ErrUpstream));
    assert!(events[0].message.contains("timed out"));
}
