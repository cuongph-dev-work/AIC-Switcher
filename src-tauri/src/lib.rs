pub mod app_state;
pub mod alerts;
pub mod diagnostics;
pub mod login_watch;
pub mod models;
pub mod ops;
pub mod ops_ipc;
pub mod ops_store;
pub mod platform;
pub mod prime;
pub mod proxy;
pub mod quota;
pub mod recovery;
pub mod redact;
pub mod refresh;
pub mod runtime;
pub mod scheduler;
pub mod store;
pub mod telemetry;
pub mod tray;
pub mod usage;

use app_state::AppController;
use models::{
    AppEventSink, AppSnapshot, CancelLoginRequest, DeleteAccountRequest, DeleteOrphanRequest,
    EmptyResponse, ErrorCode, ErrorPayload, FailoverEvent, ImportDefaultCodexRequest,
    LoginDoneEvent, LoginStartedResponse, NavigateTabEvent, OrphanScanResponse,
    PrimeNowAcceptedResponse, PrimeNowDoneEvent, RefreshAccountRequest, RefreshAllRequest,
    RenameAccountRequest, ReorderCodexRequest, RevealProxyKeyResponse, RotateProxyKeyResponse,
    SetFailoverRequest, SetPoolEnabledRequest, SetWeeklyLockRequest, StartAgyLoginRequest,
    StartCodexLoginRequest, SwapAntigravityRequest, SwapAntigravityResponse, UpdateCliRequest,
    UpdateCliResponse, UpdateSettingsRequest, WindowControlAction, WindowControlRequest,
};
use quota::{run_quota_tick, QuotaTrigger, RealAgyCliBackend, WorkerQuotaTickPayload};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use store::Store;
use tauri::ipc::InvokeBody;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

struct TauriEventSink {
    app: AppHandle,
}

impl AppEventSink for TauriEventSink {
    fn notify_ops_alert(&self, id: &str, kind: models::AlertKind) {
        tray::show_ops_toast(&self.app, id, kind);
    }
    fn emit_ops_changed(&self, event: &models::OpsChanged) {
        let _ = self.app.emit_to("main", "ops-changed", event);
    }
    fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
        let _ = self.app.emit("snapshot-changed", snapshot);
    }

    fn emit_auto_switched(&self, event: &FailoverEvent) {
        let _ = self.app.emit("auto-switched", event);
    }

    fn emit_prime_now_done(&self, event: &PrimeNowDoneEvent) {
        let _ = self.app.emit("prime-now-done", event);
    }

    fn emit_codex_login_done(&self, event: &LoginDoneEvent) {
        let _ = self.app.emit("codex-login-done", event);
    }

    fn emit_agy_login_done(&self, event: &LoginDoneEvent) {
        let _ = self.app.emit("agy-login-done", event);
    }

    fn emit_navigate_tab(&self, event: &NavigateTabEvent) {
        let _ = self.app.emit("navigate-tab", event);
    }

    fn rebuild_tray(&self) {
        tray::rebuild(&self.app);
    }
}

fn parse_ipc_arg<T: DeserializeOwned>(req: tauri::ipc::Request<'_>) -> Result<T, ErrorPayload> {
    let raw_val = match req.body() {
        InvokeBody::Json(val) => val.clone(),
        InvokeBody::Raw(bytes) => {
            if bytes.is_empty() {
                Value::Object(serde_json::Map::new())
            } else {
                serde_json::from_slice::<Value>(bytes).map_err(|e| {
                    ErrorPayload::new(
                        ErrorCode::ErrValidation,
                        format!("Invalid IPC JSON payload: {e}"),
                    )
                })?
            }
        }
    };

    let candidate = if let Some(obj) = raw_val.as_object() {
        if obj.len() == 1 {
            if let Some(inner) = obj
                .get("input")
                .or_else(|| obj.get("request"))
                .or_else(|| obj.get("req"))
            {
                inner.clone()
            } else {
                raw_val
            }
        } else {
            raw_val
        }
    } else if raw_val.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        raw_val
    };

    serde_json::from_value::<T>(candidate).map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrValidation,
            format!("Invalid command parameters: {e}"),
        )
    })
}

#[tauri::command]
async fn load_snapshot(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<AppSnapshot, ErrorPayload> {
    ctrl.load_snapshot().await
}

#[tauri::command]
async fn get_snapshot(ctrl: State<'_, Arc<AppController>>) -> Result<AppSnapshot, ErrorPayload> {
    ctrl.get_snapshot().await
}

#[tauri::command]
async fn refresh_all_quotas(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: RefreshAllRequest = parse_ipc_arg(req)?;
    ctrl.refresh_all_quotas(payload).await
}

#[tauri::command]
async fn refresh_single_account(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: RefreshAccountRequest = parse_ipc_arg(req)?;
    ctrl.refresh_single_account(payload).await
}

#[tauri::command]
async fn import_default_codex_account(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: ImportDefaultCodexRequest = parse_ipc_arg(req)?;
    ctrl.import_default_codex_account(payload).await
}

#[tauri::command]
async fn start_codex_login(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<LoginStartedResponse, ErrorPayload> {
    let payload: StartCodexLoginRequest = parse_ipc_arg(req)?;
    ctrl.start_codex_login(payload).await
}

#[tauri::command]
async fn cancel_codex_login(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: CancelLoginRequest = parse_ipc_arg(req)?;
    ctrl.cancel_codex_login(&payload.pending_id).await
}

#[tauri::command]
async fn reorder_codex_queue(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: ReorderCodexRequest = parse_ipc_arg(req)?;
    ctrl.reorder_codex_queue(payload.ordered_account_ids).await
}

#[tauri::command]
async fn set_codex_pool_enabled(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: SetPoolEnabledRequest = parse_ipc_arg(req)?;
    ctrl.set_codex_pool_enabled(payload).await
}

#[tauri::command]
async fn set_codex_weekly_lock(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: SetWeeklyLockRequest = parse_ipc_arg(req)?;
    ctrl.set_codex_weekly_lock(payload).await
}

#[tauri::command]
async fn prime_codex_now(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<PrimeNowAcceptedResponse, ErrorPayload> {
    let payload: models::PrimeNowRequest = parse_ipc_arg(req)?;
    ctrl.prime_codex_now(&payload.account_id).await
}

#[tauri::command]
async fn rename_account(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: RenameAccountRequest = parse_ipc_arg(req)?;
    ctrl.rename_account(payload).await
}

#[tauri::command]
async fn delete_account(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: DeleteAccountRequest = parse_ipc_arg(req)?;
    ctrl.delete_account(payload).await
}

#[tauri::command]
async fn start_codex_proxy(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<AppSnapshot, ErrorPayload> {
    ctrl.start_codex_proxy().await
}

#[tauri::command]
async fn stop_codex_proxy(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<AppSnapshot, ErrorPayload> {
    ctrl.stop_codex_proxy().await
}

#[tauri::command]
async fn set_proxy_failover_threshold(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: SetFailoverRequest = parse_ipc_arg(req)?;
    ctrl.set_proxy_failover_threshold(payload).await
}

#[tauri::command]
async fn reveal_proxy_api_key(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<RevealProxyKeyResponse, ErrorPayload> {
    ctrl.reveal_proxy_api_key().await
}

#[tauri::command]
async fn rotate_proxy_api_key(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<RotateProxyKeyResponse, ErrorPayload> {
    ctrl.rotate_proxy_api_key().await
}

#[tauri::command]
async fn swap_antigravity_account(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<SwapAntigravityResponse, ErrorPayload> {
    let payload: SwapAntigravityRequest = parse_ipc_arg(req)?;
    ctrl.swap_antigravity_account(payload).await
}

#[tauri::command]
async fn start_antigravity_login(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<LoginStartedResponse, ErrorPayload> {
    let payload: StartAgyLoginRequest = parse_ipc_arg(req)?;
    ctrl.start_antigravity_login(payload).await
}

#[tauri::command]
async fn cancel_antigravity_login(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: CancelLoginRequest = parse_ipc_arg(req)?;
    ctrl.cancel_antigravity_login(&payload.pending_id).await
}

#[tauri::command]
async fn detect_cli_setups(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<AppSnapshot, ErrorPayload> {
    ctrl.detect_cli_setups().await
}

#[tauri::command]
async fn update_app_settings(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<AppSnapshot, ErrorPayload> {
    let payload: UpdateSettingsRequest = parse_ipc_arg(req)?;
    ctrl.update_app_settings(payload).await
}

#[tauri::command]
async fn scan_orphan_profile_dirs(
    ctrl: State<'_, Arc<AppController>>,
) -> Result<OrphanScanResponse, ErrorPayload> {
    ctrl.scan_orphan_profile_dirs().await
}

#[tauri::command]
async fn delete_orphan_profile_dir(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<OrphanScanResponse, ErrorPayload> {
    let payload: DeleteOrphanRequest = parse_ipc_arg(req)?;
    ctrl.delete_orphan_profile_dir(payload).await
}

#[tauri::command]
async fn update_cli_tool(
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<UpdateCliResponse, ErrorPayload> {
    let payload: UpdateCliRequest = parse_ipc_arg(req)?;
    ctrl.update_cli_tool(payload).await
}

#[tauri::command]
async fn window_control(
    app: AppHandle,
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<EmptyResponse, ErrorPayload> {
    let payload: WindowControlRequest = parse_ipc_arg(req)?;
    match payload.action {
        WindowControlAction::Minimize => {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.minimize();
            }
        }
        WindowControlAction::MaximizeToggle => {
            if let Some(w) = app.get_webview_window("main") {
                if w.is_maximized().unwrap_or(false) {
                    let _ = w.unmaximize();
                } else {
                    let _ = w.maximize();
                }
            }
        }
        WindowControlAction::Close => {
            if ctrl.should_minimize_to_tray_on_close() {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            } else {
                ctrl.shutdown_gracefully().await;
                app.exit(0);
            }
        }
        WindowControlAction::HideToTray => {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.hide();
            }
        }
        WindowControlAction::OpenMain => {
            tray::show_main_window(&app);
            if let Some(ev) =
                AppController::build_navigate_event(payload.initial_tab, payload.focus_account_id)
            {
                ctrl.sink.emit_navigate_tab(&ev);
            }
        }
        WindowControlAction::HideTray => {
            if let Some(w) = app.get_webview_window("tray") {
                let _ = w.hide();
            }
        }
        WindowControlAction::QuitApp => {
            ctrl.shutdown_gracefully().await;
            app.exit(0);
        }
    }
    Ok(EmptyResponse {})
}

#[cfg(target_os = "macos")]
struct TauriAutostartBackend {
    app: AppHandle,
}

#[cfg(target_os = "macos")]
impl app_state::StartupRegistryBackend for TauriAutostartBackend {
    fn set_launch_on_startup(&self, enabled: bool) -> Result<(), ErrorPayload> {
        use tauri_plugin_autostart::ManagerExt;
        let manager = self.app.autolaunch();
        let res = if enabled {
            manager.enable()
        } else {
            manager.disable()
        };
        res.map_err(|e| {
            ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                format!("Không thể cập nhật LaunchAgent tự khởi động trên macOS: {e}"),
            )
        })
    }
}

pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|a| a == "--minimized") {
                tray::show_main_window(app);
            }
        }));

    #[cfg(target_os = "macos")]
    let builder = builder
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "app:settings" => {
                tray::show_main_window(app);
                if let Some(ctrl) = app.try_state::<Arc<AppController>>() {
                    if let Some(ev) =
                        AppController::build_navigate_event(Some(models::AppTab::Settings), None)
                    {
                        ctrl.sink.emit_navigate_tab(&ev);
                    }
                }
            }
            "window:close" => {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            "app:quit" => {
                tray::trigger_quit(app);
            }
            _ => {}
        });

    builder
        .plugin(
            tauri::plugin::Builder::<tauri::Wry, ()>::new("ai-switcher-state")
                .setup(|app, _api| {
                    let store = Store::new()?;
                    let sink: Arc<dyn AppEventSink> = Arc::new(TauriEventSink { app: app.clone() });
                    #[cfg(target_os = "macos")]
                    let controller = Arc::new(
                        AppController::new(store, sink).with_startup_backend(Arc::new(
                            TauriAutostartBackend { app: app.clone() },
                        )),
                    );
                    #[cfg(not(target_os = "macos"))]
                    let controller = Arc::new(AppController::new(store, sink));
                    app.manage(controller);
                    app.manage(tray::TrayVisibilityState::default());
                    Ok(())
                })
                .build(),
        )
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            #[cfg(target_os = "macos")]
            {
                crate::platform::system::init_system_monitors();

                use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
                let settings_item = MenuItem::with_id(
                    app,
                    "app:settings",
                    "Settings...",
                    true,
                    Some("CmdOrCtrl+,"),
                )?;
                let quit_item = MenuItem::with_id(
                    app,
                    "app:quit",
                    "Quit AI Switcher",
                    true,
                    Some("CmdOrCtrl+Q"),
                )?;
                let close_win_item = MenuItem::with_id(
                    app,
                    "window:close",
                    "Close Window",
                    true,
                    Some("CmdOrCtrl+W"),
                )?;
                let app_menu = Submenu::with_items(
                    app,
                    "AI Account Switcher",
                    true,
                    &[
                        &settings_item,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::services(app, None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::hide(app, None)?,
                        &PredefinedMenuItem::hide_others(app, None)?,
                        &PredefinedMenuItem::show_all(app, None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &quit_item,
                    ],
                )?;
                let edit_menu = Submenu::with_items(
                    app,
                    "Edit",
                    true,
                    &[
                        &PredefinedMenuItem::undo(app, None)?,
                        &PredefinedMenuItem::redo(app, None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::cut(app, None)?,
                        &PredefinedMenuItem::copy(app, None)?,
                        &PredefinedMenuItem::paste(app, None)?,
                        &PredefinedMenuItem::select_all(app, None)?,
                    ],
                )?;
                let window_menu = Submenu::with_items(
                    app,
                    "Window",
                    true,
                    &[
                        &close_win_item,
                        &PredefinedMenuItem::minimize(app, None)?,
                    ],
                )?;
                let menu = Menu::with_items(app, &[&app_menu, &edit_menu, &window_menu])?;
                app.set_menu(menu)?;
            }

            let controller = Arc::clone(&*app.state::<Arc<AppController>>());
            let store = controller.store.clone();
            let sink = Arc::clone(&controller.sink);

            telemetry::start_app_worker(&controller);

            tray::create(app.handle())?;
            tray::rebuild(app.handle());

            if std::env::args().any(|a| a == "--minimized") {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }

            // Background WRK-01 poller (500ms warm-up, then 300s periodic)
            let recovery_controller = Arc::clone(&controller);
            controller.register_background_worker(tauri::async_runtime::spawn(
                crate::recovery::run(recovery_controller),
            ));
            controller.register_background_worker(tauri::async_runtime::spawn(
                crate::scheduler::run(Arc::clone(&controller)),
            ));
            controller.register_background_worker(tauri::async_runtime::spawn(crate::alerts::run(
                Arc::clone(&controller),
            )));
            let ctrl_poller = Arc::clone(&controller);
            let sink_poller = Arc::clone(&sink);
            controller.register_background_worker(tauri::async_runtime::spawn(async move {
                let mut shutdown_rx = ctrl_poller.runtime.subscribe_shutdown();
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                if *shutdown_rx.borrow() {
                    return;
                }
                let agy_backend: Arc<dyn quota::AgyCliBackend> = Arc::new(RealAgyCliBackend);
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return,
                    _ = run_quota_tick(
                        &ctrl_poller.store,
                        &ctrl_poller.runtime,
                        &ctrl_poller.locks,
                        sink_poller.as_ref(),
                        &agy_backend,
                        WorkerQuotaTickPayload {
                            tool_id: None,
                            account_id: None,
                            trigger: QuotaTrigger::Startup,
                            force: false,
                            discover_models: true,
                        },
                    ) => {}
                }

                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                    }
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    if crate::platform::system::is_sleeping() {
                        continue;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        _ = run_quota_tick(
                            &ctrl_poller.store,
                            &ctrl_poller.runtime,
                            &ctrl_poller.locks,
                            sink_poller.as_ref(),
                            &agy_backend,
                            WorkerQuotaTickPayload {
                                tool_id: None,
                                account_id: None,
                                trigger: QuotaTrigger::Timer,
                                force: false,
                                discover_models: false,
                            },
                        ) => {}
                    }
                }
            }));

            // Background 60s lastUsedAt flush task
            let runtime_flush = Arc::clone(&controller.runtime);
            controller.register_background_worker(tauri::async_runtime::spawn(async move {
                let mut shutdown_rx = runtime_flush.subscribe_shutdown();
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let rt = Arc::clone(&runtime_flush);
                    let st = store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = rt.flush_last_used_to_store(&st);
                    })
                    .await;
                }
            }));

            Ok(())
        })
        .on_window_event(|window, event| {
            let label = window.label();
            if label == "tray" {
                if let WindowEvent::Focused(false) = event {
                    if let Some(vis) = window.app_handle().try_state::<tray::TrayVisibilityState>() {
                        vis.mark_blurred();
                    }
                    let _ = window.hide();
                }
            } else if label == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let app = window.app_handle();
                    let minimize = app
                        .try_state::<Arc<AppController>>()
                        .is_none_or(|c| c.should_minimize_to_tray_on_close());
                    if minimize {
                        let _ = window.hide();
                    } else {
                        tray::trigger_quit(app);
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            ops_ipc::get_today,
            ops_ipc::save_schedule,
            ops_ipc::run_diagnostics,
            ops_ipc::prepare_assistance,
            ops_ipc::get_usage,
            ops_ipc::get_switch_detail,
            ops_ipc::clear_telemetry,
            ops_ipc::export_usage,
            ops_ipc::retry_wakeup,
            ops_ipc::get_antigravity_login_status,
            load_snapshot,
            get_snapshot,
            refresh_all_quotas,
            refresh_single_account,
            import_default_codex_account,
            start_codex_login,
            cancel_codex_login,
            reorder_codex_queue,
            set_codex_pool_enabled,
            set_codex_weekly_lock,
            prime_codex_now,
            rename_account,
            delete_account,
            start_codex_proxy,
            stop_codex_proxy,
            set_proxy_failover_threshold,
            reveal_proxy_api_key,
            rotate_proxy_api_key,
            swap_antigravity_account,
            start_antigravity_login,
            cancel_antigravity_login,
            detect_cli_setups,
            update_app_settings,
            scan_orphan_profile_dirs,
            delete_orphan_profile_dir,
            window_control,
            update_cli_tool,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } if !has_visible_windows => {
                tray::show_main_window(app_handle);
            }
            tauri::RunEvent::ExitRequested { api, code, .. }
                if code.is_none()
                    && app_handle
                        .try_state::<Arc<AppController>>()
                        .is_some_and(|c| !c.is_shutdown_complete()) =>
            {
                api.prevent_exit();
                tray::trigger_quit(app_handle);
            }
            _ => {}
        });
}
