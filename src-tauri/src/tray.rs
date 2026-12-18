use crate::app_state::AppController;
use crate::models::ProxyServerState;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuEvent, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, PhysicalPosition, Position, Rect, Wry};

const TRAY_ID: &str = "main-tray";
const MENU_OPEN_ID: &str = "tray:open";
const MENU_QUIT_ID: &str = "tray:quit";
const POPOVER_LOGICAL_WIDTH: f64 = 316.0;
const POPOVER_LOGICAL_HEIGHT: f64 = 412.0;

#[derive(Default)]
pub struct TrayVisibilityState {
    last_hidden_by_blur: Mutex<Option<Instant>>,
}

impl TrayVisibilityState {
    pub fn mark_blurred(&self) {
        *self
            .last_hidden_by_blur
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    pub fn was_just_blurred(&self) -> bool {
        self.last_hidden_by_blur
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() < Duration::from_millis(250))
    }
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    #[cfg(target_os = "macos")]
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray-icon-macos.png"))?;
    #[cfg(not(target_os = "macos"))]
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray-icon.png"))?;
    let menu = build_context_menu(app)?;

    let builder = TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("AI Switcher")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(handle_menu_event)
        .on_tray_icon_event(handle_tray_icon_event);
    #[cfg(target_os = "macos")]
    let builder = builder.icon_as_template(true);
    builder.build(app)?;
    Ok(())
}

pub fn rebuild(app: &AppHandle) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let tooltip = if let Some(ctrl) = app.try_state::<Arc<AppController>>() {
        let port = ctrl
            .runtime
            .port
            .load(std::sync::atomic::Ordering::Acquire);
        let st = *ctrl
            .runtime
            .status_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match st {
            ProxyServerState::Running => format!("AI Switcher · Proxy running :{port}"),
            ProxyServerState::Stopped => "AI Switcher · Proxy stopped".to_string(),
            ProxyServerState::Errored => "AI Switcher · Proxy errored".to_string(),
        }
    } else {
        "AI Switcher".to_string()
    };
    let _ = tray.set_tooltip(Some(&tooltip));
}

fn build_context_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(
        app,
        MENU_OPEN_ID,
        "Open AI Switcher",
        true,
        None::<&str>,
    )?)?;
    menu.append(&MenuItem::with_id(
        app,
        MENU_QUIT_ID,
        "Quit",
        true,
        None::<&str>,
    )?)?;
    Ok(menu)
}

fn handle_menu_event(app: &AppHandle, event: MenuEvent) {
    match event.id().as_ref() {
        MENU_OPEN_ID => show_main_window(app),
        MENU_QUIT_ID => trigger_quit(app),
        _ => {}
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(tray_win) = app.get_webview_window("tray") {
        let _ = tray_win.hide();
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg(windows)]
const MAX_CONCURRENT_TOASTS: usize = 2;

#[cfg(windows)]
fn ops_toast_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TOASTS)))
}

#[cfg(windows)]
pub(crate) fn show_ops_toast(app: &AppHandle, id: &str, kind: crate::models::ops::AlertKind) {
    use tauri::Emitter;
    if crate::models::ops::validate_ops_id(id).is_err() {
        return;
    }
    let Some(controller) = app.try_state::<Arc<AppController>>() else {
        return;
    };
    if *controller.runtime.subscribe_shutdown().borrow() {
        return;
    }
    let Ok(permit) = Arc::clone(ops_toast_semaphore()).try_acquire_owned() else {
        return;
    };
    let runtime = Arc::downgrade(&controller.runtime);
    let (app_handle, id) = (app.clone(), id.to_string());
    let worker = tauri::async_runtime::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let Some(current) = runtime.upgrade() else {
                return;
            };
            if *current.subscribe_shutdown().borrow() {
                return;
            }
            let (title, message, hint) = crate::alerts::native_toast_copy(kind);
            let activated_app = app_handle.clone();
            let toast = tauri_winrt_notification::Toast::new(&app_handle.config().identifier)
                .title(title)
                .text1(message)
                .text2(hint)
                .on_activated(move |_| {
                    let Some(current) = runtime.upgrade() else {
                        return Ok(());
                    };
                    if *current.subscribe_shutdown().borrow() {
                        return Ok(());
                    }
                    let win_app = activated_app.clone();
                    let alert_id = id.clone();
                    let _ = activated_app.run_on_main_thread(move || {
                        if *current.subscribe_shutdown().borrow() {
                            return;
                        }
                        show_main_window(&win_app);
                        let _ = win_app.emit_to(
                            "main",
                            "ops-toast-activated",
                            &crate::models::ops::AlertActivation { alert_id },
                        );
                    });
                    Ok(())
                });
            let _ = toast.show();
        })
        .await;
    });
    controller.register_background_worker(worker);
}

#[cfg(target_os = "macos")]
pub(crate) fn show_ops_toast(app: &AppHandle, id: &str, kind: crate::models::ops::AlertKind) {
    use tauri_plugin_notification::{NotificationExt, PermissionState};

    if crate::models::ops::validate_ops_id(id).is_err() {
        return;
    }
    let Some(controller) = app.try_state::<Arc<AppController>>() else {
        return;
    };
    if *controller.runtime.subscribe_shutdown().borrow() {
        return;
    }
    if !matches!(
        app.notification().permission_state(),
        Ok(PermissionState::Granted)
    ) {
        return;
    }
    let (title, message, hint) = crate::alerts::native_toast_copy(kind);
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(format!("{message} — {hint}"))
        .show();
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub(crate) fn show_ops_toast(_app: &AppHandle, _id: &str, _kind: crate::models::ops::AlertKind) {}

pub fn trigger_quit(app: &AppHandle) {
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Some(ctrl) = app_handle.try_state::<Arc<AppController>>() {
            ctrl.shutdown_gracefully().await;
        }
        app_handle.exit(0);
    });
}

fn handle_tray_icon_event(tray_icon: &tauri::tray::TrayIcon, event: TrayIconEvent) {
    let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        rect,
        ..
    } = event
    else {
        return;
    };

    let app = tray_icon.app_handle();
    let Some(tray_win) = app.get_webview_window("tray") else {
        return;
    };

    if tray_win.is_visible().unwrap_or(false) {
        let _ = tray_win.hide();
        return;
    }

    if let Some(vis) = app.try_state::<TrayVisibilityState>() {
        if vis.was_just_blurred() {
            return;
        }
    }

    if let Some(pos) = compute_popover_position(&tray_win, &rect) {
        let _ = tray_win.set_position(Position::Physical(pos));
    }
    let _ = tray_win.show();
    let _ = tray_win.set_focus();
}

fn compute_popover_coords(
    tray_rect_px: (i32, i32, i32, i32),
    work_area_px: (i32, i32, i32, i32),
    scale: f64,
    pop_logical_w: f64,
    pop_logical_h: f64,
) -> PhysicalPosition<i32> {
    let (tray_x, tray_y, tray_w, tray_h) = tray_rect_px;
    let (work_x, work_y, work_w, work_h) = work_area_px;
    let tray_cx = tray_x + tray_w / 2;
    let tray_cy = tray_y + tray_h / 2;

    let pop_w = (pop_logical_w * scale).round() as i32;
    let pop_h = (pop_logical_h * scale).round() as i32;

    let margin = (8.0 * scale).round() as i32;
    let min_x = work_x + margin;
    let max_x = (work_x + work_w - pop_w - margin).max(min_x);
    let x = (tray_cx - pop_w / 2).clamp(min_x, max_x);

    let min_y = work_y + margin;
    let max_y = (work_y + work_h - pop_h - margin).max(min_y);
    let monitor_mid_y = work_y + work_h / 2;
    let raw_y = if tray_cy >= monitor_mid_y {
        tray_y - pop_h - margin
    } else {
        tray_y + tray_h + margin
    };
    let y = raw_y.clamp(min_y, max_y);

    PhysicalPosition::new(x, y)
}

fn compute_popover_position(
    tray_win: &tauri::WebviewWindow,
    tray_rect: &Rect,
) -> Option<PhysicalPosition<i32>> {
    let default_scale = tray_win.scale_factor().unwrap_or(1.0);
    let (tray_x, tray_y) = match tray_rect.position {
        Position::Physical(p) => (p.x, p.y),
        Position::Logical(l) => (
            (l.x * default_scale).round() as i32,
            (l.y * default_scale).round() as i32,
        ),
    };
    let (tray_w, tray_h) = match tray_rect.size {
        tauri::Size::Physical(s) => (s.width as i32, s.height as i32),
        tauri::Size::Logical(l) => (
            (l.width * default_scale).round() as i32,
            (l.height * default_scale).round() as i32,
        ),
    };
    let tray_cx = tray_x + tray_w / 2;
    let tray_cy = tray_y + tray_h / 2;

    let monitor = tray_win
        .available_monitors()
        .ok()
        .and_then(|list| {
            list.into_iter().find(|m| {
                let p = m.position();
                let s = m.size();
                tray_cx >= p.x
                    && tray_cx < p.x + s.width as i32
                    && tray_cy >= p.y
                    && tray_cy < p.y + s.height as i32
            })
        })
        .or_else(|| tray_win.current_monitor().ok().flatten())
        .or_else(|| tray_win.primary_monitor().ok().flatten())?;

    let scale = monitor.scale_factor();
    let work = monitor.work_area();
    Some(compute_popover_coords(
        (tray_x, tray_y, tray_w, tray_h),
        (
            work.position.x,
            work.position.y,
            work.size.width as i32,
            work.size.height as i32,
        ),
        scale,
        POPOVER_LOGICAL_WIDTH,
        POPOVER_LOGICAL_HEIGHT,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_popover_coords_places_below_macos_retina_menu_bar_and_clamps_right_edge() {
        let scale = 2.0;
        let pop_w = (POPOVER_LOGICAL_WIDTH * scale).round() as i32; // 632
        let pop_h = (POPOVER_LOGICAL_HEIGHT * scale).round() as i32; // 824
        let margin = (8.0 * scale).round() as i32; // 16

        // Single Retina display: work area below macOS 50px menu bar (3024x1964 physical)
        let work = (0, 50, 3024, 1914);
        let pos = compute_popover_coords(
            (2920, 4, 44, 40),
            work,
            scale,
            POPOVER_LOGICAL_WIDTH,
            POPOVER_LOGICAL_HEIGHT,
        );
        // Should clamp below the Retina menu bar + margin and away from right screen edge.
        assert_eq!(pos.y, work.1 + margin);
        assert!(pos.y >= 4 + 40);
        assert_eq!(pos.x, 3024 - pop_w - margin);
        assert!(pos.y + pop_h <= work.1 + work.3 - margin);
    }

    #[test]
    fn compute_popover_coords_handles_mixed_dpi_multi_monitor_without_overflow() {
        // Primary 1x display (0..1920), secondary 2x Retina display to the right at x=1920
        let scale = 2.0;
        let pop_w = (POPOVER_LOGICAL_WIDTH * scale).round() as i32;
        let margin = (8.0 * scale).round() as i32;
        let secondary_work = (1920, 50, 3108, 1914);

        let pos = compute_popover_coords(
            (1940, 4, 44, 40),
            secondary_work,
            scale,
            POPOVER_LOGICAL_WIDTH,
            POPOVER_LOGICAL_HEIGHT,
        );
        // Near left edge of secondary monitor: clamp to secondary monitor min_x (never bleed onto primary)
        assert_eq!(pos.x, 1920 + margin);
        assert_eq!(pos.y, secondary_work.1 + margin);

        // Centered icon on secondary monitor
        let mid_pos = compute_popover_coords(
            (3500, 4, 44, 40),
            secondary_work,
            scale,
            POPOVER_LOGICAL_WIDTH,
            POPOVER_LOGICAL_HEIGHT,
        );
        assert_eq!(mid_pos.x, 3522 - pop_w / 2);
        assert_eq!(mid_pos.y, secondary_work.1 + margin);
    }
}
