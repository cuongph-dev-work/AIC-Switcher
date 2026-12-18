# Kiến trúc tổng quan — AI Account Switcher cho macOS Apple Silicon (`v0.15.0`)

## 1. Mục tiêu và mô hình codebase chung

Phiên bản `0.15.0` mở rộng **AIC-Switcher** hỗ trợ native **macOS Apple Silicon (`aarch64-apple-darwin`)** trên cùng một repository với Windows (`win32`), giữ nguyên React 18, TypeScript, Vite, Tauri 2, Rust, Axum và SQLite (`ops.db`).

- **Tách lớp hệ điều hành tại compile time:** Toàn bộ logic phụ thuộc OS được gom vào [platform/mod.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/mod.rs) và chọn bằng `#[cfg(windows)]` / `#[cfg(target_os = "macos")]`.
- **Cấu trúc module:**
  - `src-tauri/src/platform/types.rs` — Các kiểu và helper dùng chung (`PlatformCapabilities`, `AntigravityManualStatus`, `CodexInstallSource`, `CodexAction`, `AgyAction`, `ProxyKeyLoaded`, `RotatedProxyKey`, `WinCredentialRecord`, zeroize helpers).
  - `src-tauri/src/platform/windows/` — Triển khai Win32 (`cli.rs`, `vault.rs`, `filesystem.rs`, `startup.rs`, `process.rs`, `system.rs`, `mod.rs`).
  - `src-tauri/src/platform/macos/` — Triển khai POSIX / Cocoa / Security (`cli.rs`, `vault.rs`, `filesystem.rs`, `startup.rs`, `process.rs`, `system.rs`, `mod.rs`).
- **Module nghiệp vụ dùng chung & Tauri Shell Glue:** `app_state.rs`, `proxy.rs`, `quota.rs`, `refresh.rs`, `login_watch.rs`, `scheduler.rs`, `recovery.rs`, `diagnostics.rs`, `store.rs`, `ops_store/privacy.rs` chỉ gọi qua `crate::platform::*`. Các module gắn trực tiếp vòng đời `AppHandle` của Tauri (`lib.rs` menu native & Dock Reopen, `tray.rs` tray popover & notification dispatch qua `tauri-plugin-notification` / `tauri-winrt-notification`) giữ shell wiring tại chỗ.

## 2. Cấu hình build & Tauri

- Cấu hình cơ sở tại [tauri.conf.json](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/tauri.conf.json) (giữ cho Windows) và override cho macOS tại [tauri.macos.conf.json](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/tauri.macos.conf.json):
  - `productName`: `AI Account Switcher`
  - `identifier`: `dev.hoangphan.ai-account-switcher`
  - `devUrl`: `http://127.0.0.1:5183` (tránh đụng cổng `5173` của Vite khác đang chạy trên Mac), đồng bộ whitelist dev origin trong [ops_ipc.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/ops_ipc.rs) (`5173 | 5183`).
  - Cửa sổ `main`: `decorations: true` (dùng titlebar và nút traffic lights native macOS); cửa sổ `tray`: `316×412`, `decorations: false`, `visible: false`.
  - Bundle targets: `app`, `dmg`, kiến trúc `aarch64-apple-darwin`, `minimumSystemVersion: "13.0"`, icon `icons/icon.icns`.
- Dependency theo hệ điều hành trong [Cargo.toml](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/Cargo.toml):
  - `[target.'cfg(windows)'.dependencies]`: `windows-sys`, `winreg`, `tauri-winrt-notification`.
  - `[target.'cfg(target_os = "macos")'.dependencies]`: `security-framework = "3"`, `tauri-plugin-autostart = "~2.5.1"`, `objc2 = "0.6"`, `objc2-app-kit = "0.3"`, `objc2-foundation = "0.3"`, `block2 = "0.6"`, `libc = "0.2"`.

## 3. Hợp đồng `PlatformCapabilities` & IPC bổ sung

`AppSnapshot` trả về trường `platformCapabilities` (tính động từ [platform/macos/mod.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/mod.rs) mà không cần migrate `state.json`):

```ts
interface PlatformCapabilities {
  os: "windows" | "macos";
  arch: "arm64" | "x64";
  supportsCodex: boolean;
  supportsAgyLogin: boolean;
  supportsAgySwitch: boolean; // false trên macOS
  supportsLaunchAtLogin: boolean;
  supportsNotifications: boolean;
  supportsCliUpdate: { codex: boolean; agy: boolean }; // codex=true chỉ khi nguồn cài là npm
  usesNativeWindowControls: boolean; // true trên macOS
}
```

- Bổ sung command `get_antigravity_login_status` trong [ops_ipc.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/ops_ipc.rs), [build.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/build.rs) và nhóm `ops-commands` tại [commands.toml](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/permissions/commands.toml) (chỉ cửa sổ `main`, chặn `tray` và origin ngoài).
- Các hành vi không hỗ trợ trên macOS (`swap_antigravity_account`, `start_antigravity_login` chế độ `reauth`, `update_cli_tool` với `antigravity` hoặc `codex` không cài qua `npm`) trả lỗi chuẩn `UNSUPPORTED_PLATFORM` trong backend kể cả khi UI đã ẩn nút thao tác.

## 4. Vòng đời desktop trên macOS

- **Startup & Tray:** `tauri_plugin_single_instance`, `tauri_plugin_autostart` (`MacosLauncher::LaunchAgent`, truyền `--minimized`), `platform::system::init_system_monitors()`, tray template icon monochrome [tray-icon-macos.png](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/icons/tray-icon-macos.png) và `Menu` macOS native (`Settings...` `Cmd+,`, `Close Window` `Cmd+W`, `Quit` `Cmd+Q`, cùng menu `Edit` chuẩn Copy/Paste).
- **Đóng/mở lại & Thoát sạch:** `Cmd+W` ẩn cửa sổ `main` giữ proxy và background workers chạy nền; click icon Dock kích hoạt `RunEvent::Reopen` mở lại cửa sổ chính; `Cmd+Q` hoặc Quit trên Dock chặn `RunEvent::ExitRequested { code: None }` để chạy `AppController::shutdown_gracefully()` (hủy login watchers, dừng proxy HTTP, chờ telemetry & flush `lastUsedAt`, dừng scheduler/recovery) trước khi gọi `app.exit(0)`.
