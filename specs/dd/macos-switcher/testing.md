# Kế hoạch & Bộ kiểm thử — AI Account Switcher (macOS `v0.15.0`)

## 1. Quy tắc an toàn khi chạy test cục bộ

- **Không đụng dữ liệu thật:** Mọi test Rust dùng `Store::for_test(temp_dir)` (kích hoạt kho proxy key giả lập trong RAM thay cho Apple Keychain thật và cô lập hoàn toàn khỏi `~/Library/Application Support/` lẫn `~/.codex/`).
- **Không chạy live Antigravity CLI tests:** Các test liên quan đến tài khoản live luôn được tách riêng hoặc bỏ qua bằng `-- --skip agy --skip antigravity`; luồng Antigravity trên macOS được kiểm chứng bằng `tests/antigravity_manual_mock.rs` với shell script giả `agy` và backend mock.

## 2. Sáu lệnh kiểm tra tự động bắt buộc

| Phạm vi | Lệnh kiểm tra | Kỳ vọng |
|---|---|---|
| Frontend Build | `npm run build` | `tsc && vite build` thành công, 0 lỗi type |
| Frontend Unit Tests | `npm test` | Toàn bộ Vitest specs pass (Windows + macOS `PlatformCapabilities`) |
| Rust Compile | `cargo check --manifest-path src-tauri/Cargo.toml` | Biên dịch thành công không lỗi trên ARM64 |
| Rust Lint | `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings` | 0 cảnh báo trên mọi targets |
| Rust Core Tests | `cargo test --manifest-path src-tauri/Cargo.toml -- --skip agy --skip antigravity` | Toàn bộ unit & acceptance tests pass |
| Antigravity Mock Tests | `cargo test --manifest-path src-tauri/Cargo.toml --test antigravity_manual_mock` | Pass toàn bộ luồng manual status, login/cancel/timeout & `UNSUPPORTED_PLATFORM` |

## 3. Các nhóm test đã bao phủ trong codebase

- **Storage, Keychain & Bảo mật (`platform/macos/{vault,filesystem}.rs`, `ops_store/privacy.rs`, `app_state.rs`):**
  - Vòng đời Keychain trong test store, rollback khi ghi `state.json` lỗi (`ImmutableFileGuard` với `libc::chflags UF_IMMUTABLE`), và graceful degrade khi Keychain bị khóa (`cmd01_locked_keychain_degrades_gracefully_without_blocking_app`, không tạo key plaintext).
  - Atomic write chống mất dữ liệu, kiểm tra quyền `0700`/`0600` kể cả `ops.db` + WAL/SHM, từ chối symlink `O_NOFOLLOW`, `AuthFileLockGuard` giữ ổn định inode khi tranh chấp giữa hai tác vụ refresh, dọn orphan/profile có symlink trỏ ra ngoài (`safe_remove_dir_tree`), và bảo vệ `~/.codex` không bị ghi đè hay xóa nhầm.
- **Codex CLI & Proxy (`platform/macos/{cli,process}.rs`, `quota.rs`, `login_watch.rs`, `proxy.rs`):**
  - Tìm CLI ở Volta, Homebrew, `.local/bin`, npm, đường dẫn chứa khoảng trắng & Unicode, chuẩn bị `cli_auth_credentials_store = "file"`, test giả lập `app-server` trên Unix (`discover_codex_models_sync`) cô lập `CODEX_HOME` và xóa sạch khi `Drop`, kết thúc process group leo thang `SIGTERM → SIGKILL` + `wait`.
  - Failover proxy, streaming SSE, sticky session, Weekly Lock, token refresh & lock tài khoản.
- **macOS Desktop, LaunchAgent & Antigravity Manual (`tray.rs`, `app_state.rs`, `tests/antigravity_manual_mock.rs`, `src/screens/MacosCapabilities.test.tsx`):**
  - Tính vị trí popover Retina 2x và multi-monitor 1x/2x (`compute_popover_coords`), đồng bộ LaunchAgent `--minimized` qua `tauri-plugin-autostart` (`TauriAutostartBackend`) & rollback nếu ghi `state.json` lỗi, giao diện UI macOS capability-driven (ẩn nút Windows, manual mode `agy`, ẩn update không hợp lệ).

## 4. CI Matrix & Kiểm thử thủ công trên máy cá nhân

- Workflow [ci.yml](file:///Users/cuongph/Workspace/AIC-Switcher/.github/workflows/ci.yml) chạy trên `windows-latest` và `macos-14` để bảo đảm không regression bản Windows.
- **Checklist kiểm thử thủ công sau khi mở `AI Account Switcher.app` từ Finder:**
  1. Mở app từ Finder khi chưa chạy Terminal; kiểm tra phát hiện `codex` / `agy` từ Homebrew/Volta/local.
  2. Đăng nhập một managed Codex slot mới (`New isolated OAuth`), kiểm tra `quota`, bật Proxy `127.0.0.1:8783`, gửi request thử qua Synara / `curl` tới `/v1/models` và `/v1/chat/completions`, thoát mở lại kiểm tra khôi phục Keychain & tài khoản.
  3. Kiểm tra `Cmd+W` ẩn cửa sổ vẫn giữ menu bar & proxy chạy; click Dock icon mở lại cửa sổ; kiểm tra `Cmd+,` và `Cmd+Q`.
  4. Thử tab Antigravity: bấm **Refresh status** và **Sign in**, xác nhận hoạt động ở manual mode.
  5. Bật/tắt **Launch at Login** trong Settings và cho máy Sleep rồi Wake để quan sát Today cập nhật hồi phục lịch.
