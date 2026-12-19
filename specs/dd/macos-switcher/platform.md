# Tích hợp Nền tảng macOS — AI Account Switcher (`v0.15.0`)

## 1. Thư mục dữ liệu Application Support

- Gốc dữ liệu: `~/Library/Application Support/dev.hoangphan.ai-account-switcher/` (xác định qua `BaseDirs::data_local_dir().join("dev.hoangphan.ai-account-switcher")` trong [platform/macos/mod.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/mod.rs)).
- Tệp lưu tại gốc: `state.json`, `ops.db` (+ `-wal`/`-shm`), `api_usage.json`, `auto-prime.log`.
- Hồ sơ Codex tách biệt: `accounts/codex/cdx_{id}/` gồm `auth.json`, `config.toml` riêng và thư mục `sessions`, `skills`, `rules` (tạo symlink tới `~/.codex/{sub}` nếu hợp lệ và an toàn; ngược lại tạo thư mục riêng `0700` trong profile).

## 2. Apple Keychain cho Proxy API Key

- [platform/macos/vault.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/vault.rs) dùng crate `security-framework` (`get_generic_password` / `set_generic_password` / `delete_generic_password`) với `service = "dev.hoangphan.ai-account-switcher"` và `account = "proxy-api-key"`.
- Hỗ trợ đầy đủ: khởi tạo khóa mới (`aisw_...`), đọc khóa, xoay khóa (rotate) và rollback về byte trước đó nếu ghi `state.json` thất bại.
- Khi `Store::for_test(...)` chạy kiểm thử tự động (`store.is_test() == true`), vault dùng kho giả lập trong RAM để không đụng Keychain thật của hệ thống.

## 3. Filesystem POSIX, khóa tệp và symlink

- [platform/macos/filesystem.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/filesystem.rs):
  - Thư mục riêng tư luôn ép quyền `0700`; tệp cấu hình, `auth.json`, `state.json`, `ops.db`, sidecar WAL/SHM và log dùng `0600`.
  - Đọc và ghi tệp dùng `O_NOFOLLOW | O_CLOEXEC`. Ghi tệp tạo tệp tạm trong cùng thư mục (`mode 0o600`), `flush()`, `sync_all()`, `fs::rename()` và sync thư mục cha.
  - Quét thống kê (`scan_dir_stats_no_follow`) và dọn thư mục (`safe_remove_dir_tree`) mở bằng directory handle (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`), duyệt bằng `fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `unlinkat` nhằm bảo đảm không bao giờ đi xuyên qua symlink ra ngoài thư mục profile.
  - Khóa tệp `AuthFileLockGuard` mở `auth.json.lock` với `File::try_lock()` (retry backoff theo giới hạn thời gian) và không `unlink` tệp lock khi `Drop` nhằm giữ ổn định inode giữa các tiến trình cạnh tranh.
  - Kiểm tra trùng thư mục `paths_refer_to_same_dir` đối chiếu `(dev, ino)` hoặc canonical path không ép lowercase (tôn trọng filesystem phân biệt chữ hoa/thường trên Unix).

## 4. Phát hiện CLI, Codex Native & Quản lý Process

- **Tìm `codex` / `agy` ([platform/macos/cli.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/cli.rs)):**
  - Thứ tự: đường dẫn thủ công đã cấu hình (validate đường dẫn tuyệt đối Unix, không ký tự điều khiển, tồn tại và có quyền thực thi `+x`) → `PATH` hiện hành → các vị trí cài phổ biến (`~/.volta/bin`, `~/.local/bin`, `/opt/homebrew/bin`, `/usr/local/bin`, `~/.npm-global/bin`).
  - Môi trường GUI từ Finder: `build_enriched_child_path` ghép thư mục chứa binary (và thư mục target sau khi resolve symlink, giúp tìm đúng `node` runtime cho CLI Node.js/Volta/npm) cùng các thư mục Homebrew/Volta/local tiêu chuẩn mà **không chạy shell rc** (`.zshrc`/`.bash_profile`).
- **Profile Codex & Login:**
  - Khi chuẩn bị profile mới (`prepare_isolated_codex_config`), ứng dụng lọc các dòng `cli_auth_credentials_store` cũ từ `config.toml` nguồn (nếu có) và ghi `cli_auth_credentials_store = "file"`, ép quyền `0600`.
  - Hỗ trợ `codex app-server --listen stdio://` qua capability probe cached theo canonical path (`app-server --help`), fallback `--stdio` với CLI cũ. `discover_codex_models_sync` luôn dùng `CODEX_HOME` tạm thời (`aisw-codex-disc-*`) được xóa ngay trên `Drop`, tránh tạo file SQLite hoặc động chạm `~/.codex`.
  - Nếu `codex login` thoát sớm vì chính sách không cho phép lưu credential file, bộ thu `stderr_tail` trong [platform/macos/process.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/process.rs) trả thông báo tương thích và không tự ý đổi cấu hình/chính sách hệ thống.
- **Process group:** Mỗi CLI con chạy trong process group riêng (`.process_group(0)`). Khi hủy hoặc timeout, gửi `SIGTERM` tới `-pgid`, đợi tối đa 3 giây rồi gửi `SIGKILL` và gọi `wait()` thu hồi process con.
- **Cập nhật CLI (`detect_codex_install_source`):** Nhận diện theo thứ tự ưu tiên: `Volta` (`/.volta/`), `Npm` (`node_modules/@openai/codex` kèm `npm` hợp lệ — kiểm tra trước `/opt/homebrew/` để `npm -g @openai/codex` cài dưới Node Homebrew trên Apple Silicon không bị nhận nhầm thành Homebrew), `Homebrew` (`/opt/homebrew/Cellar/...`, `/opt/homebrew/Caskroom/...`, `/opt/homebrew/...` ngoài `node_modules/`, `/usr/local/Cellar/...`), hoặc `Unknown`. Chỉ `Npm` bật nút Update tự động; nguồn khác hiển thị hướng dẫn dòng lệnh thủ công.

## 5. Sleep/Wake Recovery, Network Monitor, Notification & LaunchAgent

- [platform/macos/system.rs](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/src/platform/macos/system.rs):
  - Theo dõi `NSWorkspaceWillSleepNotification` và `NSWorkspaceDidWakeNotification` qua `objc2-app-kit` + `NSOperationQueue` mặc định của OS, đặt cờ `IS_SLEEPING` và đánh thức `wait_for_system_event()`.
  - Theo dõi kết nối mạng trực tiếp qua Apple `Network.framework` (`nw_path_monitor_create`, `nw_path_get_status`) trên serial dispatch queue riêng.
  - Đo `uptime_ms` bằng `CLOCK_MONOTONIC` (vẫn chạy khi sleep) và `active_ms` bằng `CLOCK_UPTIME_RAW` (dừng khi sleep) để `recovery.rs` và `scheduler.rs` phát hiện chính xác khoảng thời gian máy sleep/ngắt mạng và hồi phục lịch bỏ lỡ mà không đánh thức máy hay chạy trùng.
- **Autostart & Notification:** Dùng `tauri-plugin-autostart` (`MacosLauncher::LaunchAgent`, tham số `--minimized`) và `tauri-plugin-notification` (chỉ gửi toast nền khi `permission_state() == Granted`).

## 6. Antigravity Manual Mode trên macOS

- Chỉ hỗ trợ phát hiện binary `agy`, đọc phiên bản `--version`, chạy `agy login --status` khi người dùng bấm kiểm tra (hoặc sau khi đăng nhập xong), và khởi chạy `agy login` theo dõi tiến trình/hủy/timeout ở chế độ manual. Không auto-capture, không lưu danh sách `antigravityAccounts` từ Keychain và không chạy `logout`/`usage --json` tự động.
