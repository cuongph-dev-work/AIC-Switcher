# Chính sách Bảo mật & Ranh giới Dữ liệu — AI Account Switcher (macOS `v0.15.0`)

## 1. Bí mật cục bộ & Graceful Degradation của Keychain

- **Proxy API Key (`aisw_...`):** Lưu duy nhất trong Apple Keychain (`service: dev.hoangphan.ai-account-switcher`, `account: proxy-api-key`), không bao giờ fallback xuống file plaintext trên đĩa.
- Khi Keychain bị khóa hoặc người dùng từ chối cấp quyền truy cập:
  - `load_snapshot` vẫn mở được ứng dụng bình thường, đặt trạng thái Local Proxy là `Errored` và gắn cảnh báo `MSG_MACOS_KEYCHAIN_ERR` (nhắc kiểm tra mở khóa Keychain).
  - `run_diagnostics` trên macOS báo step `models` ở trạng thái `Fail(Unauthorized)` khi phát hiện `ErrCredentialStore` thay vì che giấu lỗi sau trạng thái `Stopped`.
- Local HTTP Proxy luôn chỉ lắng nghe loopback IPv4 `127.0.0.1:{port}` (mặc định `8783`) và yêu cầu Bearer token hoặc header khớp secret trong RAM (zeroized khi `Drop`).

## 2. An toàn Filesystem, Symlink & cô lập Profile

- Toàn bộ thư mục gốc ứng dụng, `accounts/` và profile con ép quyền `0700`; các tệp JSON, SQLite (`ops.db`, `-wal`, `-shm`) và log dùng `0600`.
- Mọi thao tác đọc/ghi private file dùng `O_NOFOLLOW` để từ chối symlink tấn công hoặc thay thế ngoài ý muốn.
- Khi khởi tạo isolated Codex profile (`sessions`, `skills`, `rules`): `is_safe_codex_junction_source` kiểm tra đối chiếu đường dẫn chuẩn hóa (phân biệt hoa/thường trên Unix), chặn tạo symlink nếu nguồn là symlink, nằm trong `accounts/`, hoặc tạo vòng lặp cha/con với `prep_dir`.
- `safe_remove_dir_tree` chỉ unlink symlink đích (không đệ quy theo symlink) bằng descriptor-relative `openat`/`unlinkat`, bảo vệ dữ liệu thật trong `~/.codex`.

## 3. Bảo vệ tài khoản Machine Default (`~/.codex`)

- Tài khoản mặc định (`isDefault: true`) xem `~/.codex` là dữ liệu ngoài thuộc quyền sở hữu của người dùng:
  - Không bao giờ ghi đè `auth.json` hoặc `config.toml` trong `~/.codex`.
  - Bỏ qua bước tự refresh OAuth token đối với `isDefault: true`.
  - Xóa tài khoản mặc định trong AI Switcher chỉ gỡ bản ghi khỏi `state.json`, không xóa thư mục `~/.codex`.
  - Nếu `~/.codex/auth.json` không tồn tại (ví dụ Codex CLI trên macOS lưu phiên vào Apple Keychain riêng), `import_default_codex_account` trả lỗi rõ ràng hướng dẫn tạo hồ sơ mới riêng thay vì đọc Keychain của Codex.
- Khi `discover_codex_models_sync` chạy `codex app-server --listen stdio://`, luôn dùng `CODEX_HOME` tạm thời để không tạo/sửa file trong `~/.codex`.

## 4. Ranh giới Antigravity trên macOS & Fail-Closed Guards

- **Không đụng Keychain của Antigravity:** Phiên bản macOS `0.15.0` chạy manual-mode cho `agy`. Ứng dụng tuyệt đối không đọc, sao chép hay ghi đè mục Apple Keychain thuộc Google/Antigravity.
- **Fail-closed IPC:** Dù frontend ẩn các nút thao tác, backend vẫn chặn cứng với mã lỗi `UNSUPPORTED_PLATFORM`:
  - `swap_antigravity_account`
  - `start_antigravity_login` với `mode = "reauth"`
  - `update_cli_tool` với `toolId = "antigravity"` hoặc `toolId = "codex"` không thuộc nguồn `Npm`
  - `run_quota_tick` khi được gọi trực tiếp cho `Antigravity` trên macOS.
- `get_antigravity_login_status` được giới hạn trong permission `ops-commands` của cửa sổ `main` (chặn `tray` và origin ngoài qua `ops_ipc::authorize`).

## 5. Bảo vệ PII & Telemetry

- `email` chỉ dùng làm nhãn hiển thị trong `state.json` và `AppSnapshot`, bị redact thành `[REDACTED]` trong `Debug` impl và **không bao giờ** xuất hiện trong `ops.db`, `api_usage.json`, `auto-prime.log`, nội dung `prepare_assistance` (Ask AI), `export_usage`, hoặc native desktop notifications.

## 6. Ký mã & giới hạn Gatekeeper (`0.15.0`)

- Bản đóng gói ARM64 cá nhân sử dụng **local ad-hoc signing** (không cần Apple Developer ID hoặc notarization).
- Trên chính máy build cá nhân, ứng dụng chạy trực tiếp từ Finder. Nếu chép sang máy Mac khác, macOS Gatekeeper sẽ đánh dấu quarantine và yêu cầu xác nhận mở thủ công (hoặc gỡ attribute quarantine) vì chưa qua Apple notarization; sau mỗi lần rebuild, có thể cần cấp lại quyền truy cập Keychain nếu chữ ký ad-hoc thay đổi CDHash.
