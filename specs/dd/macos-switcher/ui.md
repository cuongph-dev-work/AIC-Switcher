# Đặc tả Giao diện & Điều chỉnh theo Nền tảng — AI Account Switcher (macOS `v0.15.0`)

Giao diện giữ nguyên design system **Anodized Titanium Light**, bố cục 2 vùng (`Left Navigation Rail 208px` + `Main Stage`) và chuyển hành vi theo `snapshot.platformCapabilities` trả về từ Rust.

## 1. Cửa sổ chính, Menu & Phím tắt (`AppShell` & Native Shell)

- **Native Window Controls:** Khi `usesNativeWindowControls === true`, `AppShell` ẩn bộ 4 nút titlebar của Windows (`win-hide-tray-btn`, `win-minimize-btn`, `win-maximize-btn`, `win-close-btn`) và giữ nguyên vùng kéo `data-tauri-drag-region` bên cạnh đèn traffic lights native của macOS.
- **Navigation Rail:**
  - Mục **Settings** hiển thị phụ đề `CLI & macOS` thay cho `CLI & Windows`.
  - Mục **Antigravity** hiển thị `Manual mode` (hoặc `Not found` nếu chưa phát hiện `agy`).
- **Phím tắt macOS chuẩn:**
  - `Cmd + ,`: mở cửa sổ chính và chuyển tới tab Settings (`app:settings` -> emit `navigate-tab`).
  - `Cmd + W`: ẩn cửa sổ chính, tiếp tục giữ proxy và worker nền hoạt động (`window:close`).
  - `Cmd + Q` / Quit ở menu bar hoặc Dock: gọi `shutdown_gracefully()` đóng proxy, scheduler và child process trước khi thoát.
  - Click icon ứng dụng trên Dock (`RunEvent::Reopen`): mở lại và focus cửa sổ chính khi đang ẩn.
  - Menu `Edit`: hỗ trợ chuẩn `Undo`, `Redo`, `Cut`, `Copy`, `Paste`, `Select All`.

## 2. Màn hình Antigravity — Manual Mode (`!supportsAgySwitch`)

- Hiển thị thẻ `agy-manual-mode-card` với thông tin CLI (`agy` path, version), trạng thái đăng nhập theo yêu cầu (`agy login --status`), nút **Sign in** (`agy-manual-signin-btn`) khởi chạy `agy login` cùng modal theo dõi/hủy `AgyLoginWatchModal`, nút **Refresh status** (`agy-manual-refresh-btn`) gọi `get_antigravity_login_status`, và hướng dẫn chuyển account thủ công (`agy logout` → `agy login`).
- Tự động gọi `get_antigravity_login_status` ngay sau khi modal **Sign in** kết thúc thành công.
- Ẩn toàn bộ danh sách `Saved accounts`, nút `Swap`, nút `Sign out & add`, nút `Re-auth`, `Refresh all` dùng cho quota pool Antigravity, và mọi mô tả liên quan Windows Credential Manager / DPAPI.

## 3. Menu Bar Icon & Popover (`TrayPopover`)

- Icon thanh menu dùng monochrome template image [tray-icon-macos.png](file:///Users/cuongph/Workspace/AIC-Switcher/src-tauri/icons/tray-icon-macos.png) (`.icon_as_template(true)`) tự thích nghi Light/Dark Mode của macOS.
- Tính toán vị trí popover qua `compute_popover_coords` dùng scale factor của màn hình đang chứa tray icon (không dùng `outer_size()` cũ), hỗ trợ màn hình đơn Retina 2x và cấu hình nhiều màn hình hỗn hợp 1x/2x không tràn mép.
- Khi `!supportsAgySwitch`: Popover vẫn hiển thị đầy đủ `Codex Pool` và các nút footer `Start/Stop`, `Refresh`, `Open`, `Quit`; **ẩn hoàn toàn** danh sách `Antigravity sessions` và nút swap một chạm.

## 4. Settings, Codex, Diagnostics & Today

- **Settings (`SettingsScreen`):**
  - Nhóm nền tảng đổi thành **macOS & storage** với tùy chọn **Launch at Login** (đăng ký LaunchAgent `--minimized`) và **Minimize to menu bar on close**.
  - Thêm hàng **Desktop notifications** cho phép người dùng chủ động cấp quyền notification macOS (`requestPermission()`), không hỏi popup khi vừa mở app.
  - Browse đường dẫn CLI bỏ bộ lọc đuôi `.exe/.cmd/.bat` khi `os === "macos"` để chọn được binary Unix không phần mở rộng trong `NSOpenPanel`.
  - Ẩn nút `Update` và badge nâng cấp khi `!supportsCliUpdate.{codex,agy}`, thay bằng hướng dẫn lệnh cập nhật tương ứng (`brew upgrade codex`, `volta install @openai/codex@latest`, hoặc bộ cài chính thức của `agy`). Nếu `codex` cài qua `npm` (`supportsCliUpdate.codex === true`), nút `Update` vẫn hiển thị bình thường.
- **Codex & Modals:** Hỗ trợ đường dẫn Unix (`~`, `/opt/homebrew/bin/codex`, ...); các hộp thoại dùng đúng thuật ngữ `symlinks` và `Apple Keychain` thay cho `junctions` và `DPAPI`.
- **Diagnostics & Today:** `DiagnosticsScreen` diễn giải lỗi `Unauthorized` theo ngữ cảnh Apple Keychain khóa/từ chối và `profile` `Invalid` theo kiểm tra symlink/quyền `0700`/`0600`. `TodayScreen` hiển thị trạng thái hồi phục (`Checking`, `Restored`, `Degraded`) sau chu kỳ sleep/wake của macOS.
