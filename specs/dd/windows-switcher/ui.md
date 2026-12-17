# Đặc tả Giao diện Người dùng — AI Switcher (Windows Streamlined Fork)

Tài liệu đặc tả 7 màn hình và panel của ứng dụng desktop **AI Switcher (Windows)**, kế thừa thiết kế trên trang Canvas `v2 · Titanium Light` và bổ sung Switcher Ops. Toàn bộ chỉ số quota trên giao diện áp dụng thống nhất quy ước **% quota còn lại (`remainingPct`, từ `0%` đến `100%`)** như đồng hồ pin/nhiên liệu.

| Trường | Giá trị |
|---|---|
| Bộ màn hình | `UI-WIN-01` (`Codex Proxy & Pool`), `UI-WIN-02` (`Antigravity Saved Sessions`), `UI-WIN-03` (`Settings — CLI & Windows`), `UI-WIN-04` (`Windows System Tray Popover`), `UI-WIN-05` (`Today`), `UI-WIN-06` (`Diagnostics`), `UI-WIN-07` (`Usage`) |
| Nền tảng / Kích thước | Windows Desktop (Tauri WebView2) · Cửa sổ chính không viền `900×620` (`minWidth: 820`, `minHeight: 560`) · Tray Popover `316×412`. UI-WIN-05..07 thu về một cột khi vùng nội dung còn `375px`; không đổi giới hạn cửa sổ desktop. |
| Quyền truy cập | `Local Desktop User` (ứng dụng cục bộ 1 người dùng trên phiên Windows hiện hành; không có đa tenant hay phân quyền RBAC từ xa) |
| IPC / API liên quan | Tauri IPC `CMD-01`..`CMD-36` và Local HTTP Proxy `API-PROXY-01`..`API-PROXY-07` |

---

## 0. Quy ước Thiết kế, Bố cục Dùng Chung & Bảng Ánh Xạ Dữ Liệu

### 0.1. Design Tokens (**Anodized Titanium Light**) & Thang Màu Quota Liên Tục

| Nhóm Token | Tên Token | Giá trị Hex / Font | Vai trò hiển thị |
|---|---|---|---|
| Bề mặt | `surface.chrome` | `#ECEEF1` | Titlebar (`36px`) và Left Navigation Rail (`208px`) |
| Bề mặt | `surface.stage` | `#F6F7F9` | Nền vùng làm việc chính bên phải |
| Bề mặt | `surface.elevated` | `#FFFFFF` | Card, item đang chọn, Proxy Deck, hàng Serving, nút nổi |
| Bề mặt | `surface.well` | `#EAECEF` | Patchbay endpoint/API key, rãnh track thanh progress, ô input port |
| Viền | `border.subtle` | `#DCE1E8` | Viền card, track thanh progress, control |
| Viền | `border.divider` | `#E2E6EC` | Đường phân tách ngang giữa titlebar, bảng queue, các hàng settings |
| Viền | `border.control` | `#CFD5DE` | Viền nút secondary, ô nhập liệu, khung ngoài tray popover |
| Viền | `border.frame` | `#D1D6DE` | Viền ngoài cửa sổ ứng dụng |
| Chữ | `ink.primary` | `#121519` | Tiêu đề, tên tài khoản, số % chính |
| Chữ | `ink.secondary` | `#2A303A` / `#4E5763` | Nhãn phụ, mô tả dòng, nhãn cột bảng, đường dẫn CLI |
| Chữ | `ink.muted` | `#5B6472` | Chú thích nhỏ, dấu thời gian tương đối, icon phụ |
| Accent | `accent.pine` | `#0F6B54` | CTA chính (`+ Add account`, chữ `#FFFFFF`, viền `#0B5441`), trạng thái Active, toggle ON |
| Accent | `accent.pineLive` | `#148568` | Chấm trạng thái chạy live, thanh quota `5-hour` vùng an toàn |
| Accent | `accent.pineTint` | `#E6F2EE` | Nền pill Active, nền icon app, dòng active trong Tray (viền `#B2D9CC` / `#97CEBD`) |
| Cảnh báo | `semantic.amberText` / `Fill` | `#B45309` / `#C2610C` | Khóa tuần (`Weekly lock ≤ threshold`), cảnh báo quota thấp |
| Nguy hiểm | `semantic.criticalText` / `Fill` | `#C53030` / `#DC2626` | `Needs login`, Cooling down, quota vùng nguy hiểm |
| Bị khóa | `semantic.lockedFill` | `#9AA3B0` | Thanh `5-hour` của slot đang bị `Weekly lock` |
| Tiêu chuẩn | `semantic.slateFill` | `#4E5763` | Thanh `Weekly left` khi trên ngưỡng cảnh báo |
| Font | `font.sans` | `'Geist', sans-serif` | Toàn bộ văn bản giao diện |
| Font | `font.mono` | `'Geist Mono', monospace` | Số `%`, đếm ngược, email phụ từng tài khoản Codex, `Order`, `127.0.0.1:8783`, API key, đường dẫn Windows (`tabular-nums`) |

**Thang màu & Định dạng số Quota (đánh giá trên giá trị thực `remainingPct` thô, không có khe hở):**
- UI làm tròn hiển thị (`Math.round(remainingPct)%`), thêm tiền tố `~` (ví dụ `~36%`) nếu `quota.error != null` đang dùng cache còn hạn, và gắn tooltip khi hover hiện số chính xác 1 chữ số thập phân cùng thời điểm reset cụ thể:
  1. **Codex `5-hour left`:** `weeklyLock?.locked == true` → `#9AA3B0`; else `remainingPct == null` → rãnh `#EAECEF`, nhãn `—` (`#5B6472`); else `remainingPct <= failoverRemainingPct` → `#DC2626` (chữ `#C53030`); else `remainingPct <= 20.0` → `#C2610C` (chữ `#B45309`); else → `#148568` (chữ `#121519`).
  2. **Codex `Weekly left`:** `remainingPct == null` → rãnh `#EAECEF`, nhãn `—` (`#5B6472`); else với `weeklyWarningCutoff = weeklyLock?.enabled ? max(weeklyLock.remainingThreshold, 20.0) : 20.0`, nếu `remainingPct <= weeklyWarningCutoff` → `#C2610C` (chữ `#B45309`); else → `#4E5763` (chữ `#121519`).
  3. **Antigravity `5-hour left` (Gemini / Claude & GPT):** `remainingPct == null` → rãnh `#EAECEF`, nhãn `—` (`#5B6472`); else `remainingPct <= 5.0` → `#DC2626` (chữ `#C53030`); else `remainingPct <= 20.0` → `#C2610C` (chữ `#B45309`); else → `#148568` (chữ `#121519`).
  4. **Antigravity `Weekly left`:** `remainingPct == null` → rãnh `#EAECEF`, nhãn `—` (`#5B6472`); else `remainingPct <= 20.0` → `#C2610C` (chữ `#B45309`); else → `#4E5763` (chữ `#2A303A`).

### 0.2. Khung Cửa Sổ Chung (Shared Window Shell — áp dụng cho `UI-WIN-01`..`03`)

1. **Custom Titlebar (`36px`):** Logo + `AI Switcher` (`194px`); bên phải có 4 nút Win32 (`CMD-26`): `win-hide-tray-btn` (`hide_to_tray`, thu thẳng xuống System Tray), `win-minimize-btn`, `win-maximize-btn`, `win-close-btn`.
2. **Left Navigation Rail (`208px`, `#ECEEF1`):**
   - `Codex` (`nav-codex-btn`): phụ đề động `{enabledPoolCount} of {totalCodexCount} in pool`, chấm xanh `#148568` khi `proxyStatus.state == "running"`.
   - `Antigravity` (`nav-agy-btn`): phụ đề lấy tên tài khoản đang active (`activeAccount.email.split("@")[0]` nếu chưa đặt alias khác email, hoặc `activeAccount.name`; `Not signed in` khi `activeAntigravityAccountId == null`).
   - **Proxy Dock (`nav-proxy-dock`):** hiển thị `Proxy running` / `Proxy stopped` / `Proxy errored`, `127.0.0.1:{proxyConfig.port}`, và dòng phụ `Serving {proxyStatus.servingAccountName}` (hoặc `No eligible slot` / tóm tắt lỗi).
   - `Settings` (`nav-settings-btn`): mở `UI-WIN-03`; hiển thị chấm cam `nav-settings-update-dot` (`#C2610C`) khi `toolSetups.codex.updateAvailable || toolSetups.antigravity.updateAvailable`.
3. **Global Alert / Toast Slot (`global-alert-banner`, nút đóng `global-alert-close-btn`):** gắn `role="alert"`, tự ẩn sau `4s` với toast thông thường; giữ nguyên banner lỗi/cảnh báo khởi động (`warnings` từ `CMD-01`) tới khi người dùng đóng.

### 0.3. Bảng Ánh Xạ Dữ Liệu Dùng Chung (từ `AppSnapshot`)

| Màn hình | Trường trong `AppSnapshot` | Cách hiển thị |
|---|---|---|
| `UI-WIN-01` | `codexAccounts[]`, `proxyConfig`, `proxyStatus` | Sắp tăng dần theo `order` (`1..N`) trong bảng queue **5 cột** theo phương án chốt `01B` (`Order`, `Account`, `Quota · 5h / 7d`, `Pool`, `Actions`, tham chiếu `v2-01b-codex-bars`). Ô `Account` hiển thị tối đa 3 dòng: tên + pill gói/Default, dòng email monospace (`email`, ẩn khi `null`), và dòng trạng thái/nút hành động. Ô `Quota · 5h / 7d` xếp chồng 2 thanh `6px` (`5h` bên trên đọc `quota.fiveHour`, kèm vạch mốc dọc đặt tại `left: {proxyConfig.failoverRemainingPct}%` khi `> 0`; `7d` bên dưới đọc `quota.weekly`, không gắn vạch mốc). Giá trị thiếu hiển thị `—`, thêm `~` nếu `quota.error != null`. |
| `UI-WIN-02` | `antigravityAccounts[]`, `activeAntigravityAccountId` | Active Card lấy tài khoản khớp `activeAntigravityAccountId`. Hai cột lấy `group == "gemini"` và `group == "claude_gpt"` từ `quota.antigravityBuckets[]` (`—` nếu thiếu). `Saved accounts` sắp theo `lastUsedAt` giảm dần; các tài khoản có `lastUsedAt == null` xếp ở cuối theo thứ tự `email` tăng dần. |
| `UI-WIN-03` | `toolSetups`, `proxyConfig`, `settings`, `orphanSummary` | CLI paths đọc `toolSetups.{codex, antigravity}`. Local proxy đọc `proxyConfig.port`, `proxyConfig.maxBodyBytes` (hiển thị/sửa theo MB), `settings.{autoStartProxy, autoRefreshCodexOauth}`. Windows & storage đọc `settings.{launchOnStartup, minimizeToTrayOnClose}` và `orphanSummary.{count, totalSizeLabel}`. |
| `UI-WIN-04` | `codexAccounts[]`, `antigravityAccounts[]`, `proxyConfig`, `proxyStatus` | Codex lấy tối đa `5` slot đầu theo `order`; Antigravity lấy tối đa `5` tài khoản gần nhất theo thứ tự `Saved accounts`. Giá trị `%` hiển thị `quota.fiveHour.remainingPct` (thêm `~` nếu `quota.error != null`). |

---

## 1. `UI-WIN-01` — Codex Proxy & Pool

| Trường | Giá trị |
|---|---|
| Mã màn hình | `UI-WIN-01` |
| Root `data-testid` | `codex-screen-root` |
| Trạng thái màn hình | Đang load (`Skeleton`), Rỗng (`0 tài khoản`, hiện thẻ hướng dẫn có 2 nút `codex-empty-import-btn` & `codex-empty-login-btn`), Bình thường (queue `1..N`), Lỗi cục bộ (`Proxy errored` hoặc lỗi đọc quota) |

### 1.1. Bố cục & Quy tắc 8 Mức Trạng thái Hàng
- **Page Header:** Tiêu đề `Codex proxy`, phụ đề **`Fill-first queue · OAuth auto-refresh ON`** hoặc **`Fill-first queue · OAuth auto-refresh OFF`** theo `settings.autoRefreshCodexOauth`, nút `Refresh all` (`codex-refresh-btn`) và `+ Add account` (`codex-add-account-btn`).
- **Proxy Control Deck:**
  - Chấm trạng thái + nhãn `Proxy running` / `Proxy stopped` / `Proxy errored` + `Serving {servingAccountName}` (hoặc `No eligible slot`). Bên phải: `Failover at` (`10%`, `5%`, `0%`) và `Stop` / `Start`.
  - **Patchbay Strip (`#EAECEF`):** `Endpoint http://127.0.0.1:{port}/v1` + `codex-copy-endpoint-btn`; `API key aisw_••••{keyLast4}` + `codex-copy-key-btn` + `codex-rotate-key-btn`.
- **Fill-First Queue Table (Phương án `01B` — 5 cột `Order`, `Account`, `Quota · 5h / 7d`, `Pool`, `Actions`):**
  - Cột `Account` giữ 3 lớp thông tin rõ ràng: (1) tên slot + badge `plan` / `Default`, (2) `account.email` chữ `Geist Mono` (`codex-row-{id}-email`, cắt gọn 1 dòng + `title={account.email}`, ẩn hoàn toàn khi `email == null`), (3) dòng trạng thái chính 8 mức và nút hành động (`Re-login` / `Prime now`).
  - Cột `Quota · 5h / 7d` (`codex-row-{id}-quota`) xếp chồng 2 thanh ngang `6px` gọn trên cùng hàng (`codex-row-{id}-quota-5h` và `codex-row-{id}-quota-7d`): mỗi thanh gồm nhãn cửa sổ (`5h` / `7d`), rãnh thanh tiến độ `#EAECEF` (gắn vạch mốc failover `codex-row-{id}-failover-marker` tại `left: {failoverRemainingPct}%` chỉ trên thanh `5h` khi `failoverRemainingPct > 0`), `%` làm tròn (`~` khi `quota.error != null`), và đếm ngược gọn (`Xd Yh`, `Xh Ym`, `Xm`, `Soon`, `Idle` khi `5h` đạt `100%` chưa neo `resetAt`, hoặc `—`). Áp dụng nguyên vẹn bảng màu ngữ nghĩa Mục 0.1 và tooltip `title` chi tiết (`formatQuotaTooltip`).
  - Mỗi dòng đánh giá **đúng 1 trạng thái chính** theo thứ tự ưu tiên từ cao xuống thấp:
    1. `state == "needs-login"` → `Needs login` (`#C53030`) + nút `Re-login` (`codex-row-{id}-relogin-btn`); switch Pool tắt (`disabled`).
    2. `weeklyLock?.enabled && weeklyLock.locked` → `Weekly lock ≤ {remainingThreshold}%` (`#B45309`); switch Pool tắt (`disabled`).
    3. `runtimeState == "coolingDown"` → `Cooling {remainingSeconds}s` (`#B45309`).
    4. `runtimeState == "errored"` → `Temporary error` (`#C53030`).
    5. `state == "exhausted"` hoặc `(fiveHour.remainingPct != null && fiveHour.remainingPct <= failoverRemainingPct)` → `Below threshold` / `Exhausted` (`#C53030`).
    6. `id == proxyStatus.servingAccountId && proxyStatus.state == "running"` → viền `#97CEBD`, nền `#FFFFFF`, ô `Order` nền `#E6F2EE`, nhãn `✓ Serving live traffic` (`#0F6B54`).
    7. `!poolEnabled` → `Paused from pool` (`#5B6472`).
    8. Còn lại (`poolEnabled == true` và sẵn sàng dự phòng): nếu `fiveHour.remainingPct == 100.0 || (quota?.resetCreditsAvailable ?? 0) > 0` → `Standby` (kèm badge `{resetCreditsAvailable} resets left` nếu `> 0`); ngược lại → `Ready`.
  - Nút `Prime now` (`codex-row-{id}-prime-btn`) hiển thị độc lập theo quy tắc: `quota?.primeAvailable == true && state != "needs-login" && !weeklyLock?.locked && id != proxyStatus.servingAccountId`.
  - Hàng cuối không có `border-bottom`.

### 1.2. Logic Giao diện (`UI-WIN-01`)

#### I. Danh mục thành phần (Items)

| STT | Tên logic | Loại | `data-testid` | Lệnh / Trường | Quy tắc / Ghi chú |
|---|---|---|---|---|---|
| 1 | Nút Empty State | Buttons | `codex-empty-import-btn`, `codex-empty-login-btn` | — | Mở `codex-add-modal` chọn sẵn mode `import_default` (tên mặc định `"Machine Default"`) hoặc `new_profile` (`"Codex Account 1"`) |
| 2 | Nút Refresh / Add | Icon / Primary Button | `codex-refresh-btn`, `codex-add-account-btn` | `CMD-03` (`toolId: "codex", force: true`), — | `codex-add-account-btn` mở `codex-add-modal` |
| 3 | Segmented Failover & Start/Stop | Buttons | `codex-failover-{10\|5\|0}-btn`, `codex-proxy-toggle-btn` | `CMD-16`, `CMD-14` / `CMD-15` | Cập nhật vạch mốc ngay |
| 4 | Nút Patchbay (Endpoint / Copy / Rotate) | Icon Buttons | `codex-copy-endpoint-btn`, `codex-copy-key-btn`, `codex-rotate-key-btn` | `CMD-17`, `CMD-18` | Gắn đủ `aria-label`; `Rotate` mở `codex-rotate-key-modal` |
| 5 | Thao tác Dòng Queue & Hiển thị 01B | Controls | `codex-row-{id}-reorder`, `codex-row-{id}-email`, `codex-row-{id}-quota`, `codex-row-{id}-quota-5h`, `codex-row-{id}-quota-7d`, `codex-row-{id}-failover-marker`, `codex-row-{id}-relogin-btn`, `codex-row-{id}-prime-btn`, `codex-row-{id}-pool-toggle`, `codex-row-{id}-menu-btn` | `CMD-08`, `AppSnapshot`, `CMD-06`, `CMD-11`, `CMD-09`, `CMD-10`/`12`/`04`/`13` | `email` ẩn khi `null`; vạch mốc failover chỉ hiện trên thanh `5h` khi `failoverRemainingPct > 0`; menu gồm `codex-row-menu-{lock\|rename\|refresh\|delete}` |
| 6 | Modal Add Codex | Dialog | `codex-add-modal`, `codex-add-mode-import`, `codex-add-mode-oauth`, `codex-add-name-input`, `codex-add-submit-btn`, `codex-add-cancel-btn` | `CMD-05`, `CMD-06` | Chọn Import `~/.codex` hoặc tạo mới profile cô lập |
| 7 | Modal chờ Codex OAuth | Dialog | `codex-login-watch-modal`, `codex-login-cancel-btn`, `codex-login-retry-btn`, `codex-login-close-btn` | `CMD-06`, `CMD-07` | Khi `pending` hiện `-cancel-btn`; khi `codex-login-done` trả `error` hiện `role="alert"` cùng `-retry-btn` và `-close-btn` |
| 8 | Modal Weekly Lock / Rename / Delete / Rotate | Dialogs | `codex-weekly-lock-modal`, `codex-weekly-lock-toggle`, `codex-weekly-lock-threshold-input`, `codex-weekly-lock-save-btn`, `codex-weekly-lock-cancel-btn`, `codex-rename-modal`, `codex-rename-input`, `codex-rename-save-btn`, `codex-rename-cancel-btn`, `codex-delete-modal`, `codex-delete-files-checkbox`, `codex-delete-confirm-btn`, `codex-delete-cancel-btn`, `codex-rotate-key-modal`, `codex-rotate-key-confirm-btn`, `codex-rotate-key-cancel-btn` | `CMD-10`, `CMD-12`, `CMD-13`, `CMD-18` | Checkbox xóa file mặc định `true` cho `!isDefault` và bị ẩn/tắt cho `isDefault == true` |

#### II. Kiểm tra hợp lệ (`UI-WIN-01`)

| STT | Trường | Quy tắc | Mã lỗi | Thông báo hiển thị |
|---|---|---|---|---|
| 1 | `name` (Add / Rename) | `required`, trimmed `1..64` ký tự, không chứa ký tự điều khiển (`\r`/`\n`/`\0`) | `MSG01` | Tên tài khoản phải từ 1 đến 64 ký tự và không được để trống. |
| 2 | `weeklyLock.remainingThreshold` | Số nguyên `1..99` | `MSG02` | Ngưỡng khóa tuần phải nằm trong khoảng 1% đến 99% quota còn lại. |
| 3 | `failoverRemainingPct` | Thuộc tập `{10, 5, 0}` | `MSG03` | Ngưỡng failover chỉ hỗ trợ 10%, 5% hoặc 0% quota còn lại. |
| 4 | Bật Pool khi đang khóa tuần / `needs-login` | Chặn trước khi gọi `CMD-09` | `MSG04` | Cần tắt Weekly Lock hoặc đăng nhập lại tài khoản trước khi đưa vào pool. |

#### III. Hành vi sự kiện (`UI-WIN-01`)

| STT | Sự kiện | Điều kiện | Xử lý |
|---|---|---|---|
| 1 | Bấm `Failover at` / `Start` / `Stop` | Cổng hợp lệ | Gọi `CMD-16` / `CMD-14` / `CMD-15`; lỗi `ERR_CONFLICT` → `MSG07` |
| 2 | Copy Endpoint / Copy Key / Rotate Key | Có `proxyConfig` | `Copy Endpoint` → `MSG05`; `Copy Key` (`CMD-17`) ghi clipboard + toast `MSG06`; `Rotate` mở modal gọi `CMD-18` → toast `MSG23` |
| 3 | Kéo / Đổi `Order` (`CMD-08`) hoặc Toggle `Pool` (`CMD-09`) | Queue hợp lệ | Optimistic update rồi gọi `CMD-08`/`CMD-09`; lỗi thì rollback và báo `role="alert"` |
| 4 | Lưu `Weekly Lock` (`CMD-10`), `Rename` (`CMD-12`), `Delete` (`CMD-13`) | Input hợp lệ | Gọi IPC tương ứng; `Delete` gửi `deleteProfileData: false` nếu là `isDefault`, ngược lại theo checkbox; đóng modal và đồng bộ `AppSnapshot` |
| 5 | Bấm `Import ~/.codex` (`CMD-05`) | `name` hợp lệ | Thành công đóng modal; `ERR_NOT_FOUND` → `MSG24`; `ERR_CONFLICT` → `MSG25` |
| 6 | Bấm `New OAuth` hoặc `Re-login` (`CMD-06`) | Form hợp lệ | Gọi đồng bộ `CMD-06`: nếu từ chối đồng bộ (`ERR_CLI_MISSING` → `MSG11`, `ERR_CONFLICT` → `MSG21`, `ERR_VALIDATION` → `MSG01`) thì hiện ngay `role="alert"` và **không** mở modal chờ. Khi nhận `LoginStartedResponse { pendingId }`, mở `codex-login-watch-modal`. Khi nhận event `codex-login-done`: `success` / `cancelled` → đóng modal; `error` → giữ modal hiển thị `event.message` (fallback `MSG19`) cùng nút Retry (`CMD-06`) và nút `Close`. |
| 7 | Bấm `Refresh all` (`CMD-03`) / `Refresh quota` dòng (`CMD-04`) | Không kẹt `manualRefreshInFlight` | Cả hai trả `ERR_CONFLICT` → `MSG27`. Với **`CMD-03`**: trả `AppSnapshot` chứa `quota.error` từng tài khoản để UI hiện prefix `~` + tooltip chi tiết (chỉ hiện alert cấp đỉnh khi có lỗi đồng bộ `MSG27`/`MSG11`). Với **`CMD-04`**: nếu chuyển `needs-login` / mất phiên, trả `Ok(AppSnapshot)` để cập nhật badge `Needs login`; nếu lỗi tạm thời `ERR_UPSTREAM` / `ERR_RATE_LIMITED` → hiện toast `MSG19` đồng thời nhận `snapshot-changed` giữ cache còn hạn + dấu `~`. |
| 8 | Bấm `Prime now` (`CMD-11`) & nhận `prime-now-done` | Không bận Prime khác (`MSG26`) | Khóa nút `Priming...` và gọi `CMD-11`; nếu **`CMD-11` từ chối đồng bộ** (`ERR_CONFLICT` → `MSG26`, `ERR_INVALID_STATE` → `MSG09`, `ERR_NOT_FOUND` → `MSG20`) thì **mở khóa ngay nút `Prime now`** và hiện toast lỗi. Khi nhận `prime-now-done`: mở khóa nút; `success` → `MSG08`; `info` → toast `event.message`; `error` → `MSG09`. |
| 9 | Nhận event `auto-switched` (`FailoverEvent`) hoặc `snapshot-changed` | App đang mở | Cập nhật `AppSnapshot`; khi nhận `auto-switched`, luôn hiện toast chuyển slot dạng **`{fromAccountName} → {toAccountName ?? "No eligible slot"} ({reason})`**. |

#### IV. Điều hướng bàn phím & A11y (`UI-WIN-01`)
- Focus khởi tạo vào mục Sidebar đang chọn hoặc `codex-refresh-btn`; `Tab` đi qua Titlebar → Left Rail → Header actions → Failover/Start-Stop → Patchbay → từng hàng Queue; `codex-row-{id}-reorder` hỗ trợ cả kéo thả chuột lẫn bàn phím (`Alt+ArrowUp` / `Alt+ArrowDown` hoặc nút tăng/giảm thứ tự gắn `aria-label` gọi `CMD-08`); `Esc` đóng row dropdown trả focus về `codex-row-{id}-menu-btn`.
- Mọi modal có `aria-modal="true"`, `focus trap`, và `Esc` (với `codex-login-watch-modal`: gọi `CMD-07` nếu đang `pending`, hoặc đóng modal nếu đã ở trạng thái `error`), trả focus về nút kích hoạt. Thông báo lỗi gắn `role="alert"`; không tràn ngang tại `minWidth: 820px`.

---

## 2. `UI-WIN-02` — Antigravity Saved Sessions

| Trường | Giá trị |
|---|---|
| Mã màn hình | `UI-WIN-02` |
| Root `data-testid` | `agy-screen-root` |
| Trạng thái màn hình | Đang load, Chưa đăng nhập `agy CLI` (`activeAntigravityAccountId == null`), Bình thường (`Active CLI card` + `Saved accounts`), Lỗi (`MSG11` / `MSG17`) |

### 2.1. Bố cục & Quy tắc Hiển thị
- **Page Header:** `Antigravity` / `Saved sessions in Windows Credential Manager`, nút `Refresh all` (`agy-refresh-btn`) và `+ Add account` (`agy-add-account-btn`).
- **Active CLI Card (`#FFFFFF`):** *(Các chuỗi tên/model trong mẫu thiết kế Figma chỉ là ví dụ minh họa đọc động từ `AppSnapshot` và `AntigravityBucketGroup.subtitle`.)*
  - Khi `activeAntigravityAccountId != null`: Avatar `initials`, tiêu đề chính (`name` + email phụ nếu `name != email`, else `email`), nhãn `✓ Active in agy CLI`, nút `Sign out & add` (`agy-signout-add-btn`), hai cột quota `Gemini models` (`group == "gemini"`) & `Claude & GPT` (`group == "claude_gpt"`), footer strip nhắc **Synara Handoff**.
  - Khi `activeAntigravityAccountId == null`: Thẻ `Active CLI Card` hiển thị trạng thái trống `No active session in agy CLI` kèm giải thích ngắn và nút CTA `Sign in to agy CLI` (`agy-empty-login-btn`, gọi `CMD-20 mode="add_new"`).
- **Saved accounts (`Saved accounts {count}`):** Sắp theo `lastUsedAt` giảm dần (`null` ở cuối). Khi `antigravityAccounts.length == 0`, vùng này hiển thị trạng thái rỗng `No saved Antigravity sessions yet`. Mỗi hàng có Avatar, tên/email, 1 dòng tóm tắt `Gemini {g}% left · Claude & GPT {c}% left` (`—` nếu `null`, cam `#B45309` nếu `remainingPct != null && remainingPct <= 20.0`), thời gian, badge `✓ Active` / `Needs re-auth` / nút `Swap`, và menu `•••` thống nhất 4 mục (`Rename`, `Refresh quota` [chỉ active], `Re-authenticate`, `Remove from Switcher`). Hàng cuối không có `border-bottom`.

### 2.2. Logic Giao diện (`UI-WIN-02`)

#### I. Danh mục thành phần (`Items`)

| STT | Tên logic | Loại | `data-testid` | Lệnh / Trường |
|---|---|---|---|---|
| 1 | Nút Header & Empty Login | Buttons | `agy-refresh-btn`, `agy-add-account-btn`, `agy-signout-add-btn`, `agy-empty-login-btn` | `CMD-03` (`toolId: "antigravity", force: true`), `CMD-20` (`mode: "add_new"`) |
| 2 | Thẻ Quota 2 Nhóm | Read-only Meters | `agy-active-gemini-box`, `agy-active-claude-box` | `quota.antigravityBuckets[]` |
| 3 | Nút Swap & Menu Dòng | Controls | `agy-row-{id}-swap-btn`, `agy-row-{id}-menu-btn`, `agy-row-menu-{rename\|refresh\|reauth\|delete}` | `CMD-19`, `CMD-12`, `CMD-04`, `CMD-20` (`mode: "reauth", accountId`), `CMD-13` |
| 4 | Modal chờ OAuth AGY | Dialog | `agy-login-watch-modal`, `agy-login-cancel-btn`, `agy-login-restore-btn`, `agy-login-close-btn` | `CMD-20`, `CMD-21`, `CMD-19` |
| 5 | Modal Đổi tên / Xóa | Dialogs | `agy-rename-modal`, `agy-rename-input`, `agy-rename-save-btn`, `agy-rename-cancel-btn`, `agy-delete-modal`, `agy-delete-confirm-btn`, `agy-delete-cancel-btn` | `CMD-12`, `CMD-13` |

#### II. Hành vi Sự kiện, Validate & A11y (`UI-WIN-02`)

| STT | Sự kiện | Điều kiện | Xử lý |
|---|---|---|---|
| 1 | Bấm `Refresh all` (`agy-refresh-btn`, `CMD-03`) | `agy CLI` khả dụng & không kẹt lock | Lỗi đồng bộ `ERR_CLI_MISSING` → `MSG11`; `ERR_CONFLICT` → `MSG18`/`MSG27`. Kết quả thành công/lỗi đọc quota nhận qua `AppSnapshot` (`quota.error` hiện dấu `~` + tooltip). |
| 2 | Bấm `Refresh quota` dòng active (`agy-row-menu-refresh`, `CMD-04`) | `id == activeAntigravityAccountId` | Đóng menu; lỗi `ERR_CONFLICT` → `MSG27`/`MSG18`; `ERR_CLI_MISSING` → `MSG11`; nếu `agy CLI` đã đăng xuất ngoài app → trả `Ok(AppSnapshot)` hiện `Not signed in`; lỗi đọc `ERR_UPSTREAM`/`ERR_RATE_LIMITED` → toast `MSG19` + giữ cache còn hạn qua `snapshot-changed`. |
| 3 | Bấm `Swap` (`agy-row-{id}-swap-btn`, `CMD-19`) | `id != activeAntigravityAccountId` (`MSG10`) | Khóa các nút Swap khác; lỗi `ERR_CONFLICT` → `MSG18`, `ERR_CREDENTIAL_STORE` → `MSG17`, `ERR_CLI_MISSING` → `MSG11`; thành công → toast `MSG13` + cập nhật `Active CLI Card` kèm banner nhắc Synara Handoff. |
| 4 | Bấm `+ Add account` / `Sign out & add` / `Sign in` / `Re-authenticate` (`CMD-20`) | `agy CLI` khả dụng | Gọi đồng bộ `CMD-20`: lỗi đồng bộ (`ERR_CLI_MISSING` → `MSG11`, `ERR_CREDENTIAL_STORE` → `MSG17`, `ERR_CONFLICT` → `MSG18`) báo ngay `role="alert"` và **không** mở modal chờ. Thành công nhận `LoginStartedResponse { pendingId, previousAccountId }`, lưu `previousAccountId` vào state modal và mở `agy-login-watch-modal`. |
| 5 | Theo dõi `agy-login-watch-modal` (`CMD-21`, `agy-login-done`) | Đang `pending` hoặc vừa `error` | Bấm `Cancel` gọi `CMD-21`. Khi nhận `agy-login-done`: `success` / `cancelled` → đóng modal, đồng bộ `AppSnapshot`; `error` → hiện lỗi (`ERR_CONFLICT` sai email khi `reauth` → `MSG28`; `ERR_CREDENTIAL_STORE` → `MSG17`; else `MSG19`), nút `Close` (`agy-login-close-btn`) và nút `Restore previous session` (`agy-login-restore-btn`, chỉ hiển thị khi `(event.previousAccountId ?? pendingPreviousAccountId) != null` VÀ khác `activeAntigravityAccountId`, bấm sẽ gọi `CMD-19` với `previousAccountId`). |
| 6 | Lưu `Rename` (`agy-rename-modal`, `CMD-12`) | `name` trimmed `1..64` (sai → `MSG01`) | Gọi `CMD-12 { toolId: "antigravity", accountId, name }`, đóng modal, đồng bộ `AppSnapshot`; lỗi `ERR_NOT_FOUND` → `MSG20`. |
| 7 | Xác nhận `Remove from Switcher` (`agy-delete-modal`, `CMD-13`) | Đã hiện `MSG12` trong modal | Gọi `CMD-13 { toolId: "antigravity", accountId, deleteProfileData: true }` (xóa bản ghi + `cred.dpapi`, giữ phiên ngoài CLI); lỗi `ERR_CONFLICT` (`MSG18`) → hiện alert; thành công → đóng modal, đồng bộ `AppSnapshot`. |
| 8 | Nhận event `navigate-tab` (`tab: "antigravity"`) | Từ Tray `CMD-26 open_main` | Tự chuyển sang `UI-WIN-02`, cuộn và highlight hàng khớp `focusAccountId` kèm nhắc bấm `Re-authenticate` nếu `state == "needs-login"`. |

- **A11y / Keyboard (`UI-WIN-02`):** Focus khởi tạo vào `agy-add-account-btn` hoặc nút `Swap` đầu tiên; `Esc` đóng row dropdown trả focus về `agy-row-{id}-menu-btn`; tất cả modal có `aria-modal="true"`, `focus trap`, và `Esc` (với `agy-login-watch-modal`: gọi `CMD-21` nếu đang `pending`, hoặc đóng modal nếu đang `error`) trả focus về nút đã mở; thông báo lỗi gắn `role="alert"`; không tràn ngang ở `minWidth: 820px`.

---

## 3. `UI-WIN-03` — Settings — CLI & Windows

| Trường | Giá trị |
|---|---|
| Mã màn hình | `UI-WIN-03` |
| Root `data-testid` | `settings-screen-root` |
| Trạng thái màn hình | Bình thường (3 nhóm thiết lập), Đang kiểm tra CLI, Modal Orphan Cleanup đang mở, Lỗi validate cổng/đường dẫn |

### 3.1. Bố cục, Danh mục Thành phần & Sự kiện

| STT | Tên logic | Loại | `data-testid` | Lệnh / Trường | Quy tắc / Ghi chú |
|---|---|---|---|---|---|
| 1 | Nút dò lại CLIs | Secondary Button | `settings-redetect-cli-btn` | `CMD-22` | Nằm ở header nhóm `CLI executables` |
| 2 | Hàng Codex / AGY CLI | Path + Badge + Buttons | `settings-{codex\|agy}-outdated-badge`, `settings-update-{codex\|agy}-btn`, `settings-browse-{codex\|agy}-btn`, `settings-reset-{codex\|agy}-btn` | `CMD-23`, `CMD-27` | Hiện pill cảnh báo cam `Update v{latestVersion}` (`settings-{codex\|agy}-outdated-badge`) khi `detected && updateAvailable && latestVersion`. Nút `Update` gọi `CMD-27` (đổi nhãn `Updating...` khi chạy): với **Codex** (`settings-update-codex-btn`), chỉ hiển thị (kèm `btn--primary`) khi `detected && updateAvailable` (hoặc đang `Updating...`) và ẩn hoàn toàn khi chưa phát hiện hoặc đã ở bản mới nhất (`!updateAvailable`); với **Antigravity** (`settings-update-agy-btn`), vẫn giữ hiển thị nút `Update` (do `agy` chưa hỗ trợ kiểm tra phiên bản từ xa), `disabled` khi `!detected` hoặc hàng đang bận. `Browse` (`*.exe;*.cmd;*.bat`) gửi `{ action: "manual", path }` (`MSG15` nếu sai); nút `Auto` gửi `{ action: "auto" }` |
| 3 | Ô Proxy Port & Nút Apply | Input + Button | `settings-proxy-port-input`, `settings-proxy-port-apply-btn` | `proxyConfig.port`, `CMD-23` | Nhập cổng `1024..65535`; nút `Apply` bị **`disabled`** khi input rỗng/sai phạm vi (`MSG14` gắn `role="alert"`) hoặc bằng giá trị đang lưu (nhấn `Enter` chỉ gửi `CMD-23` khi nút `Apply` đang bật). Nếu `CMD-23` trả `ERR_CONFLICT` (cổng đang bị tiến trình khác chiếm), giữ nguyên cổng cũ trên Proxy và hiện `MSG07` gắn `role="alert"` cạnh input. |
| 4 | Ô Max Request Body (MB) & Nút Apply | Input + Button | `settings-proxy-max-body-input`, `settings-proxy-max-body-apply-btn` | `proxyConfig.maxBodyBytes`, `CMD-23` (`proxyMaxBodyMb`) | Nhập số nguyên `2..256` (mặc định `64` MB, phụ đề `Supports gzip / zstd · 2–256 MB`); nút `Apply` bị **`disabled`** khi input rỗng/sai phạm vi (`MSG29` gắn `role="alert"`) hoặc bằng giá trị đang lưu (nhấn `Enter` chỉ gửi `CMD-23` khi nút `Apply` đang bật). Cập nhật nóng giới hạn RAM của Proxy mà không cần khởi động lại socket. |
| 5 | 4 Toggle Switches | Switches | `settings-autostart-proxy-toggle`, `settings-autorefresh-oauth-toggle`, `settings-windows-startup-toggle`, `settings-minimize-tray-toggle` | `CMD-23` | Lưu ngay khi gạt; **`Auto-start proxy` mặc định `ON` (`true`)**, `Auto-refresh` mặc định `ON` (`true`, kèm giải thích chỉ áp dụng profile cô lập). |
| 6 | Thống kê & Nút `Scan` Orphan | Text + Button | `settings-orphan-summary`, `settings-orphan-scan-btn` | `orphanSummary`, `CMD-24` | Hiển thị sẵn `orphanSummary`; bấm `Scan` gọi `CMD-24` và mở `settings-orphan-modal` |
| 7 | Modal Dọn Thư Mục Rác | Dialog | `settings-orphan-modal`, `settings-orphan-delete-{toolId}-{id}-btn`, `settings-orphan-close-btn` | `CMD-24`, `CMD-25` | Dùng `{toolId}-{id}` tránh trùng ID xuyên công cụ; nút xóa bị **`disabled`** cứng khi `inUse == true` kèm `MSG16` |

- **A11y / Keyboard (`UI-WIN-03`):** Focus khởi tạo ở `settings-redetect-cli-btn`; `Tab` đi tuần tự qua 3 nhóm cài đặt; `settings-orphan-modal` có `focus trap`, `Esc` đóng trả focus về `settings-orphan-scan-btn`; tất cả switch có `role="switch"` + `aria-checked`; không tràn ngang tại `minWidth: 820px`.

---

## 4. `UI-WIN-04` — Windows System Tray Popover

| Trường | Giá trị |
|---|---|
| Mã màn hình | `UI-WIN-04` |
| Root `data-testid` | `tray-popover-root` |
| Kích thước & Trạng thái | `316×412` không viền · Có dữ liệu, Rỗng (`No accounts added` + gợi ý mở cửa sổ chính), và Banner lỗi nội bộ (`role="alert"`) |

### 4.1. Thành phần, Quy tắc Hiển thị & Sự kiện

| STT | Tên logic | Loại | `data-testid` | Lệnh / Quy tắc |
|---|---|---|---|---|
| 1 | Pill Proxy | Status Pill | `tray-proxy-pill` | `• Running :{port}` / `Stopped` / `Error` |
| 2 | Codex Pool (`max 5`) | Read-only Rows | `tray-codex-row-{id}` | Nhãn phải `Fill-first · left`. Hiển thị **`fiveHour.remainingPct`** (`—` nếu `null`, thêm `~` nếu lỗi cache). Biểu tượng đầu dòng dùng chung đúng thứ tự ưu tiên **8 mức** của `UI-WIN-01`: `!` đỏ (`needs-login`), icon khóa (`weeklyLock.locked`), chấm vàng/cam (`coolingDown`), `!` cam (`errored`), chấm đỏ (`state == "exhausted"` hoặc `fiveHour.remainingPct <= failoverRemainingPct`), ✓ xanh (`Serving`), chấm xám (`Paused` / `Standby` / `Ready`). Trống → `No Codex accounts`. |
| 3 | Antigravity (`max 5`) | Interactive Rows | `tray-agy-row-{id}` | Nhãn phải `Click to swap`. Hiển thị **`fiveHour.remainingPct`** (`—` nếu `null`, thêm `~` nếu lỗi cache). Hàng active tô `#E6F2EE` + ✓ (click hiện `MSG10`). Hàng `needs-login` hiện icon `!` và khi click sẽ gọi **`CMD-26 { action: "open_main", initialTab: "antigravity", focusAccountId: id }`** để mở `UI-WIN-02` và focus đúng dòng nhắc re-auth. Hàng standby click gọi `CMD-19` → Windows Toast `MSG13` (lỗi `ERR_CONFLICT`/`ERR_CREDENTIAL_STORE` hiện `role="alert"` trong popover). Trống → `No Antigravity accounts`. |
| 4 | Action Footer | Buttons | `tray-toggle-proxy-btn`, `tray-refresh-all-btn`, `tray-open-main-btn`, `tray-quit-btn` | Toggle Proxy (`CMD-14`/`CMD-15`), `tray-refresh-all-btn` gọi **`CMD-03 { toolId: null, force: true }`**, Open Main (`CMD-26`), Quit (`CMD-26`). |

- **Menu chuột phải fallback & A11y:** Right-click icon Tray mở context menu (`Open AI Switcher`, `Quit`). Mở popover đặt focus vào dòng Antigravity tương tác đầu tiên hoặc `tray-toggle-proxy-btn`; hỗ trợ `Tab` / `ArrowUp` / `ArrowDown`; `Esc` / mất focus gọi `CMD-26 hide_tray`.

---

## 5. Danh mục Thông báo & Mã lỗi Dùng chung (`MSG01..MSG32`)

| Mã thông báo | Loại | Mã lỗi Backend ánh xạ (`ERR_*`) | Nội dung hiển thị chuẩn |
|---|---|---|---|
| `MSG01` | Lỗi form | `ERR_VALIDATION` | Tên tài khoản phải từ 1 đến 64 ký tự và không được để trống. |
| `MSG02` | Lỗi form | `ERR_VALIDATION` | Ngưỡng khóa tuần phải nằm trong khoảng 1% đến 99% quota còn lại. |
| `MSG03` | Lỗi form | `ERR_VALIDATION` | Ngưỡng failover chỉ hỗ trợ 10%, 5% hoặc 0% quota còn lại. |
| `MSG04` | Cảnh báo | `ERR_INVALID_STATE` | Cần tắt Weekly Lock hoặc đăng nhập lại tài khoản trước khi đưa vào pool. |
| `MSG05` | Thành công | — | Đã sao chép Proxy Endpoint vào clipboard. |
| `MSG06` | Thành công | — | Đã sao chép API Key vào clipboard. |
| `MSG07` | Lỗi hệ thống | `ERR_CONFLICT` | Cổng {port} đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings. |
| `MSG08` | Thành công | — | Đã mở cửa sổ 5 giờ mới thành công cho {accountName}. |
| `MSG09` | Lỗi / Từ chối | `ERR_UPSTREAM`, `ERR_INVALID_STATE` (Prime) | Không thể Prime now: {detail}. |
| `MSG10` | Thông tin | `ERR_INVALID_STATE` | Tài khoản này hiện đã được kích hoạt trong agy CLI. |
| `MSG11` | Lỗi cấu hình | `ERR_CLI_MISSING` | Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings. |
| `MSG12` | Xác nhận | — | Bản sao lưu cục bộ sẽ bị xóa khỏi AI Switcher (phiên đang chạy ngoài agy CLI giữ nguyên). |
| `MSG13` | Thành công | — | Đã chuyển agy CLI sang {email}. Hãy chạy Synara Handoff để áp dụng ở lượt mới. |
| `MSG14` | Lỗi form | `ERR_VALIDATION` | Cổng Proxy phải là số nguyên từ 1024 đến 65535. |
| `MSG15` | Lỗi form | `ERR_VALIDATION` (ký tự shell không an toàn), `ERR_CLI_MISSING` (thiếu/sai tệp thực thi) | Đường dẫn tệp thực thi không hợp lệ hoặc không tồn tại trên máy. |
| `MSG16` | Cảnh báo | `ERR_CONFLICT` | Thư mục profile vừa có hoạt động gần đây (< 15 phút) nên tạm khóa thao tác xóa. |
| `MSG17` | Lỗi hệ thống | `ERR_CREDENTIAL_STORE` | Không thể đọc/ghi Windows Credential Manager hoặc giải mã DPAPI. Vui lòng kiểm tra quyền phiên Windows. |
| `MSG18` | Lỗi thao tác | `ERR_CONFLICT` | Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi, vui lòng đợi hoàn tất. |
| `MSG19` | Lỗi | `ERR_UPSTREAM`, `ERR_RATE_LIMITED` | Không thể làm mới quota hoặc kết nối upstream ({detail}). Dữ liệu còn hạn được giữ tạm nếu có. |
| `MSG20` | Lỗi | `ERR_NOT_FOUND` | Không tìm thấy dữ liệu hoặc tài khoản yêu cầu. |
| `MSG21` | Lỗi thao tác | `ERR_CONFLICT` | Đang có tiến trình đăng nhập Codex khác đang mở, vui lòng hoàn tất hoặc hủy trước. |
| `MSG22` | Cảnh báo | — | Tệp cấu hình cũ bị hỏng đã được sao lưu dự phòng và đặt lại về mặc định an toàn. |
| `MSG23` | Thành công | — | Đã tạo mới API Key cho Codex Local Proxy (khóa cũ đã ngừng hiệu lực). |
| `MSG24` | Lỗi | `ERR_NOT_FOUND` | Không tìm thấy tệp đăng nhập mặc định tại thư mục người dùng (.codex/auth.json). |
| `MSG25` | Cảnh báo | `ERR_CONFLICT` | Tài khoản Machine Default (~/.codex) đã được nhập vào danh sách. |
| `MSG26` | Lỗi thao tác | `ERR_CONFLICT` | Đang có tác vụ Prime now khác đang chạy, vui lòng đợi hoàn tất. |
| `MSG27` | Lỗi thao tác | `ERR_CONFLICT` | Đang có thao tác làm mới quota thủ công khác cho công cụ này, vui lòng đợi hoàn tất. |
| `MSG28` | Cảnh báo | `ERR_CONFLICT` (`reauth` mismatch) | Tài khoản Google vừa đăng nhập khác với tài khoản cần xác thực lại (phiên mới đã được lưu riêng). |
| `MSG29` | Lỗi form | `ERR_VALIDATION` | Giới hạn kích thước request body phải là số nguyên từ 2 MB đến 256 MB. |
| `MSG30` | Cảnh báo | `ERR_CONFLICT` | Đang có tác vụ cập nhật CLI khác cho công cụ này, vui lòng đợi hoàn tất. |
| `MSG31` | Thành công | — | Đã cập nhật {toolName} CLI thành công ({version}). |
| `MSG32` | Lỗi | `ERR_UPSTREAM` | Không thể cập nhật CLI ({detail}). |

---

## 6. Sơ đồ Luồng Tương tác Chính (Sequence)

### 6.1. Cấu hình Codex Proxy & Copy Key (`UI-WIN-01`)

```mermaid
sequenceDiagram
    participant U as Desktop User
    participant UI as UI-WIN-01 (Codex)
    participant IPC as Backend IPC
    participant W as Proxy State

    U->>UI: Chỉnh Failover at = 5%
    UI->>IPC: CMD-16 set_proxy_failover_threshold(5)
    IPC-->>UI: AppSnapshot (failoverRemainingPct = 5)
    UI->>UI: Di chuyển vạch mốc thanh 5h về left 5%

    U->>UI: Kéo hàng slot #2 lên #1
    UI->>IPC: CMD-08 reorder_codex_queue([id2, id1, ...])
    IPC->>W: Xóa affinity & chọn ngay servingAccountId = slot đủ chuẩn đầu bảng
    IPC-->>UI: AppSnapshot (đã cập nhật servingAccountId)

    U->>UI: Bấm nút Copy API Key
    UI->>IPC: CMD-17 reveal_proxy_api_key()
    IPC-->>UI: RevealProxyKeyResponse { secret }
    UI->>U: Ghi Clipboard & Toast MSG06 (không lưu plaintext dài hạn)
```

### 6.2. Quick Swap Antigravity & Rollback (`UI-WIN-02` / `UI-WIN-04`)

```mermaid
sequenceDiagram
    participant U as Desktop User
    participant UI as UI-WIN-02 / Tray
    participant IPC as CMD-19 Swap
    participant Lock as AgyAuthLock
    participant Vault as Windows Credential Manager
    participant CLI as agy CLI

    U->>UI: Nhấn Swap sang tài khoản B
    UI->>IPC: CMD-19 swap_antigravity_account(idB)
    IPC->>Lock: Giành khóa tuần tự AgyAuthLock
    alt Đang có phiên Login/Swap khác giữ khóa
        Lock-->>IPC: Bận -> ERR_CONFLICT (MSG18)
        IPC-->>UI: Hiện alert MSG18
    else Giành được khóa
        IPC->>CLI: agy login --status
        opt Đang đăng nhập email cũ
            IPC->>Vault: CredReadW(gemini:antigravity-unified) -> Backup/Auto-capture DPAPI
        end
        IPC->>Vault: CredWriteW(gemini:antigravity-unified, blob B đã giải mã DPAPI)
        IPC->>CLI: agy login --status (xác minh email == email B)
        alt CredWriteW hoặc xác minh email thất bại
            IPC->>Vault: Rollback (CredWriteW blob cũ nếu có, else CredDeleteW)
            IPC-->>UI: Trả ERR_CREDENTIAL_STORE (MSG17)
        else Khớp email B
            IPC-->>UI: SwapAntigravityResponse { snapshot, handoffReminder }
            UI->>U: Hiện Toast MSG13 + Banner nhắc chạy Synara Handoff
        end
        Lock->>Lock: Giải phóng AgyAuthLock
    end
```

---

## 7. Vận hành Codex: UI-WIN-05..07

Bổ sung ngày 17/12/2026 theo yêu cầu triển khai plan Switcher Ops. Các giới hạn và chính sách dưới đây là mặc định triển khai; phần này bổ sung hợp đồng cũ, giữ nguyên Fill-first, API HTTP và cơ chế cô lập profile.

Chỉ cửa sổ `main` có quyền gọi [CMD-28..36](api.md#4-vận-hành-codex-cmd-2836-và-telemetry). Tray và thông báo chỉ mở main; không yêu cầu thêm quyền quản trị. [WRK-05..07](worker.md#5-vận-hành-codex-wrk-0507) là nguồn quy tắc chạy nền. Ask AI chỉ xem trước và sao chép, không tự thực thi prompt hay gửi AI.

### 7.1. Bố cục và trạng thái

- UI-WIN-05 tab today, root data-testid today-page. Trên cùng là proxy, slot serving, số slot sẵn sàng, lần request thành công gần nhất và recovery. Dưới là cảnh báo cần xử lý, timeline theo giờ máy gồm lượt đã chạy, sắp chạy và mốc reset 5h/tuần có dữ liệu (mỗi thẻ slot có thể hiển thị thêm dòng email phụ đọc trực tiếp từ `snapshot.codexAccounts`, không lưu `ops.db`). Hiện tuổi dữ liệu, đánh dấu cache cũ, phân biệt reset do provider báo với lịch do người dùng đặt. Khi chưa có lịch vẫn hiện quota và nút thêm lịch. Từ Codex mở lịch theo slot.
- UI-WIN-06 drawer diagnostics, root diagnostics-panel. Mở từ Today hoặc Settings. Hiện các bước CLI, profile, proxy, models và client cùng thời điểm, kết quả và cách xử lý. Client cần người dùng kiểm tra, không tự nhận đã kết nối. Hộp Ask AI dùng chung tại CLI, Add Codex, Patchbay, lỗi và drawer (tuyệt đối không đưa `email` tài khoản vào nội dung Ask AI).
- UI-WIN-07 tab usage, root usage-page. Mặc định hôm nay đến hiện tại, có 24 giờ, 7 ngày, tùy chọn. Bộ lọc model/slot. Thẻ tổng, bảng theo slot/model (bảng `Theo Slot Codex` có thể hiển thị email phụ dưới tên slot từ `snapshot.codexAccounts`; riêng bản xuất `CMD-35 ExportView` ẩn danh tuyệt đối không chứa tên, ID hay email tài khoản), biểu đồ input, cached, uncached, output, hit/miss và độ trễ. Hiện số mẫu hợp lệ, P50/P95 prompt, tỷ lệ request có cache, số request/lần thử/lỗi. Mốc switch trên biểu đồ và danh sách chi tiết. Phân biệt serving với chuyển thực tế cùng phiên. Note phần dữ liệu chỉ qua proxy từ ngày bắt đầu thu, không bao gồm wakeup. Không cộng cached vào input lần nữa.
- Ban đầu dùng skeleton, lỗi cục bộ giữ bản đọc cuối có nhãn cũ và nút tải lại. Không có mẫu hiển thị “Chưa có dữ liệu”, giá trị thiếu là —, 0 thật vẫn là 0. partial hiện cảnh báo thiếu mẫu, unavailable tắt sửa lịch, retry, xuất và xóa, vẫn cho kiểm tra. Lọc mới hủy hiển thị kết quả cũ đến muộn.

### 7.2. Logic giao diện

#### I. Thành phần và IPC

| data-testid | Thao tác | Hợp đồng |
|---|---|---|
| today-refresh, today-switches | Đọc lại, xem 50 lần chuyển hôm nay và lý do | CMD-28 TodayQuery → TodayView |
| schedule-add, schedule-edit, schedule-remove, schedule-enable, schedule-save | Sửa danh sách trong drawer, xác nhận xóa hoặc bật, nhắc có thể tốn quota | CMD-29 ScheduleWrite → TodayView |
| wake-retry | Thử lại có xác nhận khi retryable | CMD-36 RetryQuery → Run |
| diagnostics-run | Kiểm tra, không phát sinh request sinh nội dung | CMD-30 DiagnosticQuery → DiagnosticReport |
| ask-preview, ask-copy | Xem trước mẫu và copy đúng văn bản đang thấy | CMD-31 AssistanceQuery → AssistancePreview |
| usage-range, usage-slot, usage-model, usage-refresh, usage-more | Đổi bộ lọc, tải lại, phân trang | CMD-32 UsageQuery → UsageView |
| usage-switch | Xem trước/sau | CMD-33 SwitchQuery → SwitchDetail |
| usage-clear | Xác nhận riêng phạm vi xóa | CMD-34 ClearQuery → ClearResult |
| usage-export | Xem trước rồi copy JSON tổng hợp đã ẩn danh | CMD-35 ExportQuery → ExportView |

Các hàng lặp thêm hậu tố ID nội bộ. alert-action gắn id cảnh báo. Khi focus, ops-changed hoặc snapshot-changed, tải lại vùng đang xem bị ảnh hưởng, không mất form đang sửa. Mỗi phút cập nhật ngày và lịch. Không tự gọi CMD-30, CMD-31 hay ghi clipboard khi nhận event.

#### II. Validate và lỗi

Cả UI và backend áp dụng giới hạn Mục 4.2 của API. Chọn một slot Codex hiện có mỗi rule, thứ ISO 1..7 ít nhất một, HH:mm, tối đa 100 rule, cấm trùng slot/thứ/phút. Cho biết lịch theo múi giờ máy và chỉ từ phút tiếp theo, không chạy bù. Khởi tạo tắt. Không cho lưu khi lỗi. Khoảng Usage dương tối đa 31 ngày, chọn ngày cuối bao gồm cả ngày theo giờ máy rồi chuyển sang khoảng UTC nửa mở. Model chỉ từ danh sách. Mọi nút gửi khóa khi pending.

| Mã | Thông báo và xử lý |
|---|---|
| ERR_VALIDATION | Kiểm tra dữ liệu đã chọn. Focus trường sai đầu tiên. |
| ERR_UNAUTHORIZED | Cửa sổ này không được phép. Đóng nội dung riêng tư. |
| ERR_NOT_FOUND | Mục không còn tồn tại. Đóng chi tiết và tải lại. |
| ERR_CONFLICT | Dữ liệu đã thay đổi hoặc tác vụ đang chạy. Giữ nháp, tải bản mới để người dùng đối chiếu, không tự ghi đè. |
| ERR_INVALID_STATE | Thao tác không khả dụng. Đọc lại trạng thái và hiện nguyên nhân. |

#### III. Sự kiện và hành động

- Run queued/checking/sending/verifying hiển thị tiến trình. confirmed ghi “Đã xác nhận cửa sổ mới”, skipped và failed hiện lý do theo WRK-05, unconfirmed ghi “Chưa xác nhận được, kiểm tra quota”. Cho đọc quota qua CMD-04. Không tự gửi thêm.
- Alert.kind → action theo thứ tự ưu tiên cho cùng nguyên nhân. login → relogin mở CMD-06 ở form đăng nhập lại. recovery → diagnose mở UI-WIN-06. wake_failed → retry mở xác nhận CMD-36 nếu retryable, ngược lại detail mở lượt. wake_unknown → detail. pool_empty → pool mở Codex. Chỉ tạo pool_empty khi có slot bật nhưng không slot sẵn sàng, ưu tiên login hoặc recovery nếu cùng nguyên nhân. Tạo wake_failed với failed, wake_unknown với unconfirmed, recovery khi degraded, login khi needs-login. Đóng cảnh báo lượt khi thử lại hoặc hết ngày. Kiểm tra lại ID/trạng thái khi bấm, mục mất thì tải lại. Toast Windows chỉ ghi loại lỗi chung, click mở đúng cảnh báo trong main, nếu Windows chặn toast vẫn có Today. Không thực thi hành động nhạy cảm từ toast.
- install hướng dẫn phát hiện/cài CLI rồi kiểm tra version. import hướng dẫn chọn profile, kiểm tra trùng và import cô lập giữ nguyên nguồn. provider và synara hướng dẫn endpoint loopback, model, auth bằng placeholder, backup và rollback. troubleshoot kèm báo cáo các bước, report chỉ có báo cáo. Mẫu cố định chỉ điền Windows, version đã kiểm tra định dạng, loopback nội bộ, mã model đã xác thực, trạng thái và mã lỗi theo allowlist. Cấm chép khóa, tên slot, path, session, biến môi trường thực và lỗi thô. Không tự chạy prompt hay gửi AI. Copy lỗi thì giữ preview cho chọn thủ công.
- SwitchDetail hiện hai cột cùng model, giờ, slot, quota kèm tuổi mẫu, input, cached, uncached, hit, TTFT, duration. Ví dụ cùng input 10.000, cache từ 8.000 còn 2.000 thì uncached tăng 6.000 và hit giảm 60 điểm phần trăm. Ghi “Chênh lệch quan sát được”, không suy diễn nguyên nhân. Nếu serving_only giải thích chưa có cặp request. Không tự so sánh hai phiên khác nhau.
- Trước xóa nêu rõ giữ lịch, lượt wakeup, cache quota và lịch sử legacy. Sau xóa hủy preview xuất, bộ nhớ giao diện và query cũ, đọc lại.

Callback click toast trong main giữ Alert.id và mở Today theo API Mục 4.2. Không ghi ID hay dữ liệu tài khoản vào văn bản toast.

Khi qua nửa đêm, cảnh báo cũ đóng nhưng Today vẫn giữ hàng “Hôm qua · còn thời gian thử lại” riêng nếu CMD-28 trả lượt còn retryable. Ví dụ lượt 23:59 còn thử lại trước 00:04, CMD-36 kiểm tra lại hạn khi bấm. Không cộng vào lịch hôm nay. Ghi chú Usage là văn bản phạm vi thu thập, không hiển thị ngày bắt đầu giả định.

#### IV. A11y

| Phím hoặc trạng thái | Hành vi |
|---|---|
| Tab, Shift+Tab | Theo thứ tự trực quan, giữ focus trong drawer/modal đang mở |
| Esc | Đóng lớp trên cùng, trả focus về nút mở |
| Enter, Space | Kích hoạt nút, có nhãn đọc màn hình cho từng slot |
| Lỗi và biểu đồ | role=alert cho lỗi, aria-live polite cho tiến trình, kèm bảng và nhãn chữ, thu thành một cột ở 375px |

### 7.3. Luồng tương tác

```mermaid
sequenceDiagram
  actor User
  participant Main
  participant Backend
  User->>Main: Bật lịch và xác nhận
  Main->>Backend: CMD-29 ScheduleWrite
  alt Thành công
    Backend-->>Main: TodayView
    Backend-->>Main: ops-changed khi Run đổi
    Main->>Backend: CMD-28
    Backend-->>Main: TodayView
  else Lỗi
    Backend-->>Main: ErrorPayload
    Main-->>User: Hiện lỗi và giữ form nếu còn quyền
  end
```
