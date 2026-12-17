# Đặc tả Tác vụ Nền & Đồng bộ Dữ liệu (Workers) — AI Switcher (Windows)

Tài liệu đặc tả 7 worker nền (`WRK-01..WRK-07`) chịu trách nhiệm đồng bộ quota, auto-refresh OAuth Codex cô lập, Prime Now, đăng nhập OAuth, quét thư mục rác, lịch wakeup, phục hồi và telemetry trên Windows.

---

## 0. Quy ước Dùng Chung, Kiểu Dữ liệu & Kênh Sự kiện

| Thành phần | Quy ước / Định danh chuẩn | Tham chiếu Hợp đồng |
|---|---|---|
| Công thức chuẩn hóa Quota | • **Codex:** `remainingPct = clamp(100.0 - used_percent, 0.0, 100.0)`; **Antigravity:** `remainingPct = clamp(remaining_fraction * 100.0, 0.0, 100.0)` | `QuotaWindow` (`remainingPct`, `resetAt`) tại `api.md` Mục 0.2 |
| Ngưỡng & Biên So sánh | • **Hết quota (`Exhausted`):** `fiveHour.remainingPct <= 0.0 \|\| weekly.remainingPct <= 0.0`; **Proxy Failover:** giữ khi `fiveHour.remainingPct > failoverRemainingPct` (hoặc `None`) và `weekly.remainingPct > 0.0` (hoặc `None`); **Weekly Lock:** khóa khi `weekly.remainingPct <= remainingThreshold`, mở khi `> remainingThreshold` | Khớp 1-1 giữa `UI-WIN-01`, `API-PROXY-03..05`, `WRK-01` |
| Kênh Sự kiện Frontend | • `snapshot-changed` → `AppSnapshot`; `prime-now-done` → `PrimeNowDoneEvent`; `auto-switched` → `FailoverEvent`; `codex-login-done` → `LoginDoneEvent` (kèm `previousAccountId`); `agy-login-done` → `LoginDoneEvent` (kèm `previousAccountId`); `navigate-tab` → `{ tab, focusAccountId }` | Khớp Schema Mục 0.2 trong `api.md` |
| Mã Lỗi Dùng chung | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CLI_MISSING`, `ERR_CREDENTIAL_STORE`, `ERR_UPSTREAM`, `ERR_RATE_LIMITED`, `ERR_CONFLICT`, `ERR_INVALID_STATE` | Ánh xạ đúng với `api.md` Mục 0.4 & `MSG01..MSG32` |
| Thực thi CLI trên Windows | Tác vụ nền chạy với `CREATE_NO_WINDOW`, ưu tiên `.exe` hoặc phân giải `.cmd` → `node.exe`, chỉ dùng `%SystemRoot%\System32\cmd.exe /d /s /c` với tập động tác tĩnh cho `.cmd`, không ghép chuỗi nhập từ người dùng | Tuân thủ quy tắc an toàn Windows tại `api.md` Phần C |

---

## 1. `WRK-01` — Quota Poller & Weekly Lock Evaluator

| Trường | Giá trị |
|---|---|
| Worker ID | `WRK-01` |
| Runtime | Tác vụ bất đồng bộ nội bộ ứng dụng Desktop (Tokio async runtime / thread pool) |
| Nguồn kích hoạt | 1) Startup Warm-up sau khi mở app (`delay 500ms`); 2) Định kỳ mỗi `300 giây`; 3) Thủ công từ `CMD-03` (`refresh_all_quotas`) hoặc `CMD-04` (`refresh_single_account`); 4) Tự động sau khi thêm tài khoản Codex mới (`CMD-05`, `WRK-04` / `CMD-06`) hoặc xác nhận sau `WRK-03 D4`. |
| Hợp đồng Payload | Đầu vào: `WorkerQuotaTickPayload { toolId: ToolId \| null, accountId: string \| null, trigger: "startup" \| "timer" \| "manual" \| "account_added" \| "prime_confirm", force: boolean, discoverModels?: boolean }`; Đầu ra: cập nhật `state.json` + `AppSnapshot` phát qua `snapshot-changed` |

### 1.1. Tách khóa `manualRefreshInFlight` / `autoRefreshInFlight` & Quy tắc `force`
- Duy trì 2 cờ riêng theo từng `toolId`: **`manualRefreshInFlight[toolId]`** và **`autoRefreshInFlight[toolId]`**.
  - Nếu `trigger == "startup" | "timer"` mà `manualRefreshInFlight == true || autoRefreshInFlight == true` → bỏ qua tick nền đó một cách im lặng.
  - Nếu `trigger == "manual"` (`CMD-03`, `CMD-04`): **chỉ kiểm tra `manualRefreshInFlight == true`** → bận trả `ERR_CONFLICT` (`MSG27`); nếu chỉ có tick nền `autoRefreshInFlight` đang chạy thì lượt thủ công vẫn được chạy độc lập (không trả `ERR_CONFLICT`).
  - Nếu `trigger == "account_added"` (`CMD-05`, `WRK-04`) hoặc `"prime_confirm"` (`WRK-03 D4`): chạy nhắm mục tiêu trực tiếp cho đúng `accountId` với `force: true` **không kiểm tra/chặn bởi `manualRefreshInFlight` hay `autoRefreshInFlight`** (không bao giờ trả `ERR_CONFLICT`); thực thi thêm `discover_codex_models` khi `discoverModels == true`.
- Khi `force == false`: tôn trọng `rateLimitedUntil > now` (bỏ qua gọi `/wham/usage` nếu đang cooldown `429`). Khi `force == true`: bỏ qua `rateLimitedUntil`, cho phép thử đọc lại cả tài khoản `needs-login` hoặc `errored`.

### 1.2. Pipeline Xử lý Chi tiết

1. **Thu thập Danh sách Cần Quét (Dưới Lock ngắn):**
   - **Codex:** chỉ đọc nhanh danh sách tài khoản khớp `accountId` (hoặc tất cả nếu `null`), `isDefault`, `configDir` và trạng thái `needs-login` (bỏ qua `needs-login` trừ khi `force == true`). Tuyệt đối không thực hiện I/O mạng hay gọi `WRK-02` trong bước giữ lock.
   - **Antigravity:** nếu `agyBinaryPath` khả dụng và `AgyAuthLock` không bận, chạy **1 lần** cho phiên active. Nếu `AgyAuthLock` bận: bỏ qua âm thầm nếu là `startup`/`timer` (hoặc `CMD-03 toolId == null`); trả `ERR_CONFLICT` nếu là `CMD-03 toolId == "antigravity"` hoặc `CMD-04` trên Antigravity.
2. **Đọc Nguồn Dữ liệu (Ngoài Lock):**
   - **Codex (`timeout 20s`, HTTP client tắt redirect `Policy::none()`):**
     - **Pre-expiry refresh (khi `trigger == "startup" | "timer"` và `!isDefault && autoRefreshCodexOauth == true`):** đọc nhanh `{configDir}/auth.json`; nếu JWT giải mã được `exp <= now + 300s` (nếu payload JWT không đọc được `exp` thì bỏ qua `pre_expiry` để chuyển sang đọc `/wham/usage` + xử lý `reactive_401`), gọi `WRK-02` (`reason: "pre_expiry"`):
       - Nếu `status == "needs_login"` → bỏ qua gọi `/wham/usage`, đánh dấu cần hạ `state = "needs-login"` (ở Bước 3).
       - Nếu `status == "transient_error"` → bỏ qua gọi `/wham/usage`, áp dụng `Preserve-on-error` (giữ cửa sổ còn hạn + ghi `quota.error`) và đặt `coolingDown 60s`.
       - Các trạng thái còn lại (`refreshed`, `already_fresh`, `skipped_default`, hoặc token chưa cận hạn) → tiếp tục đọc `/wham/usage`.
     - Đọc `{configDir}/auth.json` lấy `access_token`, `account_id` và `last_refresh` (`knownLastRefresh`). Nếu thiếu file/token → trả lỗi xác thực (hạ `needs-login`).
     - Gọi `GET https://chatgpt.com/backend-api/wham/usage` (`Policy::none()`):
       - Nếu nhận **`401`**: nếu `!isDefault && autoRefreshCodexOauth == true`, gọi `WRK-02` (`reason: "reactive_401"`, truyền bắt buộc `knownLastRefresh`):
         - Nếu `status in ("refreshed", "already_fresh")` → thử lại `GET /wham/usage` **1 lần**; nếu vẫn `401`/`403` → đánh dấu `needs-login`; nếu lần 2 gặp `429` hoặc lỗi mạng/`5xx` → xử lý theo đúng quy tắc `429` / `5xx` bên dưới.
         - Nếu `status == "needs_login"` → đánh dấu `needs-login`.
         - Nếu `status == "transient_error"` → giữ cache hợp lệ + ghi `quota.error`, đặt `coolingDown 60s`.
       - Nếu nhận `401` (trường hợp `isDefault == true` hoặc `!autoRefreshCodexOauth`) hoặc nhận `403` (mọi trường hợp) → đánh dấu `needs-login`.
     - Quy đổi `remainingPct = clamp(100.0 - used_percent, 0.0, 100.0)` cho cả `fiveHour` (`< 86400s`) và `weekly` (`>= 86400s`). Nếu phản hồi `/wham/usage` không có `secondary_window`, gán `weekly = { label: "Weekly left", remainingPct: null, resetAt: null }`. Khi `200 OK`, mang theo `email` đã trích offline từ JWT của `auth.json` (fallback sang khóa `email` cấp đỉnh trong JSON `/wham/usage` nếu có). Gọi tùy chọn `GET /wham/rate-limit-reset-credits` (`Policy::none()`) để đọc `resetCreditsAvailable`.
     - Tính `primeAvailable`: `true` nếu `fiveHour.remainingPct == 100.0`, hoặc `resetAt == null`, hoặc `resetAt <= now + 90s`, hoặc `|resetAt - (now + 18000s)| <= 90s`; ngược lại `false`.
     - Nếu nhận `429`: đọc `Retry-After` (clamp `[1, 3600]s`; mặc định `60s`), đặt `rateLimitedUntil = now + secs` và đặt `runtime.cooldowns[id] = now + secs` (`coolingDown`) kèm lỗi `ERR_RATE_LIMITED`. Nếu lỗi mạng hoặc `5xx`: ghi lỗi `ERR_UPSTREAM` (cắt ngắn và lọc bỏ chuỗi nhạy cảm trước khi lưu `quota.error`, không đặt `rateLimitedUntil` hay `coolingDown`).
   - **Khám phá Model Codex (`discover_codex_models`):**
     - Khi `trigger == "startup"` hoặc `discoverModels == true` (từ `CMD-05` / `WRK-04`), chạy bất đồng bộ `codex app-server --stdio` theo thứ tự handshake `initialize` → chờ phản hồi `id=1` → gửi notification `initialized` + `model/list` (`limit: 100`, giữ mở `stdin` đến khi nhận `id=2`, `timeout 5s`, `CREATE_NO_WINDOW`) để cập nhật `modelRegistry` trong `state.json`. Nếu `codex CLI` chưa cài hoặc lệnh thất bại/timeout thì bỏ qua âm thầm (giữ cache cũ), không làm hỏng lượt đọc quota.
   - **Kiểm tra phiên bản Codex CLI (`check_codex_cli_version`):**
     - Khi `codex.detected == true` và (`trigger == "startup"` HOẶC (`trigger == "timer"` và `versionCheckedAt` rỗng/lỗi định dạng/quá `6 giờ`)), chạy bất đồng bộ `GET https://registry.npmjs.org/@openai/codex/latest` (`Policy::none()`, timeout `5s`, giới hạn `512 KB`, non-fatal) trích và kiểm tra SemVer để tính `latestVersion` + `updateAvailable`.
   - **Antigravity (`timeout 15s`):**
     - Chạy `agy login --status`: nếu exit `!= 0` → đặt `activeAntigravityAccountId = null`, kết thúc lượt Antigravity mà không xóa dữ liệu đã lưu.
     - Nếu trả về `{email}`: chuẩn hóa lowercase + trim; nếu **chưa có** trong `state.json` → auto-capture bằng `CredReadW` + DPAPI tạo mới `AntigravityAccount` (`id: agy_{8hex}`, đặt `lastUsedAt = now`) và gán `activeAntigravityAccountId`; nếu **đã có** trong `state.json` → cập nhật ngay `activeAntigravityAccountId` khớp với tài khoản đó (và bổ sung `cred.dpapi` nếu thiếu/`needs-login`).
     - Chạy `agy usage --json` parse `command.data.groups[]` sang `AntigravityBucketGroup` (`gemini` & `claude_gpt`). Nếu thiếu một trong hai bucket (`5h` hoặc `weekly`), gán `remainingPct: null, resetAt: null` cho phần thiếu. Gán `fiveHour` tổng hợp theo bucket `5h` có `remainingPct` nhỏ nhất (`min`, giữ luôn `resetAt` của bucket nhỏ nhất đó; nếu bằng nhau chọn `resetAt` sớm hơn) và tương tự cho `weekly` vào đúng tài khoản khớp email đang active.
3. **Hợp nhất Trạng thái, Weekly Lock & Đồng bộ Proxy Serving (Dưới Lock ngắn — `Merge-Under-Lock`):**
   - **Đọc lại & Chống hồi sinh:** Dưới lock ngắn, đọc bản `state.json` mới nhất, kiểm tra bản ghi tài khoản vẫn còn tồn tại (nếu vừa bị `CMD-13` xóa trong lúc gọi I/O thì bỏ qua ghi lại) và **chỉ vá cục bộ** các trường do worker quản lý (`quota`, `plan`, cập nhật `email = fetched_email.or(acc.email)` để không xóa email cũ khi response/token mới thiếu email, `state`, `weeklyLock.locked`, tài khoản AGY auto-capture mới, `activeAntigravityAccountId`, `modelRegistry`, và `toolSetups.codex.{latestVersion, updateAvailable, versionCheckedAt}`), bảo toàn nguyên vẹn mọi thay đổi song song của user lên `name`, `order`, `poolEnabled`, `weeklyLock.enabled`/`remainingThreshold`. Mọi `quota.error` trước khi lưu đều được cắt ngắn và lọc bỏ chuỗi nhạy cảm.
   - **Preserve-on-error:** Nếu đọc thất bại, `429`, hoặc `WRK-02` trả `transient_error`: giữ nguyên từng cửa sổ có **`resetAt == null || resetAt > now`** kèm gán `error = message`; chỉ xóa về `{ remainingPct: null, resetAt: null }` khi `resetAt != null && resetAt <= now`. Với **Antigravity**, sau khi xóa từng cửa sổ hết hạn trong `antigravityBuckets[]`, tính lại `quota.fiveHour` và `quota.weekly` tổng hợp từ các bucket còn hạn (về `null` nếu không còn bucket nào).
   - **Chuyển/Phục hồi `AccountState`:**
     - Nếu `200 OK` (`quota.error == null`): gỡ `needs-login` và xóa RAM `errored`/`coolingDown`; nếu `fiveHour.remainingPct <= 0.0 || weekly.remainingPct <= 0.0` → `exhausted`; ngược lại phục hồi `active` (suy diễn động khi dựng snapshot nếu là `servingAccountId`) hoặc `idle`.
     - Nếu gặp lỗi (`Preserve-on-error`) trên một tài khoản Codex đang ở trạng thái `exhausted` mà cửa sổ khiến nó cạn (`<= 0.0`) vừa hết hạn (`resetAt <= now`) bị xóa về `null` (không còn cửa sổ nào `<= 0.0`) → đặt lại `state = "idle"` (với `quota.error != null`), tránh tình trạng vừa được pool coi là `available` vừa hiển thị đỏ `Exhausted`.
   - **Đánh giá `WeeklyLock` (Codex, khi `quota.error == null && weekly.remainingPct != null`):**
     - **Giữ nguyên `poolEnabled`**.
     - Nếu `weeklyLock.enabled && !weeklyLock.locked && weekly.remainingPct <= weeklyLock.remainingThreshold` → `weeklyLock.locked = true`.
     - Nếu `weeklyLock.enabled && weeklyLock.locked && weekly.remainingPct > weeklyLock.remainingThreshold` → `weeklyLock.locked = false` (tự khôi phục tham gia pool nếu `poolEnabled == true`).
   - **Đồng bộ `servingAccountId` & `auto-switched`:** Nếu `proxyStatus.state == "running"` và `servingAccountId` hiện tại vừa bị hạ xuống `needs-login`, `exhausted`, `coolingDown` (do `429` hoặc `WRK-02 transient_error`), `weeklyLock.locked`, hoặc `fiveHour.remainingPct <= failoverRemainingPct` → xóa `sessionAffinity` của slot đó, chọn slot Fill-First đủ chuẩn kế tiếp (hoặc `null`) và phát sự kiện `auto-switched` (`FailoverEvent` với `reason: "weekly_lock" | "quota_threshold" | "auth_401" | "rate_limit_429" | "network_error"`).
   - Ghi nguyên tử `state.json`, phát `snapshot-changed` và dựng lại Tray Popover.

### 1.3. Sơ đồ Luồng `WRK-01` (Khớp 1-1 với Mục 1.2)

```mermaid
sequenceDiagram
    participant Trig as Startup / Timer 300s / CMD-03,04
    participant W1 as WRK-01 Poller
    participant W2 as WRK-02 Refresh
    participant Up as ChatGPT API / agy CLI
    participant Store as Atomic State, Proxy RAM & Tray

    Trig->>W1: WorkerQuotaTickPayload(toolId, accountId, trigger, force, discoverModels)
    W1->>Store: Check lock theo trigger (manual vs startup/timer vs account_added/prime_confirm)
    par Fetch song song ngoài Lock
        opt Codex: Chọn tài khoản cần quét
            opt trigger in (startup, timer) & !isDefault & autoRefresh & decodeJWT(exp) <= now+300s
                W1->>W2: IsolatedRefreshJob(pre_expiry)
                W2-->>W1: status (refreshed / already_fresh / needs_login / transient_error)
            end
            alt pre_expiry == needs_login
                W1->>W1: Bỏ qua /wham/usage, đánh dấu needs-login
            else pre_expiry == transient_error
                W1->>W1: Preserve cửa sổ còn hạn + quota.error + coolingDown 60s
            else Sẵn sàng đọc quota
                W1->>Up: GET /wham/usage (Policy::none) (+ rate-limit-reset-credits)
                alt Upstream trả 401
                    alt !isDefault & autoRefresh
                        W1->>W2: IsolatedRefreshJob(reactive_401, knownLastRefresh)
                        alt status in (refreshed, already_fresh)
                            W1->>Up: Retry GET /wham/usage (1 lần)
                            alt Lần 2 vẫn 401/403
                                W1->>W1: Đánh dấu needs-login
                            else Lần 2 gặp 429
                                W1->>W1: Preserve cửa sổ + quota.error + rateLimitedUntil + coolingDown
                            else Lần 2 lỗi mạng / 5xx
                                W1->>W1: Preserve cửa sổ + quota.error (không cooldown)
                            end
                        else needs_login
                            W1->>W1: Đánh dấu needs-login
                        else transient_error
                            W1->>W1: Giữ cache còn hạn + ghi error + coolingDown 60s
                        end
                    else isDefault == true hoặc !autoRefresh
                        W1->>W1: Đánh dấu needs-login
                    end
                else Upstream trả 403
                    W1->>W1: Đánh dấu needs-login
                else Upstream trả 429
                    W1->>W1: Preserve cửa sổ + quota.error + rateLimitedUntil + coolingDown
                else Lỗi mạng / 5xx
                    W1->>W1: Preserve cửa sổ + quota.error (không đặt rateLimitedUntil/coolingDown)
                end
            end
        end
        opt trigger == startup hoặc discoverModels == true
            W1->>Up: discover_codex_models (codex app-server --stdio initialize->initialized->model/list, 5s)
        end
        opt codex.detected & (startup hoặc timer >= 6h)
            W1->>Up: GET registry.npmjs.org/@openai/codex/latest (5s, non-fatal)
        end
        opt Antigravity khả dụng & !AgyAuthLock
            W1->>Up: agy login --status -> sync/auto-capture (lastUsedAt=now chỉ khi auto-capture mới) -> agy usage --json
        end
    end
    W1->>Store: Merge-Under-Lock (kiểm tra tồn tại, vá cục bộ trường worker, WeeklyLock, servingAccountId)
    opt servingAccountId vừa bị loại
        Store-->>Trig: Emit auto-switched (FailoverEvent)
    end
    Store-->>Trig: Lưu nguyên tử state.json + Emit snapshot-changed + Rebuild Tray
```

---

## 2. `WRK-02` — Codex Isolated OAuth Auto-Refresh Worker

| Trường | Giá trị |
|---|---|
| Worker ID | `WRK-02` |
| Runtime | Tác vụ chạy theo yêu cầu dưới khóa đơn luồng theo từng `accountId` |
| Nguồn kích hoạt | 1) `API-PROXY-03..07` (`pre_expiry` hoặc `reactive_401`); 2) `WRK-01` / `WRK-03` (`pre_expiry` hoặc `reactive_401`) |
| Hợp đồng Payload | `IsolatedRefreshJob { accountId: string, configDir: string, reason: "pre_expiry" \| "reactive_401", knownLastRefresh?: string \| null }` (bắt buộc truyền `knownLastRefresh` khi `reason == "reactive_401"`) → `IsolatedRefreshResult { status: "refreshed" \| "skipped_default" \| "already_fresh" \| "needs_login" \| "transient_error", expiresAt: string \| null }` |

### 2.1. Quy tắc Bảo vệ, Chống SSRF & Single-Flight Rotation
1. **Bảo vệ Machine Default:** Nếu `account.isDefault == true` hoặc `configDir` chuẩn hóa trùng `{userProfile}/.codex` → trả ngay **`skipped_default`**.
2. **Idempotency (`Single-Flight`):** Giành `Mutex` theo `accountId` (dùng chung với `CMD-13` khi xóa thư mục cô lập để tránh `ERROR_SHARING_VIOLATION`) + mở khóa tệp `{configDir}/auth.json.lock` (đóng và giải phóng qua RAII Drop guard; giữ file lock 0-byte hoặc xóa an toàn khi nhả). Đọc lại `auth.json`:
   - Nếu `reason != "reactive_401"` và `access_token` có `exp > now + 300s` → trả **`already_fresh`**.
   - Nếu `reason == "reactive_401"` và `last_refresh` trên đĩa đã mới hơn `knownLastRefresh` (tức một luồng đồng thời khác vừa refresh xong) → trả **`already_fresh`**.
3. **Chống SSRF & Fallback Provenance:**
   - Đọc `tokens.refresh_token`. Nếu thiếu → dưới lock ngắn đọc lại `state.json` (nếu tài khoản vẫn còn) hạ `state = "needs-login"`, lưu `state.json`, phát `snapshot-changed` và trả `needs_login` (bên gọi `API-PROXY` hoặc `WRK-01` là chủ sở hữu duy nhất cập nhật `servingAccountId` và phát `auto-switched` để tránh phát trùng).
   - Đọc `tokens.oauth_provenance.{issuer, client_id}` (nếu thiếu trong bản `auth.json` đời cũ, fallback về cặp cố định chuẩn của Codex CLI `https://auth.openai.com` và client ID chính thức đã đóng gói).
   - **Strict Origin Allowlist:** Chuẩn hóa `issuer` thành `{scheme}://{host}` (bắt buộc `https`, từ chối mọi URL có `userinfo`, `port` ngoài chuẩn, `path` dư hoặc ngoài **`["https://auth.openai.com"]`**). HTTP client **tắt tuyệt đối redirect** (`Policy::none()`) trước khi gửi `POST https://auth.openai.com/oauth/token` (`timeout 15s`).
4. **Cập nhật Kết quả:**
   - **HTTP `200 OK`:** Cập nhật `tokens.access_token`, cập nhật `tokens.refresh_token` nếu phản hồi có trả mới (nếu server không cấp mới thì **giữ nguyên `refresh_token` cũ**), giữ nguyên `account_id`, `id_token` (nếu không cấp mới), `oauth_provenance`, gán `last_refresh = now`, ghi nguyên tử `{configDir}/auth.json` qua `MoveFileExW`, xóa RAM `errored` và trả `refreshed`.
   - **HTTP `400 invalid_grant`, `401`, `403`, hoặc sai allowlist SSRF:** `WRK-02` merge-under-lock (nếu tài khoản vẫn còn trong `state.json`) cập nhật `account.state = "needs-login"` vào `state.json`, phát `snapshot-changed` và trả `needs_login` (không phát `auto-switched` từ `WRK-02`; bên gọi `API-PROXY` / `WRK-01` xử lý chọn lại `servingAccountId` và phát `auto-switched(auth_401)`).
   - **Lỗi mạng / `5xx`:** giữ nguyên `auth.json`, trả `transient_error` (caller chuyển slot sang `coolingDown 60s`).

### 2.2. Sơ đồ Luồng `WRK-02` (Khớp 1-1 với Mục 2.1)

```mermaid
sequenceDiagram
    participant C as API-PROXY / WRK-01 / WRK-03
    participant W2 as WRK-02 Refresh
    participant Lock as Mutex(accountId) + auth.json.lock
    participant Disk as Isolated auth.json & state.json
    participant OAuth as auth.openai.com/oauth/token

    C->>W2: IsolatedRefreshJob(accountId, reason, knownLastRefresh)
    alt account.isDefault == true
        W2-->>C: status = skipped_default
    else Profile cô lập (!isDefault)
        W2->>Lock: Giành Mutex + File Lock
        W2->>Disk: Đọc auth.json mới nhất
        alt Đã được luồng khác làm mới (fresh / last_refresh > knownLastRefresh)
            W2-->>C: status = already_fresh
        else Kiểm tra refresh_token & Origin Allowlist (https://auth.openai.com)
            alt Thiếu refresh_token hoặc sai Origin allowlist
                W2->>Disk: Đặt needs-login + Emit snapshot-changed
                W2-->>C: status = needs_login
            else Hợp lệ
                W2->>OAuth: POST /oauth/token (no redirects)
                alt HTTP 200 OK
                    W2->>Disk: Ghi nguyên tử auth.json (giữ field cũ, last_refresh=now)
                    W2-->>C: status = refreshed
                else HTTP 400 invalid_grant / 401 / 403
                    W2->>Disk: Đặt needs-login + Emit snapshot-changed
                    W2-->>C: status = needs_login
                else Lỗi mạng / 5xx
                    W2-->>C: status = transient_error
                end
            end
        end
        Lock->>Lock: Nhả RAII Lock
    end
```

---

## 3. `WRK-03` — Codex Prime Now Worker

| Trường | Giá trị |
|---|---|
| Worker ID | `WRK-03` |
| Runtime | Luồng nền chạy từ `CMD-11` dưới khóa `AtomicBool` toàn cục (`max 1`) |
| Nguồn kích hoạt | Người dùng bấm `Prime now` tại `UI-WIN-01` (`CMD-11`) |
| Hợp đồng Payload | `PrimeNowJob { accountId: string, accountName: string, configDir: string, isDefault: boolean }` → `PrimeNowDoneEvent` + ghi `{appData}/auto-prime.log` |

WRK-05 dùng cùng `PrimeLockGuard` nhưng áp dụng điều kiện D2, biên claim bền vững, không retry D3 và xác nhận D4 chặt hơn theo Mục 5.1. Hành vi Prime tay dưới đây giữ nguyên.

### 3.1. Pipeline 4 Chặng (`D1..D4`, mọi HTTP client tắt redirect `Policy::none()`)
1. **D1 (Token):** Kiểm tra `access_token` và `last_refresh` (`knownLastRefresh`) từ `{configDir}/auth.json`; gọi `WRK-02` (`reason: "pre_expiry"`) nếu `!isDefault && autoRefreshCodexOauth && exp <= now + 300s`.
   - Nếu thiếu `access_token` hoặc `WRK-02` trả `needs_login` → `merge-under-lock` (nếu còn tài khoản) hạ `state = "needs-login"`, lưu `state.json`, phát `snapshot-changed` + `prime-now-done(kind: "error", accountName)` và dừng.
   - Nếu `WRK-02` trả `transient_error` → đặt `coolingDown 60s`, phát `snapshot-changed` + `prime-now-done(kind: "error", accountName)` và dừng.
2. **D2 (Phân loại cửa sổ 5h):** Gọi `GET /wham/usage` (`Policy::none()`, `timeout 20s`). Lỗi HTTP/mạng → phát `prime-now-done(kind: "error", accountName)` và dừng. Phân loại trên raw timestamps:
   - **`Primeable`:** `remainingPct == 100.0` hoặc `resetAt == null` hoặc `resetAt <= now + 90s`.
   - **`Ambiguous`:** không thuộc `Primeable` và `|resetAt - (now + 18000s)| <= 90s`.
   - **`Anchored`:** các trường hợp còn lại → phát `prime-now-done(kind: "info", accountName, message: "Cửa sổ 5 giờ đã được kích hoạt sẵn")` và dừng.
3. **D3 (Send minimal prompt):** Gửi `POST https://chatgpt.com/backend-api/codex/responses` (`Policy::none()`, payload tối giản: `model: "gpt-5.5"`, `instructions: "Reply exactly OK."`, `input: "OK"`, `stream: true`, `store: false`, `timeout 60s`), đọc hết stream:
   - Nếu nhận `401` trên `!isDefault && autoRefreshCodexOauth`: gọi `WRK-02` (`reason: "reactive_401"`, truyền `knownLastRefresh`).
     - **Chỉ thử lại `POST` 1 lần nếu `WRK-02` trả `refreshed` hoặc `already_fresh`:** nếu lần 2 trả `200 OK` → sang `D4`; nếu lần 2 trả `401`/`403` → `merge-under-lock` hạ `needs-login`, phát `snapshot-changed` + `prime-now-done(kind: "error")`, dừng; nếu lần 2 trả `400`/`404`/`422`/`429`/`5xx`/mạng → xử lý theo đúng nhánh mã lỗi tương ứng bên dưới (`400/404/422` không cooldown; `429/5xx/mạng` đặt `coolingDown 60s` + `snapshot-changed`) và dừng.
     - Nếu `WRK-02` trả `needs_login` → hạ `needs-login`, phát `snapshot-changed` + `prime-now-done(kind: "error")`, dừng (không phát trùng sự kiện).
     - Nếu `WRK-02` trả `transient_error` → đặt `coolingDown 60s`, phát `snapshot-changed` + `prime-now-done(kind: "error")`, dừng.
   - Nếu nhận `401` (`isDefault == true || !autoRefreshCodexOauth`) hoặc nhận `403` ngay ở lần đầu → `merge-under-lock` hạ `needs-login`, phát `snapshot-changed` + `prime-now-done(kind: "error")`, dừng.
   - Nếu nhận `400` / `404` / `422` → phát `prime-now-done(kind: "error")` kèm chi tiết lỗi (không hạ `needs-login`, không cooldown), dừng.
   - Nếu nhận `429` / `5xx` / mạng → đặt `coolingDown 60s`, phát `snapshot-changed` + `prime-now-done(kind: "error")`, dừng.
4. **D4 (Confirm Anchored):** Thăm dò `GET /wham/usage` (`Policy::none()`) mỗi `10s`, tối đa `12 lần`, tổng thời gian tối đa `125s`. Nếu một lượt thăm dò gặp lỗi `429`/`5xx`/timeout mạng → ghi chú vào `auto-prime.log` và **tiếp tục thử các lượt còn lại trong budget `125s`**; nếu gặp `401`/`403` → thử `WRK-02(reactive_401)` khi `!isDefault && autoRefresh`, nếu thu hồi không phục hồi được (`needs_login`) → hạ `needs-login`, phát `snapshot-changed` + `prime-now-done(kind: "error")`, dừng. Dừng ngay khi `Anchored` hoặc `2 lần` liên tiếp cùng `reset_at` tương lai → gọi `WRK-01` (`trigger: "prime_confirm", force: true`) + phát `prime-now-done(kind: "success", accountName)`. Quá `125s` → gọi `WRK-01` (`trigger: "prime_confirm", force: true`) + phát `prime-now-done(kind: "info", accountName, message: "Đã gửi lượt kích hoạt nhưng chưa xác nhận được mốc reset mới sau 125 giây; hãy làm mới lại sau ít phút.")`.

### 3.2. Sơ đồ Luồng `WRK-03` (Khớp 1-1 với Mục 3.1)

```mermaid
sequenceDiagram
    participant UI as CMD-11 / UI-WIN-01
    participant W3 as WRK-03 Prime Now
    participant W2 as WRK-02 Refresh
    participant Up as ChatGPT Codex API
    participant W1 as WRK-01 Sync

    UI->>W3: PrimeNowJob(accountId, accountName) [AtomicBool = true]
    W3->>W3: D1: Đọc auth.json (gọi WRK-02 nếu !isDefault & cần refresh)
    alt Thiếu token hoặc WRK-02 trả needs_login
        W3-->>UI: Merge-under-lock needs-login + Emit snapshot-changed + prime-now-done(kind=error)
    else WRK-02 trả transient_error
        W3-->>UI: Đặt coolingDown 60s + Emit snapshot-changed + prime-now-done(kind=error)
    else Có token
        W3->>Up: D2: GET /wham/usage (Policy::none)
        alt Lỗi đọc D2
            W3-->>UI: Emit prime-now-done(kind=error)
        else D2 = Anchored
            W3-->>UI: Emit prime-now-done(kind=info)
        else D2 = Primeable / Ambiguous
            W3->>Up: D3: POST /backend-api/codex/responses (Policy::none, model gpt-5.5, drain stream)
            alt 401 & !isDefault & autoRefresh
                W3->>W2: IsolatedRefreshJob(reactive_401, knownLastRefresh)
                alt status in (refreshed, already_fresh)
                    W3->>Up: Retry POST /backend-api/codex/responses (1 lần)
                    alt Retry 200 OK
                        loop D4: Tối đa 12 lần × 10s (budget 125s)
                            W3->>Up: GET /wham/usage
                            alt 429 / 5xx / mạng
                                Note over W3: Ghi auto-prime.log, tiếp tục poll nếu còn budget 125s
                            else 401 / 403 không phục hồi được
                                W3-->>UI: Hạ needs-login + snapshot-changed + prime-now-done(kind=error) + break
                            else Anchored hoặc 2 lần liên tiếp cùng reset_at tương lai
                                W3->>W1: WRK-01(trigger=prime_confirm, force=true)
                                W3-->>UI: Emit prime-now-done(kind=success) + break loop
                            end
                        end
                        opt Hết budget 125s chưa neo mốc
                            W3->>W1: WRK-01(trigger=prime_confirm, force=true)
                            W3-->>UI: Emit prime-now-done(kind=info)
                        end
                    else Retry 401 / 403
                        W3-->>UI: Hạ needs-login + Emit snapshot-changed + prime-now-done(kind=error)
                    else Retry 400 / 404 / 422
                        W3-->>UI: Emit prime-now-done(kind=error)
                    else Retry 429 / 5xx / mạng
                        W3-->>UI: Đặt coolingDown 60s + Emit snapshot-changed + prime-now-done(kind=error)
                    end
                else needs_login
                    W3-->>UI: Hạ needs-login + Emit snapshot-changed + prime-now-done(kind=error)
                else transient_error
                    W3-->>UI: Đặt coolingDown 60s + Emit snapshot-changed + prime-now-done(kind=error)
                end
            else 401 (isDefault hoặc !autoRefresh) hoặc 403 lần đầu
                W3-->>UI: Hạ needs-login + Emit snapshot-changed + prime-now-done(kind=error)
            else 400 / 404 / 422
                W3-->>UI: Emit prime-now-done(kind=error)
            else 429 / 5xx / mạng
                W3-->>UI: Đặt coolingDown 60s + Emit snapshot-changed + prime-now-done(kind=error)
            else D3 200 OK
                loop D4: Tối đa 12 lần × 10s (budget 125s)
                    W3->>Up: GET /wham/usage
                    alt 429 / 5xx / mạng
                        Note over W3: Ghi auto-prime.log, tiếp tục poll nếu còn budget 125s
                    else 401 / 403 không phục hồi được
                        W3-->>UI: Hạ needs-login + snapshot-changed + prime-now-done(kind=error) + break
                    else Anchored hoặc 2 lần liên tiếp cùng reset_at tương lai
                        W3->>W1: WRK-01(trigger=prime_confirm, force=true)
                        W3-->>UI: Emit prime-now-done(kind=success) + break loop
                    end
                end
                opt Hết budget 125s chưa neo mốc
                    W3->>W1: WRK-01(trigger=prime_confirm, force=true)
                    W3-->>UI: Emit prime-now-done(kind=info)
                end
            end
        end
    end
    Note over W3: Giải phóng AtomicBool qua RAII Guard
```

---

## 4. `WRK-04` — OAuth Login Watchers (Codex + Antigravity) & Orphan Dir Scanner

| Trường | Giá trị |
|---|---|
| Worker ID | `WRK-04` |
| Runtime | Tác vụ nền chạy từ `CMD-06`/`CMD-07`, `CMD-20`/`CMD-21`, `CMD-24`/`CMD-25` |
| Sở hữu Lock | `CodexLoginLock` và `AgyAuthLock` do `CMD-06` / `CMD-20` giành trước khi spawn `WRK-04`. **Duy nhất `WRK-04`** thực thi dọn dẹp (dừng tiến trình con, kiểm tra `agy login --status` hoặc gỡ junction, ghi `state.json`, phát `*-login-done` kèm `previousAccountId` + `snapshot-changed`) và nhả khóa qua RAII Guard khi hoàn tất, timeout hoặc nhận tín hiệu hủy từ `CMD-07` / `CMD-21` (`CMD-07`/`CMD-21` chỉ gửi tín hiệu hủy và chờ `WRK-04` hoàn tất tối đa `2s`). |

### 4.1. Luồng Antigravity Login Watcher (`CMD-20` / `CMD-21`)
1. `CMD-20` đã giành `AgyAuthLock` và sao lưu DPAPI cho phiên đang chạy (nếu có, ghi nhận `previousAccountId`). `WRK-04` nhận `AgyLoginWatchJob { pendingId, mode: "add_new" | "reauth", accountId?, previousAccountId, timeoutSeconds: 180 }`.
2. Kiểm tra `agy login --status`: chỉ chạy `agy logout` (`CREATE_NO_WINDOW`, `timeout 15s`) khi hiện tại đang có phiên đăng nhập (bỏ qua lỗi nếu đã logout từ trước; nếu `agy logout` thất bại khi còn phiên → phát `agy-login-done(status: "error", accountId: null, previousAccountId, errorCode: "ERR_UPSTREAM", message: "...")` và nhả khóa). Cập nhật `activeAntigravityAccountId = null`, lưu `state.json` và phát ngay `snapshot-changed`.
3. Khởi chạy `agy login`. Lặp mỗi `2 giây` tối đa `180s`:
   - Nếu nhận tín hiệu `CMD-21` Cancel → dừng tiến trình con, kiểm tra `agy login --status` (chỉ đặt `activeAntigravityAccountId = null` nếu phiên ngoài thực sự đã đăng xuất), lưu `state.json`, phát `snapshot-changed` + `agy-login-done(status: "cancelled", accountId: null, previousAccountId, errorCode: null, message: "Login cancelled")`, dựng lại Tray và nhả `AgyAuthLock`.
   - Nếu hết `180s` → dừng tiến trình con, **lưu bền `activeAntigravityAccountId = null` xuống `state.json`**, phát `snapshot-changed` + `agy-login-done(status: "error", accountId: null, previousAccountId, errorCode: "ERR_UPSTREAM", message: "Login timed out after 180s")`, nhả lock.
   - Chạy `agy login --status`: nếu exit `!= 0` → ngủ `2s` rồi **tiếp tục vòng lặp**.
   - Nếu trả về `{newEmail}` (`email = newEmail.trim().toLowerCase()`):
     - Gọi `CredReadW("gemini:antigravity-unified")` (lỗi → lưu `activeAntigravityAccountId = null`, phát `snapshot-changed` + `agy-login-done(status: "error", accountId: null, previousAccountId, errorCode: "ERR_CREDENTIAL_STORE", message: "...")`, nhả lock).
     - **Kiểm tra khớp email khi `mode == "reauth"`:**
       - Luôn bảo toàn phiên mới `{email}` bằng cách upsert `cred.dpapi` vào bản ghi tương ứng `{email}` (tạo mới với `id: agy_{8hex}`, `lastUsedAt: now` nếu `{email}` chưa có) và gán `activeAntigravityAccountId = synced.id` (nếu `reauth` đúng email mục tiêu → khôi phục trạng thái `active`, chạy phụ `agy usage --json` — nếu lệnh phụ này lỗi chỉ ghi `quota.error` mà vẫn giữ kết quả đăng nhập thành công — phát `snapshot-changed` + `agy-login-done(status: "success", accountId: synced.id, previousAccountId, errorCode: null, message: "...")`).
       - **Nếu `mode == "reauth"` nhưng `{email} != targetAccount.email`:** không ghi đè DPAPI của `targetAccount` (tránh làm hỏng `targetAccount/cred.dpapi`), lưu `synced` mới kèm `activeAntigravityAccountId = synced.id`, chạy phụ `agy usage --json`, phát `snapshot-changed` + **`agy-login-done(status: "error", accountId: targetAccount.id, previousAccountId, errorCode: "ERR_CONFLICT", message: "...")`** để UI báo `MSG28`!
     - Với `mode == "add_new"`: upsert theo `email`, chạy phụ `agy usage --json` (lỗi đọc quota chỉ ghi `quota.error`, không làm fail kết quả login), lưu `state.json`, phát `snapshot-changed` + `agy-login-done(status: "success", accountId: synced.id, previousAccountId, errorCode: null, message: "...")`, dựng Tray, nhả lock.

### 4.2. Luồng Codex OAuth Login Watcher (`CMD-06` / `CMD-07`)
1. `CMD-06` đã validate input + CLI trước khi giành `CodexLoginLock` và khởi tạo sẵn thư mục cô lập + NTFS Junctions (hoặc thư mục rỗng nếu chưa có đích trong `{userProfile}/.codex`) nếu `new_profile`. `WRK-04` nhận `CodexLoginWatchJob { pendingId, mode: "new_profile" | "relogin", accountId, name?, configDir, timeoutSeconds: 180 }`.
2. Khởi chạy `codex login` với `CODEX_HOME = configDir` (hiển thị console/browser OAuth). Ghi nhận `startedAt`.
3. Lặp mỗi `2 giây` tối đa `180s`:
   - Nếu nhận tín hiệu `CMD-07` Cancel → dừng tiến trình con; nếu `mode == "new_profile"` → gỡ mọi NTFS Junction con **trước khi** xóa thư mục cô lập; phát `snapshot-changed` + `codex-login-done(status: "cancelled", accountId: null, previousAccountId: null, errorCode: null, message: "Login cancelled")`, nhả `CodexLoginLock`.
   - Nếu hết `180s` HOẶC (**chỉ khi tiến trình con `codex login` đã tự thoát trước `180s`** mà `exit != 0` hoặc `{configDir}/auth.json` không hợp lệ hay `mode == "relogin" && authModifiedAt < startedAt`) → dừng tiến trình con (nếu còn); nếu `mode == "new_profile"` → gỡ junction & xóa thư mục cô lập; phát `snapshot-changed` + `codex-login-done(status: "error", accountId: null, previousAccountId: null, errorCode: "ERR_UPSTREAM", message: "...")`, nhả `CodexLoginLock`.
   - Điều kiện hoàn tất an toàn: `{configDir}/auth.json` tồn tại, parse hợp lệ `tokens.access_token`, VÀ **`(mode == "new_profile" || authModifiedAt >= startedAt)`** (không dùng exit `0` đơn lẻ cho `relogin` để tránh đọc nhầm token cũ).
   - Khi đạt điều kiện: đọc offline `{configDir}/auth.json` để trích `email` từ JWT (`id_token` ưu tiên trước `access_token`), thêm mới `CodexAccount` (`order = max + 1`, `poolEnabled = true`, gắn `email`) hoặc phục hồi `accountId` khỏi `needs-login` (cập nhật `email` nếu có), xóa RAM `errored`/`cooldowns`, cập nhật `servingAccountId` nếu Proxy đang `running`, lưu nguyên tử `state.json`, kích hoạt **`WRK-01` (`trigger: "account_added", accountId, force: true, discoverModels: mode == "new_profile"`)**, phát `snapshot-changed` + `codex-login-done(status: "success", accountId, previousAccountId: null, errorCode: null, message: "...")`, dựng Tray, nhả `CodexLoginLock`.

### 4.3. Bộ Quét & Dọn Thư Mục Rác (`Orphan Dir Scanner`)
- Quét cấp 1 `{appData}/accounts/codex/` và `{appData}/accounts/antigravity/` tìm mọi thư mục có tên không thuộc `state.json`, đồng thời **bỏ qua hoàn toàn thư mục đang được giữ bởi `CodexLoginLock` (`mode: "new_profile"`)**.
- Kiểm tra `modifiedTime < 15 phút` trên **cả chính thư mục orphan gốc lẫn đệ quy mọi tệp/thư mục con thật bên trong**, nhưng **tuyệt đối không đi theo NTFS Junction / Reparse Point** khi tính `sizeBytes` và `inUse`.

### 4.4. Sơ đồ Luồng `WRK-04` Antigravity Login Watcher (Khớp 1-1 với Mục 4.1)

```mermaid
sequenceDiagram
    participant CMD as CMD-20 / CMD-21
    participant W4 as WRK-04 Login Watcher
    participant CLI as agy CLI
    participant Vault as Windows Credential Manager
    participant State as state.json & UI

    CMD->>W4: AgyLoginWatchJob(pendingId, mode, accountId?, previousAccountId, 180s)
    W4->>CLI: agy login --status -> agy logout (nếu đang có phiên)
    alt agy logout lỗi
        W4-->>State: Emit agy-login-done(error, ERR_UPSTREAM, previousAccountId) + Nhả AgyAuthLock
    else Sẵn sàng login mới
        W4->>CLI: Spawn agy login (OAuth Google)
        loop Poll mỗi 2s tối đa 180s
            alt Nhận tín hiệu CMD-21 Cancel
                W4->>CLI: Dừng agy login & check agy login --status
                W4->>State: Đặt active = null nếu đã logout + Emit snapshot-changed + agy-login-done(cancelled, previousAccountId) + break
            else Đã quá 180s
                W4->>CLI: Dừng agy login
                W4->>State: Lưu active = null + Emit snapshot-changed + agy-login-done(error, ERR_UPSTREAM, previousAccountId) + break
            else Kiểm tra agy login --status
                W4->>CLI: agy login --status
                alt Signed in (newEmail)
                    W4->>Vault: CredReadW(gemini:antigravity-unified)
                    alt CredReadW lỗi
                        W4->>State: Lưu active = null + Emit snapshot-changed + agy-login-done(error, ERR_CREDENTIAL_STORE, previousAccountId) + break
                    else CredReadW OK
                        alt mode == reauth & newEmail != targetAccount.email
                            W4->>State: Auto-capture newEmail làm active, giữ nguyên target DPAPI
                            W4-->>State: Emit snapshot-changed + agy-login-done(error, ERR_CONFLICT, previousAccountId) + break
                        else add_new hoặc reauth khớp email
                            W4->>State: Mã hóa DPAPI, upsert theo email/accountId, agy usage --json
                            W4-->>State: Lưu state.json + Emit snapshot-changed + agy-login-done(success, previousAccountId) + break
                        end
                    end
                else Chưa đăng nhập (exit != 0)
                    Note over W4: Ngủ 2s rồi tiếp tục vòng lặp
                end
            end
        end
    end
    Note over W4: WRK-04 giải phóng AgyAuthLock qua RAII Guard
```

### 4.5. Sơ đồ Luồng `WRK-04` Codex OAuth Login Watcher (Khớp 1-1 với Mục 4.2)

```mermaid
sequenceDiagram
    participant CMD as CMD-06 / CMD-07
    participant W4 as WRK-04 Codex Watcher
    participant FS as Isolated Profile & Junctions
    participant CLI as codex login (CODEX_HOME)
    participant State as state.json, WRK-01 & UI

    CMD->>W4: CodexLoginWatchJob(pendingId, mode, accountId, configDir, 180s)
    W4->>CLI: Spawn codex login (ghi nhận startedAt)
    loop Poll mỗi 2s tối đa 180s
        alt Nhận tín hiệu CMD-07 Cancel
            W4->>CLI: Dừng tiến trình con codex login
            opt mode == new_profile
                W4->>FS: Gỡ NTFS Junctions rồi xóa configDir
            end
            W4-->>State: Emit snapshot-changed + codex-login-done(cancelled) + break
        else Đã quá 180s hoặc codex login thoát sớm không có auth.json hợp lệ
            W4->>CLI: Dừng tiến trình con (nếu còn)
            opt mode == new_profile
                W4->>FS: Gỡ NTFS Junctions rồi xóa configDir
            end
            W4-->>State: Emit snapshot-changed + codex-login-done(error, ERR_UPSTREAM) + break
        else auth.json hợp lệ & (new_profile hoặc authModifiedAt >= startedAt)
            W4->>State: Lưu state.json, cập nhật servingAccountId nếu Proxy running
            W4->>State: Kích hoạt WRK-01(trigger=account_added, discoverModels)
            W4-->>State: Emit snapshot-changed + codex-login-done(success, accountId) + break
        end
    end
    Note over W4: WRK-04 giải phóng CodexLoginLock qua RAII Guard
```

---

## 5. Vận hành Codex: WRK-05..07

Bổ sung ngày 17/12/2026 theo yêu cầu triển khai plan Switcher Ops. Các giới hạn và chính sách dưới đây là mặc định triển khai; phần này bổ sung hợp đồng cũ, giữ nguyên Fill-first, API HTTP và cơ chế cô lập profile.

Runtime Rust/Tokio chạy dưới tài khoản Windows hiện tại và tiếp tục khi thu xuống khay. Không tạo Windows Task, đánh thức máy, chạy dịch vụ sau khi thoát app, gửi telemetry lên máy chủ hoặc dùng DLQ bên ngoài. Hợp đồng chung nằm ở [API Mục 4](api.md#4-vận-hành-codex-cmd-2836-và-telemetry); thao tác người dùng nằm ở [UI Mục 7](ui.md#7-vận-hành-codex-ui-win-0507).

### 5.1. WRK-05 · Lịch đánh thức cửa sổ 5 giờ

- Rule mặc định tắt. Kiểm tra mỗi 15 giây. Tính Occurrence theo đồng hồ địa phương. Chỉ nhận lịch đã bật trước phút đến hạn khi app chạy liên tục trong phút đó, kể cả khi proxy dừng thủ công vì Prime gọi trực tiếp. Không chạy bù sau sleep, khởi động, đổi giờ hay offline. Với rule hiện hành khi khởi động hoặc resume, giờ đã qua hôm nay chưa có Run được hiển thị là skipped/missed, không suy diễn hôm qua. Giờ DST bị bỏ ghi missed tại phút hợp lệ kế tiếp, giờ lặp chỉ nhận lần đầu. Đổi múi giờ tính lại tương lai, giữ khóa ngày địa phương. Rule mới hoặc sửa chỉ có hiệu lực từ phút kế tiếp, không tạo lượt quá khứ cho ngày tạo/sửa. Lưu effectiveFrom UTC cùng rule, giữ nguyên khi nội dung không đổi.
- Trong transaction kiểm tra revision và chèn Run queued theo UNIQUE của API, trùng bỏ qua. FIFO theo dueAt rồi accountId, một lượt đồng thời. Lượt đã nhận đúng hạn được bắt đầu trong 5 phút, quá hạn skipped/expired. Sửa, tắt, xóa rule hoặc tài khoản làm vô hiệu lượt chưa gửi của phiên bản cũ. CAS từng chuyển trạng thái, không giữ transaction lúc I/O. Kho ghi lỗi thì không gửi. Kiểm tra lại rule kể cả effectiveFrom, tài khoản và trạng thái ngay trước khi cam kết gửi. Sau cam kết, chỉnh lịch chỉ ảnh hưởng lượt sau.
- queued → checking dưới PrimeLockGuard dùng chung CMD-11. Bận thì skipped/busy. Bỏ qua nếu recovery đang checking hoặc degraded, slot đang phục vụ, pool tắt, cần login, lỗi, bị khóa tuần, cooldown hoặc bị xóa. Kiểm tra lại qua D1/D2 của WRK-03. Cần quota mới thành công, phần tuần dương và vượt ngưỡng khóa nếu bật, 5h trên ngưỡng failover, cả hai phần trăm xác định. Chỉ nhận Primeable có 100% hoặc resetAt hợp lệ đã qua. Còn lại skipped với reason recovery, serving, paused, login, locked, cooldown, removed, changed, exhausted, active hoặc unknown. Không gửi khi dữ liệu mơ hồ. Không đổi thứ tự pool hay tự mở khóa.
- Lỗi tạm thời trước gửi → failed/preflight. CMD-36 chỉ cho failed/preflight trong 5 phút tính từ dueAt, chưa claim, rule và slot còn hợp lệ, retryCount=0. CAS tăng lên 1 rồi queued và kiểm tra lại toàn bộ. Hết hạn hoặc đã retry thì retryable=false. Không tự thử lại.
- checking → sending bằng ghi bền claimAt trước D3. Chỉ gửi một request tối thiểu đến đúng slot, sentAt đánh dấu bắt đầu thử gửi, không khẳng định provider nhận được. Tắt retry D3 kể cả 401 cho lịch. Không đổi Prime thủ công. HTTP từ chối → failed/http, không gửi lại. 2xx → verifying → confirmed chỉ nếu D4 quan sát cửa sổ mới có resetAt tương lai khác trước và quota giảm. Nếu quan sát không đủ, đứt mạng sau claim hoặc crash khi sending/verifying → unconfirmed, chỉ cho đọc lại quota. Không tự phát lại. Timeout toàn lượt 180 giây, D3 tối đa 60 giây, D4 theo giới hạn WRK-03 trong ngân sách còn lại. Timeout trước claim là failed/preflight. Mở lại app đánh dấu queued/checking cũ skipped/interrupted, sau claim unconfirmed. Ghi finishedAt và reason cho trạng thái cuối, nhả khóa mọi nhánh, phát ops-changed(today). Quota cập nhật theo WRK-01, không hồi sinh slot đã xóa.

Với phút DST không tồn tại, dueAt là UTC của phút hợp lệ kế tiếp, localDate và minute giữ giờ lịch gốc để chống trùng. Lượt này luôn skipped/missed. Khi offline hoặc sleep làm gián đoạn lượt queued/checking chưa claim, CAS sang skipped/interrupted, retryable=false. Khi claim đã thắng CAS thì áp dụng quy tắc sau claim. Lượt chưa nhận bị lỡ theo chính sách missed.

### 5.2. WRK-06 · Phục hồi và chẩn đoán

Resume, mạng chuyển offline → online hoặc timer trễ trên 60 giây kích hoạt một đợt. Gộp tín hiệu trong 10 giây, single-flight, bỏ tín hiệu trùng khi chạy. Khi offline hủy lượt lịch chưa claim, đặt degraded. Giữ trạng thái mong muốn chạy proxy theo thao tác Start/Stop mới nhất, khởi tạo từ autoStartProxy. checking tạm dừng wakeup, không hủy stream hay gửi lại request người dùng.

1. Kiểm tra listener do app sở hữu và GET /health loopback (3 giây). Nếu cần chạy và thiếu listener thì thử bind lại qua logic CMD-14 tối đa một lần mỗi đợt sau khi kiểm tra ý định mới nhất. Port do app khác giữ → degraded, không kill hay gửi khóa. Proxy bị dừng chủ động thì bỏ bước bind.
2. Khi có mạng, dùng WRK-01 đọc quota pool, không ép vượt Retry-After, giữ cache có đánh dấu cũ. Chờ lượt đang chạy nếu đã bắt đầu sau resume. Kết quả cũ hơn lần đọc đã commit bị bỏ qua. restored khi proxy đúng ý định và có ít nhất một slot hợp lệ vừa đọc thành công. Pool rỗng hoặc không có slot sẵn sàng → degraded. Tick WRK-01 sau đó có thể chuyển restored nếu đủ điều kiện sức khỏe. Trạng thái idle trước lần phục hồi đầu tiên.
3. Tối đa 3 lần kiểm tra mỗi đợt (lần đầu, đợi 5 rồi 20 giây sau lỗi mạng hoặc 5xx), mỗi lần chờ tối đa 30 giây. Không khởi chạy lượt quota chồng nhau nếu quá hạn. Lỗi cấu hình, auth, port, 429 dừng retry cho thành phần đó. Hết ngân sách → degraded và Alert. Không tự sinh đợt mới từ lỗi. Khi phục hồi chỉ tiếp tục lịch tương lai.

CMD-30 chạy theo yêu cầu, không bind, không gửi prompt. Mỗi bước tối đa 5 giây, một báo cáo đồng thời. Step.key lần lượt cli (phát hiện và version Codex), profile (parse cục bộ slot chỉ định hoặc serving), proxy (listener và health), models (GET /v1/models với khóa nội bộ chỉ khi listener thuộc app), client (đối chiếu endpoint và kiểu xác thực do người dùng tự kiểm tra qua hướng dẫn Synara). status pass, fail, skipped hoặc manual. client luôn manual, không khẳng định kết nối end-to-end. Thiếu tiền đề thì skipped, vẫn chạy bước độc lập. code thuộc missing, invalid, stopped, occupied, unauthorized, timeout, unreachable hoặc null. Không lấy body lỗi. Phát ops-changed(diagnostics) khi cập nhật kết quả, không tự chạy lại do event.

Alert theo [UI Mục 7.2.III](ui.md#7-vận-hành-codex-ui-win-0507), khóa theo kind và accountId hoặc runId, chỉ phát khi chuyển sang sự cố. Đóng khi hết lỗi, lượt không còn retryable thì đổi hành động thành xem chi tiết. Tối đa một thông báo hệ điều hành mỗi nhóm trong 15 phút, gộp vào Today khi bị hạn chế.

### 5.3. WRK-07 · Telemetry

- Proxy gán requestId, epoch khi nhận và ordinal từ 1 mỗi lần gửi. Đọc usage JSON hoặc frame SSE hoàn chỉnh tại usage hoặc response.usage. Chọn snapshot cuối hợp lệ từng attempt, không cộng dồn frame lặp. Chỉ tính usage cuối đã xác nhận. Stream đứt thiếu số cuối thì complete=false, số đếm không xác nhận là null. Ánh xạ input_tokens/prompt_tokens, output_tokens/completion_tokens, input_tokens_details.cached_tokens/cached_input_tokens/prompt_tokens_details.cached_tokens theo thứ tự ưu tiên. Sai kiểu, âm, vượt u64 hoặc C>I loại trường sai. Không chuyển thiếu thành 0. Không thay đổi dữ liệu chuyển tiếp và bộ đếm legacy.
- Sinh sessionTag bằng HMAC-SHA256 với khóa ngẫu nhiên chỉ trong RAM mỗi lần chạy. Chỉ dùng ID phiên rõ ràng từ các header session hoặc metadata theo proxy, trim 1..256 byte, mâu thuẫn thì bỏ. Không lưu khóa, ID thật hoặc hash nội dung. Khi có request cùng tag/model chồng lấn, đánh dấu cả nhóm không được ghép và cắt chuỗi. Mất mẫu hoặc đổi epoch cũng cắt chuỗi.
- Kết thúc kể cả cancel tạo bản ghi đóng duy nhất RequestFinal gồm requests và attempts theo API. Hàng đợi RAM 1024 bản ghi, không đợi đĩa trên đường proxy. Cùng luồng nhận FailoverEvent cho serving và quota_samples 200 OK. Gom tối đa 100 bản ghi hoặc 1 giây, transaction chống trùng PK, ghi session switch cùng request sau, chỉ khi insert mới. Tính Stats theo API. Bỏ item cũ khi epoch đổi. Khi đầy, lỗi ghi hoặc crash có thể mất phần chưa flush. Đánh dấu partial, cắt ghép phiên, ghi partialSince khi kho hoạt động lại. Đánh dấu phiên app đang chạy khi mở, xóa dấu sau flush lúc quit (tối đa 2 giây), lần mở sau thấy dấu thì báo partial. Retry ghi busy một lần sau 100 ms. Kho hỏng không reset tự động. Ưu tiên ghi lịch, proxy vẫn phục vụ. Không ghi dữ liệu thô ra log.

Mọi item mang epoch từ lúc phát sinh, kể cả bản chiếu FailoverEvent chỉ gồm ID slot, reason và timestamp, và quota_samples. Công việc bất đồng bộ kế thừa epoch khi bắt đầu. Writer kiểm tra lại epoch trong transaction ngay trước insert, loại cả bản ghi dẫn xuất nếu khác. CMD-34 và writer tuần tự hóa qua cùng writer, đồng bộ epoch RAM trước khi nhận việc mới.

Hạn retry là khoảng nửa mở từ dueAt đến trước dueAt + 5 phút, không cắt tại nửa đêm. Mỗi switch serving được gán Switch.id một lần trước enqueue, giữ nguyên khi thử ghi lại.

### 5.4. Trình tự một lượt

```mermaid
sequenceDiagram
  participant S as WRK-05
  participant D as Kho
  participant P as Prime
  S->>D: Nhận Occurrence duy nhất
  alt Trùng hoặc kho lỗi
    D-->>S: Không gửi
  else Có Run
    S->>P: Kiểm tra điều kiện và D1 D2
    alt Không đủ điều kiện hoặc lỗi trước gửi
      S->>D: skipped hoặc failed
    else Đủ điều kiện
      S->>D: CAS claimAt
      opt Claim thành công
        S->>P: D3 một lần và D4 nếu 2xx
        S->>D: confirmed hoặc failed hoặc unconfirmed
      end
    end
  end
```

---

## 6. Recovery LAN & Đồng bộ `lastUsedAt` Nhiều API Key (CR 18/12/2026)

Bổ sung ngày 18/12/2026 theo Change Request đã duyệt (mở rộng [WRK-06](#52-wrk-06--phục-hồi-và-chẩn-đoán) và worker flush `lastUsedAt`) cho cơ chế kiểm tra listener khi Proxy chạy chế độ loopback hoặc LAN, làm mới danh sách IP LAN khi phục hồi mạng, và mở rộng tác vụ nền `60s` / shutdown flush ghi `lastUsedAt` của `proxyConfig.extraKeys[]` mà không làm hồi sinh key đã bị xóa.

> Đồng bộ 1-1 với [API Mục 5](api.md#5-mở-port-lan--quản-lý-nhiều-api-key-cmd-3741-option-k2--cr-18122026) và [UI Mục 8](ui.md#8-mở-port-lan--quản-lý-nhiều-api-key-cr-18122026).

### 6.1. Cập nhật `WRK-06` — Phục hồi kết nối & Chẩn đoán khi Bật LAN

#### I. Kiểm tra Quyền sở hữu Listener (`owns_listener`) & Nhánh `/health`
- Thay thế kiểm tra cứng loopback (`127.0.0.1`) bằng **`owns_listener(port, allow_lan)`**:
  - Xác nhận handle listener trong RAM đang giữ chính xác cặp `(expected_bind_ip, port)` với `expected_bind_ip = 0.0.0.0` khi `allowLan == true` hoặc `127.0.0.1` khi `allowLan == false`, đồng thời task `axum::serve` vẫn đang sống (`!is_finished()`).
  - Cả **Recovery (`WRK-06`)** lẫn **Diagnostics (`CMD-30`)** tiếp tục dùng kiểm tra nội bộ qua `GET http://127.0.0.1:{port}/health` và `GET http://127.0.0.1:{port}/v1/models` (đọc plaintext Primary Key từ RAM `key_ram.api_key_secret` đã được cập nhật nguyên tử dưới cùng write-lock `key_ram` trong `rotate_key_lock` với `CMD-18`, kèm retry `1` lần trong hạn `5s` nếu `CMD-18` vừa xoay khóa gây `401`, và tự động `zeroize` bản clone `api_key_secret` tạm trong `DiagnosticContext` qua `Drop` ngay sau khi hoàn tất kiểm tra) — hoạt động đồng nhất trên cả listener `127.0.0.1:{port}` lẫn `0.0.0.0:{port}`.
  - **Khi `proxy_intent.desired == false`:** tuyệt đối **bỏ qua bước bind** ([WRK-06 Mục 5.2](#52-wrk-06--phục-hồi-và-chẩn-đoán)). Nếu `!owns_listener(port, allow_lan)` → coi Proxy là `Healthy` (đúng ý định dừng) và đi tiếp sang bước đọc quota `WRK-01` → chỉ `restored` nếu pool có ít nhất `1` slot hợp lệ; nếu `owns_listener` vẫn còn `true` tạm thời trong lúc `CMD-15` đang thực hiện đóng listener (`<= 3s`) → đánh dấu `Retryable` (không tự ý kill hay bind lại, thử lại theo nhịp `5s`, `20s`, hết ngân sách mới đặt `degraded` + Alert).
  - **Khi `proxy_intent.desired == true`:**
    - **Nếu `!owns_listener(port, allow_lan)`:** `WRK-06` đọc `(desired == true, my_epoch)` từ `proxy_intent` (không tự tăng `epoch`) và gọi `recover_proxy_listener` (dùng chung `start_proxy_internal` của `CMD-14`, tối đa `1` lần mỗi đợt). Bên trong `proxy_lifecycle_lock`, hàm **kiểm tra lại `proxy_intent.desired == true && proxy_intent.epoch == my_epoch`** rồi giành `rotate_key_lock`, re-check `proxy_intent` và đọc cấu hình `(allowLan, bindHost, port, extraKeys)` mới nhất từ `state.json` mới nạp khóa (`key_ram`) và bind `(bindHost, port)` — nếu `CMD-15` vừa đổi `proxy_intent` thì thoát sạch không bind (chống TOCTOU hồi sinh listener hay tự mở cổng LAN `0.0.0.0`). Tuyệt đối không gửi HTTP probe qua card mạng LAN ngoài loopback và không tự kill tiến trình khác. Nếu bind/vault lỗi → `Terminal` (`degraded` + Alert). Sau khi `recover_proxy_listener` hoàn tất (hoặc phát hiện `proxy_intent` vừa đổi sang `desired == false`), **đánh giá lại toàn bộ nhánh `proxy_health`**: nếu `proxy_intent.desired == false` thì thoát theo quy tắc `desired == false` ở trên; nếu còn `desired == true` thì **đọc lại `(port, allow_lan)` hiện hành từ `lan_state`** (phòng trường hợp `CMD-23` vừa đổi cổng ngay trước khi `recover_proxy_listener` giành `proxy_lifecycle_lock`) rồi mới gọi `GET http://127.0.0.1:{port}/health` (`3s`): `2xx` → `Healthy` (đọc quota `WRK-01` → `restored` khi pool có ít nhất `1` slot hợp lệ), `5xx`/lỗi mạng/timeout → `Retryable` (tối đa 3 lần `5s`/`20s`), `4xx` khác → `Terminal` (`degraded` + Alert).
    - **Nếu `owns_listener(port, allow_lan) == true`:** gọi `GET http://127.0.0.1:{port}/health` (timeout `3s`): `2xx` → `Healthy` (chuyển sang bước đọc quota `WRK-01` → `restored` khi pool có ít nhất `1` slot hợp lệ); `5xx` hoặc lỗi mạng/timeout → `Retryable` (không kill hay rebind đè listener đang sở hữu; thử lại tối đa 3 lần theo nhịp `5s`, `20s`, hết ngân sách đặt `degraded` + Alert); phản hồi `4xx` khác → `Terminal` (dừng retry, đặt `degraded` + Alert).

#### II. Làm mới Tập Địa chỉ LAN Cho phép (`allowed_lan_ips`) khi Phục hồi
- Khi `WRK-06` chạy đợt phục hồi (do Windows Resume, mạng chuyển `offline -> online`, hoặc trễ timer > `60s`):
  1. Trước bước kiểm tra listener, nếu `allowLan == true`, ghi nhận **`scan_started_at = Instant::now()` ngay TRƯỚC khi quét** tập IPv4 RFC 1918 đang hoạt động trên các adapter `IfOperStatusUp` của máy ngoài khóa RAM (cùng cặp `(allow_lan, port)` lúc quét); sau đó giành **write-lock `lan_state`** để kiểm tra **`lan_state.allow_lan == true && lan_state.port == scanned_port && lan_state.last_scan.map_or(true, |prev| scan_started_at >= prev)`** rồi mới cập nhật `allowed_lan_ips`, `lanBaseUrls` và `last_scan = Some(scan_started_at)` (tính cờ `lan_urls_changed`), **nhả write-lock `lan_state` TRƯỚC khi** gọi `build_app_snapshot` hay phát `snapshot-changed` (chống self-deadlock `RwLock` và tránh ghi đè kết quả quét mới hơn từ `CMD-23` hoặc đường khác).
  2. Chỉ sau khi đã nhả write-lock `lan_state`, nếu `lan_urls_changed == true`, phát sự kiện `snapshot-changed` tới Frontend UI (debounce sạch) để `UI-WIN-01` và `UI-WIN-03` cập nhật danh sách URL mới nhất.
  3. Lược đồ phản hồi `Step { key, status, code, at }` của `CMD-30` giữ nguyên cấu trúc hiện tại, không làm gãy contract Ops IPC; bước `proxy` dựa vào `owns_listener(port, allow_lan)` và `GET http://127.0.0.1:{port}/health`.

### 6.2. Mở rộng Worker Flush `lastUsedAt` (`60s` & Shutdown) cho `extraKeys[]`

#### I. Nguồn kích hoạt, Đồng bộ RAM Snapshot & Tuần tự hóa Flush (`flush_mutex`)
- Trên đường request HTTP Proxy (`API-PROXY-01..07`), khi xác thực thành công bằng một key phụ (`keyId`), Proxy chỉ cập nhật timestamp `lastUsedAt` vào map RAM `extra_key_last_used: Map<KeyId, DateTime<Utc>>` dưới khóa ngắn (tuyệt đối không chạm đĩa hay DPAPI trong handler HTTP).
- Để UI `ProxyKeysModal` (`Last used`) luôn phản ánh tức thì thời điểm dùng mới nhất ngay giữa các chu kỳ `60s`, hàm dựng `build_app_snapshot` ([API Mục 5.1.II](api.md#51-hợp-đồng-lệnh-ipc--thứ-tự-khóa-đồng-bộ)) hợp nhất trực tiếp `extra_key_last_used` với giá trị lưu trong `state.json`.
- Định kỳ mỗi **`60s`** (cùng task nền ghi `codexAccounts[].lastUsedAt`) và trong luồng **thoát ứng dụng cleanly (`CMD-26 quit_app`)**, worker nền thực hiện một lượt hợp nhất xuống `state.json`.
- **Tuần tự hóa flush giữa task `60s` và `CMD-26 quit_app`:** cả hai nhánh đều phải giành **`flush_mutex`** (nằm ngoài `STATE_IO_LOCK`) để `CMD-26 quit_app` chờ lượt flush `60s` đang ghi dở kết thúc hoàn toàn `MoveFileExW` trước khi ứng dụng thoát, tránh mất các bản ghi vừa rút khỏi RAM.

#### II. Hợp nhất Dưới Khóa Ngắn (`Merge-Under-Lock`) & Chống Hồi sinh Key Đã Xóa (`CMD-41`)
1. Dưới `flush_mutex`, **sao chụp (snapshot)** các bản ghi pending `(accountId, flushed_ts)` của `codexAccounts` và `(keyId, flushed_ts)` của `extraKeys` trong RAM mà **giữ nguyên bản sao RAM suốt thời gian ghi đĩa** để `CMD-02` gọi đúng khoảnh khắc giữa chừng không bị nhấp nháy ngược về `Last used` cũ.
2. Tuân theo đúng thứ tự khóa trong [API Mục 5.1.I](api.md#51-hợp-đồng-lệnh-ipc--thứ-tự-khóa-đồng-bộ): giành **`STATE_IO_LOCK`** ngắn hạn (tuyệt đối không gọi I/O mạng hay DPAPI trong lúc giữ lock), đọc bản `state.json` mới nhất trên đĩa.
3. Với mỗi `(keyId, flushed_ts)` trong bản sao chụp của `extraKeys`:
   - Kiểm tra `keyId` **vẫn còn tồn tại** trong `state.json.proxyConfig.extraKeys[]`. Nếu đã bị `CMD-41` (`delete_proxy_extra_key`) xóa trong lúc chờ chu kỳ flush → ghi nhận vào danh sách `removed_ids` để dọn khỏi RAM và **bỏ qua hoàn toàn**, tuyệt đối không tạo lại hay báo lỗi.
   - Chỉ cập nhật `lastUsedAt` khi `existing.lastUsedAt == null` hoặc sau khi **parse về `DateTime<Utc>`** thỏa `flushed_utc > existing_utc` (tuyệt đối không so sánh chuỗi thuần để tránh sai khác định dạng `.123Z` vs `Z`), đảm bảo đơn điệu thời gian ngay cả ở lần sử dụng đầu tiên.
4. Nếu có ít nhất 1 thay đổi thật ở `codexAccounts` hoặc `extraKeys`, ghi nguyên tử `state.json` qua `MoveFileExW`. **Nhả `STATE_IO_LOCK` ngay sau khi `MoveFileExW` hoàn tất (hoặc ngay sau khi xác nhận không có thay đổi cần ghi)** để tách bạch hoàn toàn khóa đĩa khỏi khóa RAM pending. Tiếp theo (vẫn trong `flush_mutex`): **nếu `MoveFileExW` thành công hoặc không có thay đổi cần ghi**, dưới khóa ngắn trên map RAM pending (`extra_key_last_used`), xóa các mục đã flush thỏa `ram_ts_utc <= flushed_utc` (giữ lại nếu có request HTTP mới hơn ghi xen trong lúc ghi đĩa) và dọn toàn bộ `removed_ids` (những `keyId`/`accountId` không còn trong `state.json`); nếu `MoveFileExW` thất bại → dữ liệu pending vẫn còn nguyên trong RAM để thử lại ở chu kỳ kế tiếp (chỉ dọn `removed_ids` đã bị xóa khỏi `state.json`). Không chạm tới `proxy-keys.dpapi`, không ghi `secret` hoặc `IP` vào `state.json`, `ops.db` hay log.

### 6.3. Sơ đồ Tuần tự Worker LAN & Flush `lastUsedAt`

```mermaid
sequenceDiagram
    participant Net as Timer > 60s / Resume / Online
    participant R as WRK-06 Recovery
    participant RAM as ProxyRuntimeState
    participant UI as Frontend UI
    participant Flush as Background 60s / CMD-26 quit_app
    participant Disk as state.json (STATE_IO_LOCK)

    Net->>R: Kích hoạt đợt phục hồi (debounce 10s, single-flight)
    opt allowLan == true
        R->>RAM: Chụp scan_started_at -> quét adapter IPv4 RFC 1918 -> write-lock lan_state check (>= prev & port) ghi allowed_lan_ips -> NHẢ lock
        opt lan_urls_changed == true
            R-->>UI: Emit snapshot-changed (ngoài write-lock lan_state)
        end
    end
    R->>R: Đọc proxy_intent (desired, my_epoch) & owns_listener(port, allowLan)
    alt proxy_intent.desired == false
        alt owns_listener == false
            R->>R: Bỏ qua bind -> Healthy -> đọc quota WRK-01 (restored nếu pool có >= 1 slot hợp lệ)
        else owns_listener == true (đang đóng dở từ CMD-15)
            R->>R: Bỏ qua bind -> Retryable (đợi tối đa 3 lần 5s/20s; hết ngân sách -> degraded + Alert)
        end
    else proxy_intent.desired == true và !owns_listener
        R->>RAM: Gọi recover_proxy_listener (giữ proxy_lifecycle_lock -> rotate_key_lock re-check desired == true & epoch == my_epoch trước bind)
        alt Bind/vault thất bại
            R->>UI: Terminal -> degraded + Alert (không kill tiến trình khác)
        else Bind thành công hoặc proxy_intent vừa đổi
            R->>R: Đánh giá lại proxy_health (desired == false / đọc port từ lan_state -> GET /health -> WRK-01 / Retryable / Terminal)
        end
    else proxy_intent.desired == true và owns_listener == true
        R->>R: GET http://127.0.0.1:{port}/health (3s)
        alt 2xx OK
            R->>R: Healthy -> đọc quota WRK-01 (restored nếu pool có >= 1 slot hợp lệ)
        else 5xx hoặc timeout/mạng
            R->>R: Retryable (tối đa 3 lần 5s/20s; hết ngân sách -> degraded + Alert)
        else 4xx khác
            R->>UI: Terminal -> degraded + Alert
        end
    end

    Note over Flush,Disk: Chu kỳ 60s hoặc CMD-26 quit_app (giữ flush_mutex ngoài STATE_IO_LOCK)
    Flush->>RAM: Sao chụp pending (keyId, flushed_ts) trong RAM (giữ nguyên map tới khi MoveFileExW xong)
    Flush->>Disk: Dưới STATE_IO_LOCK, đọc state.json mới nhất
    loop Từng (keyId, flushed_ts) trong bản sao chụp
        alt keyId không còn trong state.json.proxyConfig.extraKeys[] (đã CMD-41 xóa)
            Flush->>Flush: Thêm keyId vào removed_ids (không hồi sinh)
        else Còn tồn tại và (existing.lastUsedAt == null || parse_utc(flushed_ts) > parse_utc(existing.lastUsedAt))
            Flush->>Flush: Gán key.lastUsedAt = flushed_ts
        end
    end
    opt Có thay đổi
        Flush->>Disk: MoveFileExW cập nhật state.json nguyên tử
    end
    Flush->>Disk: Nhả STATE_IO_LOCK ngay trước khi chạm map RAM pending
    alt MoveFileExW thành công hoặc không có thay đổi cần ghi
        Flush->>RAM: Xóa pending có ram_ts <= flushed_ts và dọn removed_ids
    else MoveFileExW thất bại
        Flush->>RAM: Giữ nguyên pending để thử lại (chỉ dọn removed_ids)
    end
```
