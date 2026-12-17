# Đặc tả API, Tauri IPC & Local Codex Proxy — AI Switcher (Windows)

Tài liệu đặc tả hợp đồng dữ liệu dùng chung, các lệnh Tauri IPC (`CMD-01..CMD-41`), máy chủ HTTP Local Proxy tương thích OpenAI cho Synara Codex (`API-PROXY-01..API-PROXY-07`), cùng mô hình lưu trữ cục bộ DPAPI / Windows Credential Manager / Windows Registry và SQLite Ops.

---

## 0. Quy ước Kiểu Dùng Chung, Vòng đời Trạng thái & Ma trận Lỗi

### 0.1. Ngữ cảnh Xác thực & Phạm vi Quyền

| Thành phần | Actor được phép | Cơ chế Xác thực & Phạm vi Dữ liệu |
|---|---|---|
| **Tauri IPC (`CMD-01..CMD-27`)** | `Local Desktop User` (tiến trình WebView nội bộ của cửa sổ `main` hoặc `tray`) | Chạy trong phiên Windows của chính người dùng hiện tại (Local AppData / DPAPI `CRYPTPROTECT_UI_FORBIDDEN` gắn user hiện tại / `HKCU`). Không tiếp nhận kết nối mạng ngoài; không áp dụng mô hình đa tenant. |
| **Ops IPC (`CMD-28..CMD-36`)** | `Local Desktop User`, chỉ webview nội bộ `main` | Kiểm tra caller thật trước đọc DTO/dữ liệu và capability main-only; từ chối `tray`, webview từ xa và client HTTP bằng `ERR_UNAUTHORIZED`. |
| **Local Codex Proxy (`API-PROXY-01..07`)** | `Local Synara Client` | Chỉ bind chính xác địa chỉ IPv4 loopback **`127.0.0.1:{port}`** (chặn tuyệt đối `0.0.0.0`, `*:port`, hay host ngoài loopback). Mọi request kiểm tra `Host` header thuộc `127.0.0.1:{port}` hoặc `localhost:{port}` và tắt toàn bộ CORS (`Access-Control-Allow-Origin`) để chống DNS rebinding. Riêng `API-PROXY-02..07` kiểm tra `Authorization: Bearer {secret}` trước: nếu header `Authorization` có mặt mà sai cú pháp hoặc sai khóa thì từ chối ngay **`401 ERR_UNAUTHORIZED`** (tuyệt đối không fallback sang `x-api-key`); chỉ đọc `x-api-key: {secret}` khi header `Authorization` hoàn toàn vắng mặt. Mọi phép so sánh khóa thực hiện hằng thời gian (*constant-time*) với bí mật giải mã từ `proxy-key.dpapi`. |

### 0.2. Danh mục Canonical Schemas (`CamelCase` JSON qua IPC)

| Tên Schema | Trường cốt lõi & Kiểu dữ liệu | Ràng buộc & Quy ước |
|---|---|---|
| `ToolId` | `"codex" \| "antigravity"` | Chỉ hỗ trợ đúng 2 provider |
| `AccountState` | `"idle" \| "active" \| "exhausted" \| "needs-login"` | Trạng thái mức tài khoản (quy tắc chuyển tại Mục 0.3) |
| `PoolMemberRuntimeState` | `"available" \| "exhausted" \| "coolingDown" \| "errored" \| "excluded"` | Trạng thái điều phối nóng tính từ RAM `ProxyRuntimeState` + quota (không ghi đĩa mỗi request HTTP) |
| `QuotaWindow` | `{ label: string, remainingPct: number \| null, resetAt: string \| null }` | `remainingPct` là số thực trong `[0.0, 100.0]`; `resetAt` chuẩn RFC 3339 UTC |
| `AntigravityBucketGroup` | `{ group: "gemini" \| "claude_gpt", title: string, subtitle: string, fiveHour: QuotaWindow, weekly: QuotaWindow }` | Ánh xạ từ `agy usage --json`: `"Gemini Models"` → `group: "gemini"`, `title: "Gemini models"` · `"Claude and GPT models"` → `group: "claude_gpt"`, `title: "Claude & GPT"` · `subtitle` trích ngắn gọn danh sách model từ `description` |
| `QuotaInfo` | `{ fiveHour: QuotaWindow, weekly: QuotaWindow, antigravityBuckets: AntigravityBucketGroup[] \| null, plan: string \| null, resetCreditsAvailable: number \| null, primeAvailable: boolean \| null, rateLimitedUntil: string \| null, updatedAt: string \| null, error: string \| null }` | Khi đọc lỗi tạm thời: giữ nguyên từng cửa sổ có **`resetAt == null \|\| resetAt > now`** kèm `error != null`; cửa sổ nào có `resetAt != null && resetAt <= now` thì xóa về `remainingPct: null, resetAt: null` kèm `error != null` |
| `WeeklyLock` | `{ enabled: boolean, remainingThreshold: number, locked: boolean }` | `remainingThreshold` là số nguyên `[1, 99]` (mặc định `20`). Khóa khi `weekly.remainingPct <= remainingThreshold`, mở khi `> remainingThreshold`. Độc lập với `poolEnabled` |
| `CodexAccount` | `{ id: string, name: string, email: string \| null, plan: string \| null, isDefault: boolean, order: number, state: AccountState, runtimeState: PoolMemberRuntimeState, cooldownUntil: string \| null, poolEnabled: boolean, weeklyLock: WeeklyLock \| null, quota: QuotaInfo \| null, lastUsedAt: string \| null }` | `id` khớp `^[a-zA-Z0-9_-]{1,64}$`; `order` liên tiếp `1..N` (đã loại bỏ cờ `hidden`). `email` là metadata UI cục bộ (mặc định `null`, `default-on-missing`), trích xuất offline từ JWT trong `{configDir}/auth.json` theo thứ tự ưu tiên `id_token["email"]` → `id_token["https://api.openai.com/profile"]["email"]` → `access_token["https://api.openai.com/profile"]["email"]` → `access_token["email"]` (fallback tùy chọn từ khóa `email` cấp đỉnh của `/backend-api/wham/usage`), chuẩn hóa `trim().toAsciiLowerCase()`, chỉ nhận ký tự ASCII in được (`is_ascii_graphic`), tối đa `254` byte, đúng `1` `@`, domain nhãn LDH `[a-z0-9-]` hợp lệ (chặn ký tự điều khiển, khoảng trắng, Bidi/zero-width `Cf` và homograph non-ASCII). **Ranh giới PII:** `email` chỉ dùng hiển thị cục bộ trong `state.json`/`AppSnapshot`, bị ẩn `[REDACTED]` trong `Debug` của `CodexAuthInfo` / `StoredCodexAccount` / `CodexAccount` và tuyệt đối không ghi vào `ops.db`, `api_usage.json`, `auto-prime.log`, `CMD-31` (`prepare_assistance`), `CMD-35` (`export_usage`), hay nội dung Toast Windows. |
| `AntigravityAccount` | `{ id: string, email: string, name: string, initials: string, plan: string \| null, state: AccountState, quota: QuotaInfo \| null, lastUsedAt: string \| null }` | `id` sinh theo định dạng `agy_{8hex}` (khớp `^[a-zA-Z0-9_-]{1,64}$`); `email` chuẩn hóa `trim().toLowerCase()`; `name` mặc định bằng `email` cho tới khi đổi tên qua `CMD-12`; `initials` lấy 2 ký tự chữ/số viết hoa đầu của `name` (hoặc phần trước `@`) |
| `ProxyConfig` | `{ bindHost: "127.0.0.1", port: number, maxBodyBytes: number, failoverRemainingPct: 10 \| 5 \| 0, keyPrefix: string, keyLast4: string }` | `port` thuộc `[1024, 65535]` (mặc định `8783`); `maxBodyBytes` mặc định `67_108_864` (`64 MB`), bội số nguyên của `1_048_576` trong `[2_097_152, 268_435_456]` (`2–256 MB`); `proxy-key.dpapi` được khởi tạo ngay tại `CMD-01` nếu chưa có nên `keyPrefix` (`"aisw_"`) và `keyLast4` luôn khác rỗng |
| `ProxyStatus` | `{ state: "stopped" \| "running" \| "errored", baseUrl: string, servingAccountId: string \| null, servingAccountName: string \| null, error: string \| null }` | `baseUrl` dạng `http://127.0.0.1:{port}/v1`. Chuyển `"errored"` khi `CMD-01`/`CMD-14` bind thất bại hoặc runtime server gặp lỗi socket nghiêm trọng |
| `AppSettings` | `{ autoStartProxy: boolean, autoRefreshCodexOauth: boolean, launchOnStartup: boolean, minimizeToTrayOnClose: boolean }` | Mặc định: `autoStartProxy: true`, `autoRefreshCodexOauth: true`, `launchOnStartup: false`, `minimizeToTrayOnClose: true` |
| `CliSetupInfo` | `{ toolId: ToolId, binaryPath: string \| null, defaultConfigDir: string \| null, detected: boolean, version: string \| null, source: "default" \| "path" \| "manual", latestVersion: string \| null, updateAvailable: boolean, versionCheckedAt: string \| null }` | Lưu đường dẫn binary đã xác minh `--version` trên Windows. Ba trường `latestVersion`, `updateAvailable` (mặc định `false`), `versionCheckedAt` hỗ trợ `default-on-missing` trong `state.json`; với `codex`, `latestVersion` / `updateAvailable` / `versionCheckedAt` được đối chiếu với `https://registry.npmjs.org/@openai/codex/latest` (`Policy::none()`, timeout `5s`, giới hạn `512 KB`, kiểm tra SemVer nghiêm ngặt); với `antigravity`, `latestVersion = null` và `updateAvailable = false` (chưa có cờ `--check` từ xa). |
| `BinaryPathPatch` | `{ action: "keep" } \| { action: "auto" } \| { action: "manual", path: string }` | Phân biệt rạch ròi giữ nguyên / tự dò lại / chỉ định thủ công trong `CMD-23` |
| `OrphanAccountDir` | `{ toolId: ToolId, id: string, path: string, sizeBytes: number, sizeLabel: string, inUse: boolean }` | Bỏ qua hoàn toàn thư mục đang thuộc quyền sở hữu của `CodexLoginLock` (`mode: "new_profile"`). Với thư mục còn lại, `inUse = true` nếu **chính thư mục orphan gốc** hoặc bất kỳ tệp/thư mục con thật nào bên trong (tuyệt đối không đi theo junction) có `modifiedTime` trong `15 phút` gần đây |
| `OrphanSummary` | `{ count: number, totalSizeBytes: number, totalSizeLabel: string }` | Nằm trong `AppSnapshot` và cập nhật lại sau `CMD-24` / `CMD-25` |
| `AppSnapshot` | `{ codexAccounts: CodexAccount[], antigravityAccounts: AntigravityAccount[], activeAntigravityAccountId: string \| null, enabledPoolCount: number, totalCodexCount: number, proxyConfig: ProxyConfig, proxyStatus: ProxyStatus, settings: AppSettings, toolSetups: { codex: CliSetupInfo, antigravity: CliSetupInfo }, orphanSummary: OrphanSummary, warnings: string[] }` | `enabledPoolCount` = số tài khoản Codex thỏa `poolEnabled && state != "needs-login" && !(weeklyLock?.enabled && weeklyLock.locked)`. `totalCodexCount = codexAccounts.length` |
| `FailoverReason` | `"quota_threshold" \| "rate_limit_429" \| "upstream_5xx" \| "auth_401" \| "weekly_lock" \| "network_error" \| "queue_reordered" \| "pool_disabled" \| "account_removed"` | Lý do chuẩn khi chuyển hoặc giải phóng `servingAccountId` |
| `FailoverEvent` | `{ fromAccountId: string, fromAccountName: string, toAccountId: string \| null, toAccountName: string \| null, reason: FailoverReason, timestamp: string }` | Payload phát qua kênh sự kiện `auto-switched` |
| `PrimeNowDoneEvent` | `{ accountId: string, accountName: string, kind: "success" \| "info" \| "error", message: string }` | Payload phát qua kênh `prime-now-done` |
| `LoginDoneEvent` | `{ pendingId: string, toolId: ToolId, status: "success" \| "cancelled" \| "error", accountId: string \| null, previousAccountId: string \| null, errorCode: ErrorCode \| null, message: string }` | Payload thống nhất cho cả `codex-login-done` và `agy-login-done` |
| `ErrorPayload` | `{ code: ErrorCode, message: string, retryAfterSeconds?: number }` | Payload trả về UI qua Tauri IPC error; trên các route của Local Proxy (`API-PROXY-01..07`), mọi lỗi nội bộ (kể cả sai `Host`) được bọc theo JSON chuẩn OpenAI `{ error: { message: string, type: ErrorCode, code: ErrorCode } }` |
| `ModelRegistryEntry` | `{ toolId: "codex", models: string[], updatedAt: string \| null }` | Cache danh sách model từ `codex app-server --stdio` (`model/list`) để hiển thị tham chiếu; Proxy không dùng để chặn model cục bộ |
| `WhamUsagePassthroughJson` | `Record<string, unknown>` (JSON gốc ChatGPT `/backend-api/wham/usage`) | Schema passthrough giữ nguyên cấu trúc upstream để Synara đọc thanh Usage chuẩn Codex CLI |
| `WhamAccountsCheckPassthroughJson` | `Record<string, unknown>` (JSON gốc ChatGPT `/backend-api/wham/accounts/check`) | Schema passthrough giữ nguyên cấu trúc upstream giải quyết `workspace routing discovery` cho `account/read` |
| `ApiUsageTokens` | `{ inputTokens: number, cacheReadTokens: number, outputTokens: number }` | Ghi nền vào `{appData}/api_usage.json` (`cacheReadTokens` trích từ `input_tokens_details.cached_tokens`, là tập con của `inputTokens` nên tổng thực = `inputTokens + outputTokens`) |
| `ApiUsageRow` | `{ accountId: string, model: string, requests: number, tokens: ApiUsageTokens, lastUsedAt: string }` | Cộng dồn ngầm theo cặp `(accountId, model)` (tối đa `500` dòng; không hiển thị tab UI) |
| `ApiUsageReport` | `{ version: 1, updatedAt: string, totalRequests: number, total: ApiUsageTokens, rows: ApiUsageRow[] }` | Cấu trúc tệp `{appData}/api_usage.json` hỗ trợ `default-on-missing` & `ignore-unknown`; khi vượt `500` dòng và cắt bỏ dòng `lastUsedAt` cũ nhất, `totalRequests` và `total` được tính lại theo tổng các dòng còn giữ lại (`<= 500`) |

**Danh mục Schema HTTP chuẩn (Proxy OpenAI / Codex):**
- `ProxyHealthResponse`: `{ ok: boolean, state: "running", servingAccountId: string | null, enabledPoolCount: number, failoverRemainingPct: number }`
- `ModelObject`: `{ id: string, object: "model", created?: number, owned_by?: string }`
- `OpenAiModelsListResponse`: `{ object: "list", data: ModelObject[] }`
- `OpenAiChatCompletionsRequest` / `OpenAiChatCompletionResponse`: hợp đồng OpenAI Chat Completions (`/v1/chat/completions`, hỗ trợ streaming `chat.completion.chunk`)
- `OpenAiResponsesRequest` / `OpenAiResponsesResponse`: hợp đồng OpenAI Responses API (`/v1/responses` và `/backend-api/codex/responses`)

### 0.3. Vòng đời Chuyển Trạng thái Tài khoản (`AccountState` & `PoolMemberRuntimeState`)

1. **`AccountState` (Codex):**
   - `needs-login`: khi thiếu/hỏng `auth.json` hoặc `access_token`; khi upstream trả `401`/`403` mà `isDefault == true` hoặc `autoRefreshCodexOauth == false`; khi `WRK-02` trả `needs_login` (`invalid_grant`, `401`, `403`, thiếu `refresh_token`); hoặc khi `WRK-02` vừa trả `refreshed`/`already_fresh` nhưng lần gửi lại ngay sau đó upstream vẫn trả `401`/`403`. **Phục hồi:** chuyển về `idle` (hoặc `active` nếu được chọn `servingAccountId`) khi `CMD-06` (`mode: "relogin"`) thành công HOẶC `CMD-03`/`CMD-04` (`force: true`) đọc `200 OK` từ `auth.json` hợp lệ.
   - `exhausted`: khi `state != "needs-login"` VÀ `quota?.error == null` VÀ (`fiveHour.remainingPct <= 0.0` hoặc `weekly.remainingPct <= 0.0`). **Giữ nguyên `poolEnabled`**; khi một lần `WRK-01` sau đó đọc thành công (`quota.error == null`) thấy không còn cửa sổ khác `null` nào `<= 0.0` (kể cả trường hợp `/wham/usage` không trả `secondary_window` khiến `weekly.remainingPct == null` và `fiveHour.remainingPct > 0.0`), hoặc khi cơ chế preserve-on-error xóa cửa sổ hết hạn (`resetAt <= now`) của một tài khoản đang `exhausted` về `null` và không còn cửa sổ khác `null` nào `<= 0.0`, trạng thái tự chuyển về `idle` (kèm `quota.error != null` nếu đọc lỗi) hoặc `active`.
   - `active`: trạng thái **suy diễn động khi dựng `AppSnapshot`** (tuyệt đối không lưu `"active"` xuống `state.json`) khi `state != "needs-login" && state != "exhausted"` VÀ `proxyStatus.state == "running" && proxyStatus.servingAccountId == id`.
   - `idle`: mọi trường hợp còn lại.
2. **`AccountState` (Antigravity):**
   - `needs-login`: khi tệp `cred.dpapi` bị thiếu hoặc không giải mã DPAPI được (phục hồi qua `CMD-20 mode: "reauth"`).
   - `active`: khi `id == activeAntigravityAccountId` (luôn ưu tiên hiển thị `active` khi đang đăng nhập `agy CLI`).
   - `exhausted`: khi `id != activeAntigravityAccountId`, `cred.dpapi` hợp lệ, `quota?.error == null` và (`fiveHour.remainingPct <= 0.0` hoặc `weekly.remainingPct <= 0.0`). Tự phục hồi khi đọc quota sau swap thấy cả hai `> 0.0`.
   - `idle`: tài khoản dự phòng có `cred.dpapi` hợp lệ và quota khả dụng hoặc chưa đọc.
3. **`PoolMemberRuntimeState` (chỉ giữ trong RAM `ProxyRuntimeState` cho Codex):**
   - `excluded`: nếu `!poolEnabled` hoặc `(weeklyLock?.enabled && weeklyLock.locked)` hoặc `state == "needs-login"`.
   - `exhausted`: nếu không bị `excluded` nhưng `(fiveHour.remainingPct != null && fiveHour.remainingPct <= failoverRemainingPct)` hoặc `(weekly.remainingPct != null && weekly.remainingPct <= 0.0)`.
   - `coolingDown`: nếu không bị `excluded`/`exhausted` nhưng `runtime.cooldowns[id] > now` (kích hoạt khi gặp `429`, `5xx`, lỗi kết nối mạng, đứt stream SSE, hoặc `WRK-02` trả `transient_error` — mặc định `60s` hoặc `Retry-After` `[1, 3600]s`). Tự về `available` khi `now >= cooldownUntil` hoặc bất kỳ lần `WRK-01` (`CMD-03`, `CMD-04`, hay tick nền) nào đọc thành công `200 OK` (`quota.error == null`).
   - `errored`: chỉ dành cho lỗi runtime nội bộ bất thường không thuộc `401/403` hay `429/5xx` (TTL `300s`). Tự phục hồi về `available` khi bất kỳ lần `WRK-01` (`CMD-03`, `CMD-04`, hay tick nền) nào đọc thành công `200 OK`, `CMD-06 relogin` thành công, hoặc hết TTL `300s`.
   - `available`: khi thỏa mọi điều kiện tham gia Fill-First.

**Quy tắc Đồng bộ `servingAccountId` & Chủ sở hữu Duy nhất của `auto-switched`:**
Bất kỳ khi nào `proxyStatus.state == "running"` và `servingAccountId` hiện tại trở nên không còn hợp lệ (do `CMD-08/09/10/13/16`, `API-PROXY` failover, hoặc `WRK-01` hạ tài khoản xuống `exhausted`/`needs-login`/`coolingDown`/`<= failoverRemainingPct`/`weeklyLock.locked`), bên chủ sở hữu tương ứng lập tức xóa `sessionAffinity` của slot đó, chọn `nextSlot = first_eligible` (hoặc `null` nếu hết), cập nhật `servingAccountId = nextSlot?.id` và phát sự kiện `auto-switched` (`FailoverEvent`) kèm `snapshot-changed`. Riêng `WRK-02` khi trả `needs_login` chỉ ghi bền `state = "needs-login"` + phát `snapshot-changed` và **không** tự phát `auto-switched`; bên gọi (`API-PROXY` hoặc `WRK-01`) là chủ sở hữu duy nhất chọn lại `servingAccountId` và phát `auto-switched` (tránh phát trùng 2 lần).

### 0.4. Bảng Mã Lỗi Thống Nhất (`ErrorCode`)

| `ErrorCode` | HTTP Status (Proxy) | Mã UI tương ứng (`MSG*`) | Điều kiện phát sinh |
|---|---|---|---|
| `ERR_VALIDATION` | `400` | `MSG01`, `MSG02`, `MSG03`, `MSG14`, `MSG15`, `MSG29` | Sai phạm vi cổng, giới hạn `maxBodyBytes`, ngưỡng, tên rỗng/quá dài, `accountId` sai regex, thiếu/rỗng `model`, JSON hoặc luồng nén `gzip`/`zstd` hỏng trên Proxy, đường dẫn CLI thủ công chứa ký tự shell không an toàn |
| `ERR_UNAUTHORIZED` | `401` | — | Sai hoặc thiếu Bearer / `x-api-key` khi gọi Proxy, hoặc sai header `Host` |
| `ERR_NOT_FOUND` | `404` | `MSG20`, `MSG24` | Không tìm thấy `accountId`, `pendingId`, route HTTP, hoặc thiếu `~/.codex/auth.json` |
| `ERR_CONFLICT` | `409` | `MSG07`, `MSG16`, `MSG18`, `MSG21`, `MSG25`, `MSG26`, `MSG27`, `MSG28`, `MSG30` | Trùng cổng `127.0.0.1:{port}`, `Prime now` đang chạy (`MSG26`), `Refresh thủ công` đang bận (`MSG27`), `cliUpdateInFlight` đang bận (`MSG30`), `CodexLoginLock` (`MSG21`) / `AgyAuthLock` (`MSG18`), trùng Machine Default (`MSG25`), `reauth` sai email (`MSG28`), hoặc thư mục orphan `inUse` (`MSG16`) |
| `ERR_INVALID_STATE` | `409` / `400` | `MSG04`, `MSG10` | Bật pool khi khóa tuần / `needs-login`, Prime cho slot không hợp lệ/đang serving, Refresh đơn cho AGY không active, Swap vào tài khoản đang active |
| `ERR_CLI_MISSING` | `500` | `MSG11`, `MSG15` | Không tìm thấy hoặc không xác minh được `--version` của `codex` / `agy` CLI (hoặc thiếu `npm` khi cập nhật Codex CLI) |
| `ERR_CREDENTIAL_STORE` | `500` | `MSG17` | Lỗi Win32 `CredReadW` / `CredWriteW` / `CredDeleteW` hoặc DPAPI |
| `ERR_UPSTREAM` | `502` | `MSG09`, `MSG19`, `MSG32` | Mất kết nối/timeout hoặc upstream ChatGPT/OAuth lỗi không phục hồi, mọi slot thử đều lỗi mạng/refresh, buffered non-stream response vượt `64 MB`, hoặc tiến trình cập nhật CLI thất bại (`MSG32`) |
| `ERR_RATE_LIMITED` | `429` | `MSG19` | Ngay từ đầu không còn slot Codex hợp lệ (hết quota/cooldown/khóa) hoặc `/wham/usage` trả `429` |
| `ERR_PAYLOAD_TOO_LARGE` | `413` | — | Request body `POST` (cả kích thước truyền dẫn sau nén lẫn kích thước sau giải nén `gzip`/`zstd`) gửi vào Proxy vượt quá `proxyConfig.maxBodyBytes` |
| `ERR_UNSUPPORTED_MEDIA_TYPE` | `415` | — | Header `Content-Encoding` trên Proxy không thuộc tập hỗ trợ (chỉ nhận `identity`, `gzip`, `zstd`; từ chối encoding lạ hoặc xếp tầng nhiều lớp) |

---

## 1. Phần A — Danh mục Lệnh Tauri IPC (`CMD-01..CMD-27`)

### 1.1. Nhóm Đọc Trạng thái & Làm mới Quota (`CMD-01..CMD-04`)

| Mã | Tên Lệnh | Request Schema | Response Schema | Xử lý & Ranh giới Transaction | Lỗi có thể trả |
|---|---|---|---|---|---|
| `CMD-01` | `load_snapshot` | `EmptyRequest` | `AppSnapshot` | Khóa đọc `{appData}/state.json` với **`default-on-missing`** & **`ignore-unknown`**; chuẩn hóa/clamp trường hợp lệ JSON nhưng vượt miền (`port` ngoài `[1024, 65535]` → `8783`; `maxBodyBytes` ngoài `[2_097_152, 268_435_456]` → mặc định `67_108_864`; `"active"` sót trên đĩa → `"idle"` trước khi suy diễn động; `codexAccounts[].email` sai định dạng/ký tự điều khiển → `null`). Tự phục hồi lũy đẳng offline: với mọi `codexAccounts` còn thiếu `email` (`email == null`), đọc offline `{configDir}/auth.json` (không sửa `auth.json`, không gọi mạng) để điền `email` và lưu xuống `state.json`. Chỉ sao lưu `state.corrupt.{epoch}.json`, đặt lại mặc định (`autoStartProxy = true`, `maxBodyBytes = 67_108_864`) + thêm `MSG22` vào `warnings` khi JSON hỏng cú pháp/sai kiểu gốc. Sinh `proxy-key.dpapi` nếu thiếu (nếu có sẵn mà `state.json` mới tạo/reset → đồng bộ `keyLast4`); **nếu `proxy-key.dpapi` hỏng/lỗi DPAPI → không chặn mở app**: đặt `proxyStatus.state = "errored"` + thêm `MSG17` vào `warnings` để người dùng vào UI `Rotate key`. Nếu `agy CLI` khả dụng: gọi `agy login --status` — nếu trả `{email}` thì tìm không phân biệt hoa/thường: chưa có → auto-capture qua `CredReadW` (`lastUsedAt = now`), đã có → gán `activeAntigravityAccountId` & bổ sung `cred.dpapi` (nếu `CredReadW` lỗi → giữ phiên, thêm `MSG17` vào `warnings` và hạ `needs-login` nếu thiếu `cred.dpapi`); nếu `agy login --status` `exit != 0` → đặt `activeAntigravityAccountId = null`. Khi `settings.autoStartProxy == true` (và `proxy-key.dpapi` hợp lệ), tự bind `127.0.0.1:{port}` khởi động Proxy (lỗi bận cổng → `proxyStatus.state = "errored"`, không chặn mở app). Tính `orphanSummary` và trả `AppSnapshot`. | — |
| `CMD-02` | `get_snapshot` | `EmptyRequest` | `AppSnapshot` | Đọc nhanh bản snapshot từ bộ nhớ + `ProxyRuntimeState`; dùng cho Tray Popover và sự kiện `snapshot-changed`. | — |
| `CMD-03` | `refresh_all_quotas` | `RefreshAllRequest { toolId: ToolId \| null, force: boolean }` | `AppSnapshot` | Giành cờ **`manualRefreshInFlight`** theo công cụ (độc lập với tick nền `autoRefreshInFlight`, nên bấm tay không bao giờ đụng tick nền). Khi `toolId == "antigravity"`: kiểm tra `agy CLI` khả dụng (`ERR_CLI_MISSING` `MSG11`) và `AgyAuthLock` không bận (`ERR_CONFLICT` `MSG18`), trả `ERR_CONFLICT` `MSG27` nếu `manualRefreshInFlight["antigravity"]` đang chạy. Khi `toolId == "codex"`: đọc trực tiếp `auth.json` + gọi HTTPS `/wham/usage` (không yêu cầu binary `codex` CLI), chỉ trả `ERR_CONFLICT` `MSG27` nếu `manualRefreshInFlight["codex"]` đang chạy. Khi `toolId == null`: luôn chạy Codex (trừ khi `codex` đang bận `manualRefreshInFlight`); bỏ qua Antigravity nếu `!agy.detected` hoặc `AgyAuthLock` / `manualRefreshInFlight["antigravity"]` đang bận — chỉ trả `ERR_CONFLICT` (`MSG27`) nếu **tất cả** công cụ khả dụng được yêu cầu đều đang bận. Lỗi đọc từng tài khoản ghi vào `quota.error` và vẫn trả `AppSnapshot`. | `ERR_CONFLICT`, `ERR_CLI_MISSING` |
| `CMD-04` | `refresh_single_account` | `RefreshAccountRequest { toolId: ToolId, accountId: string }` | `AppSnapshot` | Validate `accountId` regex `^[a-zA-Z0-9_-]{1,64}$`. Nếu `toolId == "antigravity"`: bắt buộc `accountId == activeAntigravityAccountId` (`ERR_INVALID_STATE`), `agy CLI` tồn tại (`ERR_CLI_MISSING` `MSG11`) và `AgyAuthLock` rỗi (`ERR_CONFLICT` `MSG18`). Nếu `toolId == "codex"`: đọc trực tiếp `auth.json` + `/wham/usage` (không yêu cầu binary `codex` CLI). Giành `manualRefreshInFlight` của công cụ tương ứng (`ERR_CONFLICT` `MSG27`). Gọi `WRK-01` đọc trực tiếp tài khoản (`force: true`). **Hợp đồng trả về:** 1) Thành công `200 OK`: gỡ RAM `errored`/`coolingDown` (và phục hồi `needs-login`), trả **`Ok(AppSnapshot)`**; 2) Phiên đã hết hạn/đăng xuất (`401`/`403` không phục hồi được, thiếu `auth.json` → `needs-login`, hoặc `agy login --status` `exit != 0` → `activeAntigravityAccountId = null`): lưu nguyên tử `state.json`, phát `snapshot-changed`, dựng Tray và trả **`Ok(AppSnapshot)`** để UI chuyển thẳng sang `Needs login` / `Not signed in`; 3) Lỗi đọc tạm thời (`ERR_UPSTREAM` / `ERR_RATE_LIMITED` / `5xx` / mạng / `agy usage` lỗi): lưu cập nhật `quota.error`, xóa cửa sổ hết hạn + chuyển `exhausted -> idle` nếu cần xuống `state.json` và phát `snapshot-changed` trước khi trả lỗi về lệnh. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_INVALID_STATE`, `ERR_CLI_MISSING`, `ERR_CONFLICT`, `ERR_UPSTREAM`, `ERR_RATE_LIMITED` |

### 1.2. Nhóm Quản lý Tài khoản Codex (`CMD-05..CMD-13`)

| Mã | Tên Lệnh | Request Schema | Response Schema | Quy tắc Validate & Xử lý Server | Lỗi có thể trả |
|---|---|---|---|---|---|
| `CMD-05` | `import_default_codex_account` | `ImportDefaultCodexRequest { name: string }` | `AppSnapshot` | Validate `name` trimmed `1..64` và không chứa ký tự điều khiển (`\r`, `\n`, `\0` hoặc `< 0x20`). Kiểm tra chưa có tài khoản `isDefault == true` (`ERR_CONFLICT` `MSG25` nếu đã có). Kiểm tra `{userProfile}/.codex/auth.json` tồn tại và parse được `tokens.access_token` (`ERR_NOT_FOUND` `MSG24` nếu thiếu); trích xuất `email` offline từ JWT trong `auth.json` (nếu có). Tạo bản ghi `id: "default-codex"`, `email`, `isDefault: true`, `order: maxOrder + 1`, `poolEnabled: true`, `weeklyLock: null`, `state: "idle"`, lưu nguyên tử `state.json`, cập nhật `servingAccountId` nếu Proxy đang `running` và kích hoạt `WRK-01` (`trigger: "account_added", discoverModels: true`). | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CONFLICT` |
| `CMD-06` | `start_codex_login` | `StartCodexLoginRequest { mode: "new_profile" \| "relogin", name?: string, accountId?: string }` | `LoginStartedResponse { pendingId: string, previousAccountId: string \| null }` | **Validate Fail-Fast trước khi giành khóa:** kiểm tra `codex CLI` khả dụng (`ERR_CLI_MISSING` `MSG11`); với `mode == "new_profile"` validate `name` trimmed `1..64` và không chứa ký tự điều khiển (`\r`/`\n`/`\0`); với `mode == "relogin"` validate `accountId` hợp lệ và tồn tại (`ERR_NOT_FOUND`). Sau đó mới giành `CodexLoginLock` qua RAII Guard (`ERR_CONFLICT` `MSG21` nếu bận). Với `mode == "new_profile"`: sinh `accountId` ngắn (`cdx_{8hex}`), tạo `{appData}/accounts/codex/{accountId}/`, copy `config.toml` nếu `{userProfile}/.codex/config.toml` là file tồn tại; với mỗi thư mục con `sessions`, `skills`, `rules`, chỉ tạo NTFS Directory Junction nếu `{userProfile}/.codex/{sub}` là **thư mục thật tồn tại** (`is_dir()`), ngược lại tạo sẵn thư mục rỗng cục bộ `{appData}/accounts/codex/{accountId}/{sub}` (nếu lỗi I/O chuẩn bị thư mục → dọn phần đã tạo và nhả khóa). Giao `WRK-04` chạy `codex login` (khi thành công trích/cập nhật `email` từ `auth.json` cho cả `new_profile` và `relogin`). Trả `previousAccountId: null`. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CONFLICT`, `ERR_CLI_MISSING` |
| `CMD-07` | `cancel_codex_login` | `CancelLoginRequest { pendingId: string }` | `AppSnapshot` | Tìm tác vụ đang chờ theo `pendingId` (`ERR_NOT_FOUND` nếu không khớp). Gửi tín hiệu hủy sang `WRK-04` và chờ `WRK-04` hoàn tất dọn dẹp tối đa `2s` trước khi trả `AppSnapshot` (**duy nhất `WRK-04`** chịu trách nhiệm chấm dứt tiến trình con `codex login`, gỡ NTFS Junction/xóa thư mục nếu `mode == "new_profile"`, phát `codex-login-done(status: "cancelled")` + `snapshot-changed`, và giải phóng `CodexLoginLock`). | `ERR_NOT_FOUND` |
| `CMD-08` | `reorder_codex_queue` | `ReorderCodexRequest { orderedAccountIds: string[] }` | `AppSnapshot` | Validate mọi ID hợp lệ, không trùng lặp và phủ đủ `codexAccounts`. Ghi `order = 1..N` liên tiếp vào `state.json`, xóa `sessionAffinity` trong RAM; nếu Proxy đang `running` và `servingAccountId` đổi sang slot ưu tiên cao hơn → cập nhật `servingAccountId` và phát `auto-switched` với `reason: "queue_reordered"`. | `ERR_VALIDATION`, `ERR_NOT_FOUND` |
| `CMD-09` | `set_codex_pool_enabled` | `SetPoolEnabledRequest { accountId: string, enabled: boolean }` | `AppSnapshot` | Validate ID. Nếu `enabled == true` mà `(weeklyLock?.enabled && weeklyLock.locked)` hoặc `state == "needs-login"` → `ERR_INVALID_STATE` (`MSG04`). Ghi `state.json`, đồng bộ `servingAccountId` và phát `auto-switched` với `reason: "pool_disabled"` nếu slot đang serving bị tắt khỏi pool, dựng lại Tray. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_INVALID_STATE` |
| `CMD-10` | `set_codex_weekly_lock` | `SetWeeklyLockRequest { accountId: string, enabled: boolean, remainingThreshold: number }` | `AppSnapshot` | Validate `remainingThreshold` thuộc `[1, 99]`. Nếu `enabled == false` → gán `weeklyLock.locked = false` (**giữ nguyên `poolEnabled`**). Nếu `enabled == true`: khi `quota?.error == null && weekly.remainingPct != null`, gán `locked = (weekly.remainingPct <= remainingThreshold)`; khi `quota == null \|\| quota.error != null \|\| weekly.remainingPct == null`, **giữ nguyên trạng thái `locked` hiện tại** tới lần đọc thành công tiếp theo. Ghi `state.json`, đồng bộ `servingAccountId` & `auto-switched` (`reason: "weekly_lock"` nếu đang serving bị khóa), dựng lại Tray. | `ERR_VALIDATION`, `ERR_NOT_FOUND` |
| `CMD-11` | `prime_codex_now` | `PrimeNowRequest { accountId: string }` | `PrimeNowAcceptedResponse { kind: "pending", message: string }` | Validate ID thuộc `codex`, `state != "needs-login"`, không bị `weeklyLock.locked`, và `id != proxyStatus.servingAccountId`. Kích hoạt `WRK-03`; nếu phiên Prime khác đang chạy trả `ERR_CONFLICT` (`MSG26`). Kết quả cuối phát qua `prime-now-done`. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_INVALID_STATE`, `ERR_CONFLICT` |
| `CMD-12` | `rename_account` | `RenameAccountRequest { toolId: ToolId, accountId: string, name: string }` | `AppSnapshot` | Validate `name` trimmed `1..64` không chứa ký tự điều khiển (`\r`/`\n`/`\0` hoặc `< 0x20`) và `accountId` regex. Cập nhật tên hiển thị (với Antigravity tính lại `initials` và giữ nguyên `email`), ghi `state.json` nguyên tử, dựng lại Tray. | `ERR_VALIDATION`, `ERR_NOT_FOUND` |
| `CMD-13` | `delete_account` | `DeleteAccountRequest { toolId: ToolId, accountId: string, deleteProfileData: boolean }` | `AppSnapshot` | Validate ID. Kiểm tra xung đột tác vụ đang giữ tài khoản: trả `ERR_CONFLICT` nếu `accountId` đang gắn với `CodexLoginLock` (`MSG21`), `AgyAuthLock` (`MSG18`), hoặc tiến trình `WRK-03` (`MSG26`). Nếu là Codex: xóa khỏi danh sách, đánh lại `order = 1..N-1`; xóa `cooldowns`/`sessionAffinity` liên quan trong RAM, nếu `servingAccountId` vừa bị xóa thì chọn lại slot hợp lệ tiếp theo và phát `auto-switched` với `reason: "account_removed"`; ghi nguyên tử `state.json` (các worker `WRK-01..03` áp dụng `merge-under-lock` kiểm tra tồn tại nên không hồi sinh bản ghi đã xóa); nếu `deleteProfileData == true && !isDefault`, giữ `Mutex(accountId)` của `WRK-02` rồi gỡ mọi NTFS Junction con **trước khi** xóa thư mục (tránh `ERROR_SHARING_VIOLATION` và bảo vệ `{userProfile}/.codex`). Nếu là Antigravity: xóa bản ghi khỏi `state.json`, đặt `activeAntigravityAccountId = null` nếu đang trỏ tới ID này (giữ phiên ngoài `agy CLI`), và **luôn xóa** `{appData}/accounts/antigravity/{accountId}/` (kể cả `cred.dpapi`). Ghi `state.json`, cập nhật `orphanSummary`, dựng lại Tray. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CONFLICT` |

### 1.3. Nhóm Quản lý Codex Local Proxy (`CMD-14..CMD-18`)

| Mã | Tên Lệnh | Request Schema | Response Schema | Quy tắc Validate & Xử lý Server | Lỗi có thể trả |
|---|---|---|---|---|---|
| `CMD-14` | `start_codex_proxy` | `EmptyRequest` | `AppSnapshot` | Lũy đẳng: đang `running` trả ngay `AppSnapshot`. Đảm bảo giải mã được `proxy-key.dpapi`. Bind `TcpListener` trên **`127.0.0.1:{port}`** ngay bên trong Tokio runtime phục vụ Axum; lỗi trùng cổng đặt `proxyStatus.state = "errored"` và trả `ERR_CONFLICT` (`MSG07`). Khi chạy thành công, gán `servingAccountId = first_eligible?.id` và dựng lại Tray. | `ERR_CONFLICT`, `ERR_CREDENTIAL_STORE` |
| `CMD-15` | `stop_codex_proxy` | `EmptyRequest` | `AppSnapshot` | Gửi `oneshot` shutdown, đợi tối đa `3s`, đặt `proxyStatus.state = "stopped"`, `servingAccountId = null`, xóa `sessionAffinity`, dựng lại Tray. | — |
| `CMD-16` | `set_proxy_failover_threshold` | `SetFailoverRequest { failoverRemainingPct: 10 \| 5 \| 0 }` | `AppSnapshot` | Chỉ chấp nhận `10`, `5`, hoặc `0`. Lưu `state.json`, cập nhật RAM và nếu `servingAccountId` vi phạm ngưỡng mới (`remainingPct <= newThreshold`) thì giải phóng affinity, chuyển `servingAccountId` + phát `auto-switched` (`reason: "quota_threshold"`). | `ERR_VALIDATION` |
| `CMD-17` | `reveal_proxy_api_key` | `EmptyRequest` | `RevealProxyKeyResponse { secret: string }` | Giải mã trực tiếp `proxy-key.dpapi` trả `secret` cho Desktop User (không lưu plaintext vào log hay `state.json`). | `ERR_NOT_FOUND`, `ERR_CREDENTIAL_STORE` |
| `CMD-18` | `rotate_proxy_api_key` | `EmptyRequest` | `RotateProxyKeyResponse { secret: string, snapshot: AppSnapshot }` | Chạy được cả khi Proxy `running` hoặc `stopped`: giữ backup byte cũ `proxy-key.dpapi` trong RAM, sinh khóa `aisw_` + 32 ký tự CSPRNG, mã hóa DPAPI ghi đè nguyên tử `proxy-key.dpapi`, ghi `keyLast4` mới vào `state.json` (nếu ghi `state.json` lỗi → rollback lại backup `proxy-key.dpapi` cũ!). Nạp khóa mới vào RAM xác thực Axum (khóa cũ ngừng hiệu lực ngay) và trả `RotateProxyKeyResponse`. | `ERR_CREDENTIAL_STORE` |

### 1.4. Nhóm Antigravity Vault, Cài đặt Windows, Cập nhật CLI & Điều khiển Cửa sổ (`CMD-19..CMD-27`)

| Mã | Tên Lệnh | Request Schema | Response Schema | Quy tắc Validate & Xử lý Server | Lỗi có thể trả |
|---|---|---|---|---|---|
| `CMD-19` | `swap_antigravity_account` | `SwapAntigravityRequest { accountId: string }` | `SwapAntigravityResponse { snapshot: AppSnapshot, handoffReminder: string }` | Validate ID. Trùng `activeAntigravityAccountId` → `ERR_INVALID_STATE` (`MSG10`). Giành `AgyAuthLock` (`ERR_CONFLICT` `MSG18`). 1) Chạy `agy login --status`: nếu đang đăng nhập, đọc `CredReadW("gemini:antigravity-unified")` để backup/auto-capture DPAPI (kèm metadata Windows Credential `Type = CRED_TYPE_GENERIC`, `UserName`, `Persist`) vào tài khoản tương ứng và giữ prior blob trong RAM; 2) Giải mã `{appData}/accounts/antigravity/{accountId}/cred.dpapi` (nếu thiếu/lỗi DPAPI → hạ `account.state = "needs-login"`, **ghi nguyên tử `state.json` + phát `snapshot-changed` + dựng Tray**, rồi trả `ERR_CREDENTIAL_STORE`); 3) Ghi `CredWriteW`; 4) Xác minh `agy login --status` khớp email đích. Nếu bước 3/4 lỗi → rollback (`CredWriteW` prior blob nếu có, else `CredDeleteW`) và trả `ERR_CREDENTIAL_STORE`. Thành công → cập nhật `activeAntigravityAccountId`, `lastUsedAt`, ghi `state.json`, dựng Tray, trả `SwapAntigravityResponse` kèm `MSG13`. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_INVALID_STATE`, `ERR_CONFLICT`, `ERR_CLI_MISSING`, `ERR_CREDENTIAL_STORE` |
| `CMD-20` | `start_antigravity_login` | `StartAgyLoginRequest { mode: "add_new" \| "reauth", accountId?: string }` | `LoginStartedResponse { pendingId: string, previousAccountId: string \| null }` | Kiểm tra `agy CLI` khả dụng (`ERR_CLI_MISSING` `MSG11`). Nếu `mode == "reauth"`, bắt buộc `accountId` hợp lệ và tồn tại (`ERR_NOT_FOUND`). Giành `AgyAuthLock` qua RAII Guard (`ERR_CONFLICT` `MSG18`). Auto-capture/backup phiên active hiện có via `agy login --status` + `CredReadW` (lưu `previousAccountId`; nếu `CredReadW` lỗi thì RAII Guard tự nhả `AgyAuthLock` trước khi trả `ERR_CREDENTIAL_STORE`) rồi chuyển giao `AgyAuthLock` sang `WRK-04`. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CONFLICT`, `ERR_CLI_MISSING`, `ERR_CREDENTIAL_STORE` |
| `CMD-21` | `cancel_antigravity_login` | `CancelLoginRequest { pendingId: string }` | `AppSnapshot` | Tìm tác vụ đang chờ theo `pendingId` (`ERR_NOT_FOUND`). Gửi tín hiệu hủy sang `WRK-04` và chờ tối đa `2s` để `WRK-04` hoàn tất dọn dẹp trước khi trả `AppSnapshot` (**duy nhất `WRK-04`** dừng tiến trình con `agy login`, kiểm tra `agy login --status` để chỉ đặt `activeAntigravityAccountId = null` khi phiên ngoài đã đăng xuất, ghi `state.json`, phát `agy-login-done(status: "cancelled")` + `snapshot-changed`, dựng Tray và nhả `AgyAuthLock`). | `ERR_NOT_FOUND` |
| `CMD-22` | `detect_cli_setups` | `EmptyRequest` | `AppSnapshot` | Tự động quét đường dẫn `codex` (`.cmd`/`.exe` qua `PATH`, `%APPDATA%\fnm\aliases\default`, `%APPDATA%\npm`) và `agy` (`%LOCALAPPDATA%\agy\bin\agy.EXE`, `PATH`) bằng `--version` (`CREATE_NO_WINDOW`). Giữ nguyên setup `source: "manual"` còn hợp lệ; nếu `codex.detected == true`, kiểm tra thêm `latestVersion` từ `https://registry.npmjs.org/@openai/codex/latest` (`Policy::none()`, timeout `5s`, `512 KB`, không chặn lỗi mạng) để cập nhật `latestVersion`, `updateAvailable`, `versionCheckedAt`. Lưu `state.json`, phát `snapshot-changed`, dựng Tray và trả `AppSnapshot`. | — |
| `CMD-23` | `update_app_settings` | `UpdateSettingsRequest { codexBinaryPatch?: BinaryPathPatch, agyBinaryPatch?: BinaryPathPatch, proxyPort?: number, proxyMaxBodyMb?: number, autoStartProxy?: boolean, autoRefreshCodexOauth?: boolean, launchOnStartup?: boolean, minimizeToTrayOnClose?: boolean }` | `AppSnapshot` | **Validate Fail-Fast:** `proxyPort` thuộc `[1024, 65535]`; `proxyMaxBodyMb` là số nguyên thuộc **`[2, 256]`** (sai → **`ERR_VALIDATION` `MSG29`**, quy đổi `maxBodyBytes = proxyMaxBodyMb * 1_048_576`); mỗi `manual` patch phải là đường dẫn tuyệt đối (tuyệt đối cấm đường dẫn mạng UNC `\\server\...`, ký tự điều khiển `< 0x20`/`\0`/backtick và shell metacharacters `&\|;><^%!"'\n\r` → vi phạm trả **`ERR_VALIDATION` `MSG15`**); kiểm tra là tệp thật tồn tại (`is_file()`), đuôi `.exe`/`.cmd`/`.bat` (không phân biệt hoa/thường) và chạy `--version` thành công (vi phạm → **`ERR_CLI_MISSING` `MSG15`**). **Thứ tự & Rollback:** 1) Nếu `proxyPort` thay đổi (`newPort != currentPort`) và Proxy đang `running`: bind thử `newListener` trên **`127.0.0.1:{newPort}`** trước (trùng cổng → `ERR_CONFLICT` `MSG07`, giữ cổng cũ nguyên vẹn); 2) Nếu `launchOnStartup` đổi: cập nhật `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AISwitcher` (`"{exePath}" --minimized`); 3) Ghi nguyên tử `state.json` — **chỉ sau khi ghi `state.json` thành công**: cập nhật nóng `ProxyRuntimeState.maxBodyBytes` trong RAM (không cần khởi động lại socket khi chỉ đổi `proxyMaxBodyMb`), và nếu đổi cổng thì chuyển router sang `newListener` rồi đóng `oldListener` (nếu ghi `state.json` lỗi → đóng `newListener` và khôi phục Registry cũ!). Dựng Tray và trả `AppSnapshot`. | `ERR_VALIDATION`, `ERR_CLI_MISSING`, `ERR_CONFLICT` |
| `CMD-24` | `scan_orphan_profile_dirs` | `EmptyRequest` | `OrphanScanResponse { items: OrphanAccountDir[], summary: OrphanSummary }` | Gọi bộ quét `WRK-04`, đồng bộ `orphanSummary` trong `AppSnapshot` và trả về danh sách + tổng dung lượng. | — |
| `CMD-25` | `delete_orphan_profile_dir` | `DeleteOrphanRequest { toolId: ToolId, id: string }` | `OrphanScanResponse { items: OrphanAccountDir[], summary: OrphanSummary }` | Validate `id` regex `^[a-zA-Z0-9_-]{1,64}$`. Kiểm tra `id` không nằm trong `state.json` và thư mục tồn tại (`ERR_NOT_FOUND`). Từ chối cứng `ERR_CONFLICT` (`MSG21`) nếu thư mục đang bị khóa bởi `CodexLoginLock` (`new_profile`). Kiểm tra `modifiedTime` trên **cả thư mục orphan gốc lẫn đệ quy mọi tệp/thư mục con thật bên trong (tuyệt đối không đi theo NTFS Junction / Reparse Point)**: nếu có mục sửa đổi `< 15 phút` → từ chối cứng `ERR_CONFLICT` (`MSG16`). Gỡ Reparse Point trước khi xóa thư mục, quét lại cập nhật `orphanSummary`. | `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CONFLICT` |
| `CMD-26` | `window_control` | `WindowControlRequest { action: "minimize" \| "maximize_toggle" \| "close" \| "open_main" \| "hide_tray" \| "hide_to_tray" \| "quit_app", initialTab?: "codex" \| "antigravity" \| "settings", focusAccountId?: string }` | `EmptyResponse` | Điều khiển Win32. Với `open_main`: hiện và focus cửa sổ chính; nếu có `initialTab`, phát thêm sự kiện `navigate-tab { tab: initialTab, focusAccountId: focusAccountId ?? null }` để UI chuyển tab và highlight tài khoản tương ứng. Với `hide_to_tray`: luôn ẩn cửa sổ chính thẳng xuống System Tray trong khi giữ Local Proxy chạy. Với `close`: nếu `settings.minimizeToTrayOnClose` → ẩn xuống Tray; ngược lại `quit_app`. Với `quit_app`: dừng Proxy (`CMD-15`), flush `lastUsedAt` từ RAM xuống `state.json` và ghi đồng bộ dữ liệu còn chờ xuống `{appData}/api_usage.json` rồi thoát tiến trình. | — |
| `CMD-27` | `update_cli_tool` | `UpdateCliRequest { toolId: ToolId }` | `UpdateCliResponse { snapshot: AppSnapshot, toolId: ToolId, previousVersion: string \| null, currentVersion: string \| null, updated: boolean, message: string }` | Giành khóa `cliUpdateInFlight[toolId]` (`ERR_CONFLICT` `MSG30`). **Với `codex`:** kiểm tra không có `CodexLoginLock` đang chạy (`ERR_CONFLICT` `MSG21`), tìm `npm.cmd`/`npm.exe` ưu tiên cùng thư mục với `codex` đã dò (sau đó fnm/npm mặc định và `PATH` an toàn), ưu tiên chạy trực tiếp `node.exe` + `node_modules\npm\bin\npm-cli.js` với tham số tĩnh `["install", "-g", "@openai/codex@latest"]` (`CREATE_NO_WINDOW`, `ProcessJob`, `timeout 180s`; lỗi thiếu `npm` → `ERR_CLI_MISSING`; lỗi chạy → `ERR_UPSTREAM`). Sau đó quét lại `codex --version`, cập nhật `latestVersion`/`updateAvailable`, và gọi `discover_codex_models` cập nhật `modelRegistry` (đĩa + RAM). **Với `antigravity`:** yêu cầu `antigravity.detected == true` (`ERR_CLI_MISSING` `MSG11`), giành `AgyAuthLock` (`AgyAuthKind::CliUpdate`, `ERR_CONFLICT` `MSG18` nếu bận), chạy `agy update` (`CREATE_NO_WINDOW`, `ProcessJob`, `timeout 180s`), quét lại `agy --version` và tăng `agy_auth_epoch`. Cả hai lưu `state.json`, phát `snapshot-changed`, dựng lại Tray và trả `UpdateCliResponse`. | `ERR_CLI_MISSING`, `ERR_CONFLICT`, `ERR_UPSTREAM` |

---

## 2. Phần B — Local OpenAI-Compatible Codex HTTP Proxy (`API-PROXY-01..07`)

Chỉ bind chính xác IPv4 loopback **`http://127.0.0.1:{port}`** (tuyệt đối không bind `0.0.0.0` hay `*:{port}`). Vô hiệu hóa giới hạn mặc định `2 MB` của framework HTTP và áp dụng cấu hình **`proxyConfig.maxBodyBytes`** (mặc định **`64 MB`**, dải `2–256 MB`, đọc nóng từ RAM) cho mọi route `POST` (`API-PROXY-03..05`), trả `413 ERR_PAYLOAD_TOO_LARGE` nếu vượt ngưỡng ở luồng truyền dẫn hoặc sau giải nén (chống *decompression bomb*). Hỗ trợ `Content-Encoding: gzip` và `zstd` (trả `400 ERR_VALIDATION` nếu dữ liệu nén/JSON hỏng; trả `415 ERR_UNSUPPORTED_MEDIA_TYPE` nếu encoding lạ hoặc xếp tầng). Các route `API-PROXY-03..05` bắt buộc có trường `model` chuỗi không rỗng (`400 ERR_VALIDATION`).

### 2.1. Bảng Endpoints Proxy

| API ID | Method & Endpoint | Xác thực | Request Schema | Response Schema | Hành vi chính |
|---|---|---|---|---|---|
| `API-PROXY-01` | `GET /health` | Kiểm tra `Host` loopback | `None` | `ProxyHealthResponse` | Trả trạng thái Proxy, `servingAccountId`, `enabledPoolCount`, `failoverRemainingPct` |
| `API-PROXY-02` | `GET /v1/models` | Bearer / `x-api-key` + `Host` | `None` | `OpenAiModelsListResponse` | Trả danh sách từ cache `modelRegistry` (được `WRK-01 discover_codex_models` và `CMD-27` cập nhật bất đồng bộ qua `codex app-server --stdio` theo chuẩn handshake `initialize` → chờ phản hồi `id=1` → gửi `initialized` + `model/list` giữ mở `stdin`, timeout `5s`, `CREATE_NO_WINDOW`), fallback khi cache trống về danh sách chuẩn mặc định: `["gpt-5.3-codex", "gpt-5.2-codex", "gpt-5.1-codex", "gpt-5-codex", "gpt-5.4"]` |
| `API-PROXY-03` | `POST /v1/chat/completions` | Bearer / `x-api-key` + `Host` | `OpenAiChatCompletionsRequest` | `OpenAiChatCompletionResponse` hoặc SSE `chat.completion.chunk` | Giải nén `gzip`/`zstd` (nếu có) giới hạn `maxBodyBytes`, chuyển đổi OpenAI Chat Messages + Tools → Responses API gửi `https://chatgpt.com/backend-api/codex/responses`, dịch ngược phản hồi |
| `API-PROXY-04` | `POST /v1/responses` | Bearer / `x-api-key` + `Host` | `OpenAiResponsesRequest` | `OpenAiResponsesResponse` hoặc SSE passthrough | Giải nén `gzip`/`zstd` (nếu có) giới hạn `maxBodyBytes`, trích `sessionId` (ưu tiên `prompt_cache_key`) trước `sanitize_codex_body`, chuyển tiếp nguyên vẹn lên upstream Codex Responses API |
| `API-PROXY-05` | `POST /backend-api/codex/responses` | Bearer / `x-api-key` + `Host` | `OpenAiResponsesRequest` | `OpenAiResponsesResponse` hoặc SSE passthrough | Đường tương thích trực tiếp `/backend-api/codex/responses` (cùng rule giải nén, `maxBodyBytes` và bảo toàn prompt cache như `API-PROXY-04`) |
| `API-PROXY-06` | `GET /backend-api/wham/usage` | Bearer / `x-api-key` + `Host` | `None` | `WhamUsagePassthroughJson` | Proxy có kiểm soát tới URL cố định `https://chatgpt.com/backend-api/wham/usage` (`Policy::none()`, timeout `15s`) cho slot hiện tại, trả nguyên payload chuẩn Codex CLI (kèm header `X-AISW-Slot-Id`, `X-AISW-Slot-Name`) để Synara hiển thị thanh Usage |
| `API-PROXY-07` | `GET /backend-api/wham/accounts/check` | Bearer / `x-api-key` + `Host` | `None` | `WhamAccountsCheckPassthroughJson` | Proxy có kiểm soát tới URL cố định `https://chatgpt.com/backend-api/wham/accounts/check` (`Policy::none()`, timeout `15s`) cho slot hiện tại, giải quyết lỗi `workspace routing discovery missing backend origin` trên Codex CLI khi gọi `account/read` |

### 2.2. Quy tắc Xử lý Proxy, Chiến lược **Fill-First** & Chính sách Lỗi

1. **Thứ tự Xác thực (`API-PROXY-01..07`), Giới hạn Body & Giải nén (`API-PROXY-03..05`):**
   - **Thứ tự kiểm tra tuần tự bắt buộc:**
     1) **Header `Host` (`401 ERR_UNAUTHORIZED` JSON OpenAI):** bắt buộc có đúng `1` header `Host` thuộc `127.0.0.1:{port}` hoặc `localhost:{port}` (không phân biệt hoa/thường cho `localhost`), tắt toàn bộ CORS.
     2) **Xác thực (`API-PROXY-02..07`, `401 ERR_UNAUTHORIZED`):** không chấp nhận header `Authorization` hoặc `x-api-key` lặp nhiều lần; kiểm tra `Authorization: Bearer {secret}` trước (có mặt mà sai → trả ngay `401`, không fallback sang `x-api-key`), chỉ đọc `x-api-key` khi `Authorization` vắng mặt; so sánh hằng thời gian (*constant-time*).
     3) **`Content-Encoding` (`API-PROXY-03..05`, `415 ERR_UNSUPPORTED_MEDIA_TYPE`):** gom toàn bộ giá trị `Content-Encoding` (`get_all`, tách theo `,`, bỏ qua khoảng trắng và không phân biệt hoa/thường): chỉ nhận `0` phần tử, `["identity"]`, `["gzip"]`, hoặc `["zstd"]`; mọi encoding lạ hoặc xếp tầng nhiều lớp → trả ngay **`415 ERR_UNSUPPORTED_MEDIA_TYPE`**.
     4) **Giới hạn truyền dẫn & giải nén (`API-PROXY-03..05`, `413 ERR_PAYLOAD_TOO_LARGE` / `400 ERR_VALIDATION`):** đọc `maxBodyBytes` hiện hành từ RAM (`ProxyRuntimeState.maxBodyBytes`, mặc định `64 MB`, dải `2–256 MB`). Tắt giới hạn mặc định `2 MB` của HTTP framework; kiểm tra `Content-Length` và cắt luồng đọc mạng khi vượt `maxBodyBytes` → **`413`**. Giải nén có giới hạn cứng **`maxBodyBytes + 1` bytes** (vượt ngưỡng trong lúc giải nén → ngắt ngay trả **`413`** chống *decompression bomb*; luồng nén lỗi hoặc JSON hỏng → **`400 ERR_VALIDATION`**). Sau khi parse JSON, kiểm tra `model` chuỗi khác rỗng (`400 ERR_VALIDATION`).
2. **Trích `sessionId`, Bảo toàn Prompt Cache, Payload (`sanitize_codex_body`) & HTTP Upstream Client:**
   - **Thứ tự bắt buộc:** Trích `sessionId` **trước** khi làm sạch body theo thứ tự ưu tiên: 1) `body.prompt_cache_key` (trimmed khác rỗng) → 2) các header `session_id` / `x-session-id` / `session-id` / `openai-session-id` → 3) `body.metadata.session_id` / `body.metadata.sessionId` → 4) SHA-256 prefix 8 hex của `input`/`messages`/request body gốc.
   - **Bảo toàn Prompt Cache:** Giữ **nguyên vẹn từng byte** trường `prompt_cache_key`, mảng `input` (bao gồm `input_image` base64), `tools`, `instructions`, `reasoning`, `parallel_tool_calls`, `include`, `text` — tuyệt đối không thay đổi, xóa hay xáo trộn thứ tự các phần tử này để duy trì tỷ lệ trúng prompt cache (~`98%`) trên slot đang bám.
   - **`sanitize_codex_body`:** đặt `"store": false`, ép **`"stream": true`** (bất kể client gửi `false`), đảm bảo `"instructions"` không rỗng (`"You are a helpful coding assistant."`), và chỉ xóa các trường không tương thích Responses API: `messages`, `max_tokens`, `max_completion_tokens`, `max_output_tokens`, `top_p`, `top_k`, `temperature`, `system`, `stop_sequences`, `metadata`, `thinking`, `tool_choice`.
   - **Allowlist Header & HTTP Client Upstream (`API-PROXY-03..05`):** Sử dụng HTTP client **tắt tuyệt đối redirect (`Policy::none()`)**, `connectTimeout: 15s`, `streamIdleTimeout: 300s` (gọi cố định `https://chatgpt.com/backend-api/codex/responses`). Chuyển tiếp giá trị hợp lệ (ASCII đơn dòng) do client gửi cho `originator` (mặc định `"Codex Desktop"`), `OpenAI-Beta` (mặc định `"codex-1"`), `User-Agent` (mặc định `"codex_cli_rs/0.0.0"`) và `session_id` (nếu client gửi); gắn `Authorization: Bearer {access_token}` + `ChatGPT-Account-Id` của slot được chọn; loại bỏ hoàn toàn header nhạy cảm từ client (`Authorization`, `x-api-key`, `Host`, `Cookie`, `Content-Length`, `Content-Encoding`, `Transfer-Encoding`, `X-Forwarded-*`). Khi chuyển tiếp response upstream về Synara, lọc bỏ các header hop-by-hop, `Set-Cookie`, `Content-Length`, và `Content-Encoding` không tương ứng.
3. **Lọc ứng viên Fill-First (`available_codex_candidates`):**
   - Sắp theo `order` (`1..N`), lọc đủ điều kiện: `poolEnabled == true`, `state != "needs-login"`, `!(weeklyLock?.enabled && weeklyLock.locked)`, `cooldownUntil <= now`, không đang `errored`, chưa có trong `tried`, `fiveHour.remainingPct == null || fiveHour.remainingPct > failoverRemainingPct`, và `weekly.remainingPct == null || weekly.remainingPct > 0.0`.
   - Ưu tiên tuyệt đối các slot đã có số quota sạch lỗi (`quota?.error == null && fiveHour.remainingPct != null`) lên trước nhóm chưa kịp đọc quota.
   - Map `affinity` giữ tối đa `10_000` khóa; khi `affinity.len() >= 10_000` trước khi chèn mới, gọi `affinity.clear()`. Nếu `sessionId` đang trỏ slot nằm trong `eligible` → ưu tiên chọn slot đó; ngược lại chọn ứng viên đầu bảng Fill-First và gán lại `affinity`.
4. **Chuẩn bị Token trước khi gửi (`pre_expiry`):**
   - Với `!isDefault && autoRefreshCodexOauth == true` và `exp <= now + 300s`: đánh dấu slot vào `tried` nếu thất bại và gọi `WRK-02`:
     - `needs_login` (`WRK-02` chỉ ghi `state = "needs-login"` + `snapshot-changed`) → **`API-PROXY` là chủ sở hữu duy nhất** xóa `affinity`, gán lại `servingAccountId = next eligible`, phát `auto-switched` (`reason: "auth_401"`), và chuyển slot kế tiếp.
     - `transient_error` → đẩy slot vào **`coolingDown` (`60s`)**, phát `auto-switched` (`reason: "network_error"`) + `snapshot-changed`, chuyển slot kế tiếp.
   - Với `isDefault == true` (`~/.codex`): đọc trực tiếp, **tuyệt đối không rotate refresh token**.
5. **Vòng lặp Failover (`maxDistinctSlots = min(3, eligibleSlots.len())` trên `API-PROXY-03..05`):**
   - **Lỗi Client (`400`, `404`, `422`):** trả thẳng HTTP status + body upstream về Synara ngay lập tức, **không failover**, không cooldown.
   - **Lỗi `401` / `403`:**
     - Nếu `401 && !isDefault && autoRefreshCodexOauth == true && !retriedRefreshOnSlot`: gọi `WRK-02` (`reason: "reactive_401"`, truyền `knownLastRefresh` của bản `auth.json` vừa dùng) **1 lần** — nếu kết quả là **`refreshed` hoặc `already_fresh`**, gửi lại ngay lên upstream **trên chính slot này** (không tốn thêm lượt trong `3` slot distinct!); nếu lần gửi lại trả `200 OK`, `400/404/422`, hay `429/5xx`/mạng thì xử lý tương ứng ngay trên lượt đó; nếu `WRK-02` trả `transient_error`, đặt `coolingDown` (`60s`), phát `auto-switched(network_error)`, qua slot kế tiếp.
     - Nếu vẫn `401`/`403` sau lần thử lại, hoặc `403` không refresh được, hoặc `isDefault == true`, hoặc `!autoRefreshCodexOauth`, hoặc `WRK-02` trả `needs_login` (`WRK-02` đã lưu `needs-login` + `snapshot-changed`) → **hạ bền `state = "needs-login"`** xuống `state.json` (nếu chưa hạ), loại khỏi pool, xóa `affinity`, gán `servingAccountId = next eligible`, phát `auto-switched` (`reason: "auth_401"`) + `snapshot-changed` và thử slot kế tiếp.
   - **Lỗi `429`, `5xx`, hoặc lỗi mạng:** đọc `Retry-After` (clamp `[1, 3600]s`; mặc định `60s`), đặt `cooldowns[id] = now + secs`, phát `auto-switched` (`rate_limit_429` / `upstream_5xx` / `network_error`) + `snapshot-changed`, chuyển slot kế tiếp.
   - **Thành công `200 OK` & Ghi nền `api_usage.json`:** cập nhật `servingAccountId = slot.id` & `lastUsedAt` trong RAM:
     - **Đếm token & `cached_tokens`:** khi quét luồng SSE (`type == "response.completed"` đọc `/response/usage` hoặc `/usage`) hoặc gói JSON cuối cùng, trích `inputTokens` (`input_tokens ?? prompt_tokens ?? 0`), `outputTokens` (`output_tokens ?? completion_tokens ?? 0`) và **`cacheReadTokens`** (`input_tokens_details.cached_tokens ?? cached_input_tokens ?? prompt_tokens_details.cached_tokens ?? 0`) theo công thức lấy giá trị lớn nhất từng trường giữa các event để không đếm trùng. Khi request hoàn tất hoặc đóng luồng (qua RAII Drop guard — ghi đúng 1 lần), đẩy cập nhật bất đồng bộ (không chặn luồng SSE) vào `{appData}/api_usage.json` dưới khóa `API_USAGE_LOCK` bằng `MoveFileExW`, cộng dồn theo `(accountId, model)` (tối đa `500` dòng, loại bỏ dòng `lastUsedAt` cũ nhất nếu vượt quá; **cấm** ghi secret, nội dung prompt hay `prompt_cache_key`).
     - Nếu client `stream: true`: truyền SSE stream (hoặc dịch Chat chunk). Đứt stream giữa chừng sau `200 OK` → đóng stream ngay + đặt `coolingDown 60s` (không retry đè stream).
     - Nếu client `stream: false`: gom SSE tối đa **`64 MB`**. Vượt `64 MB` → trả **`502 ERR_UPSTREAM`**. Nếu stream upstream đứt trước khi hoàn tất gói JSON (client chưa nhận header HTTP) → đặt `coolingDown 60s`, phát `auto-switched(network_error)` và chuyển sang slot kế tiếp trong vòng lặp failover!
   - **Kết thúc vòng lặp (hết slot / chạm trần `3` slot):**
     1. Nếu có ít nhất 1 HTTP error response từ upstream (`last_upstream_error`) → trả nguyên status + body lỗi cuối.
     2. Else nếu đã thử `>= 1` slot nhưng mọi slot đều lỗi mạng / `WRK-02 transient_error` / `WRK-02 needs_login` tại bước `pre_expiry` (chưa có HTTP response upstream) → trả **`502 ERR_UPSTREAM`** (định dạng JSON OpenAI `{ error: { message, type, code } }`).
     3. Else (ngay từ đầu không có slot nào hợp lệ) → trả **`429 ERR_RATE_LIMITED`** (định dạng JSON OpenAI `{ error: { message, type, code } }`).
6. **Quy tắc Proxy Metadata WHAM (`API-PROXY-06..07`):**
   - **Allowlist & Bảo mật:** chỉ gọi đúng 2 URL cố định `https://chatgpt.com/backend-api/wham/usage` (`API-PROXY-06`) và `https://chatgpt.com/backend-api/wham/accounts/check` (`API-PROXY-07`), HTTP client tắt redirect (`Policy::none()`), `timeout 15s`; chỉ chuyển tiếp allowlist header an toàn (`originator`, `OpenAI-Beta`, `User-Agent`) + `Authorization: Bearer {access_token}` & `ChatGPT-Account-Id`.
   - **Chọn slot phục vụ metadata:** lập danh sách ứng viên theo thứ tự ưu tiên 1) `servingAccountId` hiện tại (nếu tồn tại và `state != "needs-login"`); 2) slot Fill-First đủ điều kiện; 3) fallback các slot Codex theo `order` thỏa `poolEnabled == true && state != "needs-login"` (kể cả `exhausted`/`weeklyLock.locked` để Synara đọc được Usage 0% và mốc reset). Nếu ngay từ đầu không có ứng viên nào → trả **`429 ERR_RATE_LIMITED`** (JSON OpenAI).
   - **Đọc token, `pre_expiry` & `reactive_401` (`maxDistinctSlots = min(2, candidates.len())`):** nếu `auth.json` của slot ứng viên (kể cả fallback bước 3) bị thiếu/hỏng hoặc `WRK-02` trả `needs_login` (ở `pre_expiry` hay `reactive_401`) → hạ bền slot xuống `state = "needs-login"` + `snapshot-changed` (kèm `auto-switched(auth_401)` chỉ nếu đang là `servingAccountId`) và thử sang ứng viên tiếp theo trong giới hạn `2` slot. Nếu `WRK-02` trả `transient_error` → **không đặt `coolingDown` hay phát `auto-switched`**, chuyển sang ứng viên tiếp theo. Trên `reactive_401` (`!isDefault && autoRefreshCodexOauth == true`, truyền `knownLastRefresh`), chỉ thử lại cùng URL `1` lần khi `WRK-02` trả `refreshed`/`already_fresh`.
   - **Kết thúc vòng lặp & Phản hồi (`API-PROXY-06..07`):**
     - **`200 OK`:** trả nguyên JSON gốc từ upstream (**tuyệt đối không** chèn hay ghi log `secret`/`access_token`/`refresh_token`/`auth.json`). Riêng `API-PROXY-06` gắn `X-AISW-Slot-Id: {slot.id}` và **`X-AISW-Slot-Name`**: chuẩn hóa từ `slot.name` sang chuỗi **visible ASCII đơn dòng (`0x20..=0x7E`)** bằng cách chuyển tự/loại bỏ ký tự ngoài ASCII và ký tự điều khiển, cắt `<= 64` ký tự (nếu rỗng sau chuẩn hóa thì bỏ qua header `X-AISW-Slot-Name`, không làm lỗi HTTP header; giữ nguyên `name` UTF-8 trong JSON).
     - **`429`, `5xx`, hoặc lỗi mạng:** trả thẳng nguyên HTTP status & body upstream (hoặc `502 ERR_UPSTREAM` JSON OpenAI nếu lỗi mạng/timeout) về Synara ngay lập tức; **tuyệt đối không đặt `coolingDown` trong `ProxyRuntimeState` hay phát `auto-switched`** để bảo toàn sticky prompt cache (~`98%`) cho luồng inference `/v1/responses`.
     - **Hết tối đa `min(2, candidates)` slot do `401`/`403` / `WRK-02`:** nếu có HTTP `401`/`403` từ upstream (`last_upstream_error`) → trả nguyên status & body lỗi upstream cuối; ngược lại nếu mọi slot thử đều lỗi đọc đĩa / `WRK-02` / lỗi mạng chưa có phản hồi HTTP upstream → trả **`502 ERR_UPSTREAM`** (JSON OpenAI).

### 2.3. Sơ đồ Luồng Proxy Request (Khớp 1-1 với Mục 2.2)

```mermaid
sequenceDiagram
    participant C as Synara Client
    participant P as Axum Proxy (127.0.0.1)
    participant RAM as ProxyRuntimeState & Affinity
    participant W2 as WRK-02 Isolated Refresh
    participant Up as ChatGPT Codex Upstream
    participant Log as Atomic api_usage.json

    C->>P: POST /v1/chat/completions or /v1/responses
    P->>P: Check Host + Constant-time Auth (Bearer first, else x-api-key) + Content-Encoding (identity/gzip/zstd) + Giải nén <= maxBodyBytes + model != empty
    alt Sai Host/Auth hoặc sai Encoding hoặc vượt maxBodyBytes hoặc JSON/model lỗi
        P-->>C: 401 ERR_UNAUTHORIZED / 415 ERR_UNSUPPORTED_MEDIA_TYPE / 413 ERR_PAYLOAD_TOO_LARGE / 400 ERR_VALIDATION
    else Hợp lệ
        P->>RAM: Trích sessionId (prompt_cache_key -> headers -> hash) & Sanitize body (bảo toàn prompt_cache_key, Safe headers)
        loop Tối đa 3 slot khác nhau khi còn slot eligible
            P->>RAM: Chọn slot S (Affinity còn eligible, else Fill-First)
            alt Không còn slot eligible
                Note over P: Thoát vòng lặp
            else Có slot S
                opt !S.isDefault & autoRefresh & exp <= now + 300s
                    P->>W2: IsolatedRefreshJob(pre_expiry)
                    W2-->>P: status
                end
                alt pre_expiry == needs_login
                    P->>RAM: Xóa affinity + chọn slot tiếp + Emit auto-switched(auth_401)
                else pre_expiry == transient_error
                    P->>RAM: coolingDown 60s + Emit auto-switched(network_error)
                else Sẵn sàng gọi Upstream
                    P->>Up: POST /backend-api/codex/responses (kèm session_id, originator, OpenAI-Beta)
                    alt 400 / 404 / 422
                        P-->>C: Trả thẳng 4xx về Client (kết thúc ngay, không failover)
                    else 401 & !S.isDefault & autoRefresh & chưa retry trên S
                        P->>W2: IsolatedRefreshJob(reactive_401, knownLastRefresh)
                        alt status in (refreshed, already_fresh)
                            P->>Up: Retry POST /backend-api/codex/responses (1 lần trên cùng S)
                            alt Retry 200 OK
                                P->>RAM: Cập nhật servingAccountId = S & lastUsedAt (stream / <= 64 MB)
                                P-->>Log: Ghi bất đồng bộ tokens + cacheReadTokens (cached_tokens)
                                P-->>C: HTTP 200 OK (hoặc 502 / failover nếu stream=false đứt)
                            else Retry 400 / 404 / 422
                                P-->>C: Trả thẳng 4xx về Client (kết thúc ngay)
                            else Retry 401 / 403
                                P->>RAM: Hạ bền state = needs-login + xóa affinity + Emit auto-switched(auth_401)
                            else Retry 429 / 5xx / Lỗi mạng
                                P->>RAM: Cooldown Retry-After (1..3600s) + Emit auto-switched
                            end
                        else transient_error
                            P->>RAM: coolingDown 60s + Emit auto-switched(network_error)
                        else needs_login
                            P->>RAM: Xóa affinity + chọn slot tiếp + Emit auto-switched(auth_401)
                        end
                    else 401/403 (isDefault hoặc !autoRefresh hoặc 403 lần đầu)
                        P->>RAM: Hạ bền state = needs-login + xóa affinity + Emit auto-switched(auth_401)
                    else 429 / 5xx / Lỗi mạng
                        P->>RAM: Cooldown Retry-After (1..3600s) + Emit auto-switched
                    else 200 OK SSE
                        P->>RAM: Cập nhật servingAccountId = S & lastUsedAt (RAM)
                        alt stream=false & buffer > 64 MB
                            P-->>C: HTTP 502 ERR_UPSTREAM
                        else stream=false & đứt kết nối giữa chừng
                            P->>RAM: coolingDown 60s + Emit auto-switched(network_error) (thử slot tiếp)
                        else Hoàn tất stream=true (đứt thì đóng + coolingDown 60s) hoặc JSON gộp <= 64 MB
                            P-->>Log: Ghi bất đồng bộ tokens + cacheReadTokens (response.completed -> cached_tokens)
                            P-->>C: HTTP 200 OK
                        end
                    end
                end
            end
        end
        alt Có last_upstream_error (HTTP 401/403/429/5xx)
            P-->>C: Trả nguyên HTTP status & body lỗi cuối
        else Đã thử >= 1 slot nhưng toàn lỗi mạng / WRK-02 (transient_error hoặc pre_expiry needs_login)
            P-->>C: HTTP 502 ERR_UPSTREAM
        else Ngay từ đầu 0 slot eligible
            P-->>C: HTTP 429 ERR_RATE_LIMITED
        end
    end
```

---

## 3. Phần C — Mô hình Lưu trữ Cục bộ, Nền tảng Windows & Bảo mật

1. **Cấu trúc Lưu trữ Cục bộ (`{appData}` trong LocalAppData):**
   - `{appData}/state.json`: `{ version: 1, codexAccounts, antigravityAccounts, activeAntigravityAccountId, proxyConfig, settings, toolSetups, modelRegistry }` — tuyệt đối không lưu `AccountState = "active"` (được suy diễn động khi dựng `AppSnapshot` từ `servingAccountId` / `activeAntigravityAccountId`), không lưu `runtimeState`, `cooldownUntil` hay secret. **Khả năng tương thích tiến hóa schema (*Schema Evolution Resilience*):** áp dụng **`default-on-missing`** cho mọi trường mới hoặc tùy chọn (`codexAccounts[].email = null`, `proxyConfig.maxBodyBytes = 67_108_864`, `settings.autoStartProxy = true`, `poolEnabled = true`, `weeklyLock = null`, `modelRegistry`, v.v.) và bỏ qua trường lạ (*ignore-unknown*) để tránh panic khi nâng cấp hoặc thiếu trường trong file cũ; chỉ sao lưu `state.corrupt.{epoch}.json` + đặt lại mặc định kèm `MSG22` khi file không parse được JSON hoặc sai kiểu cấu trúc gốc. `lastUsedAt` từ Proxy cập nhật vào RAM và flush xuống đĩa mỗi `>= 60s` (nếu có thay đổi) hoặc khi `CMD-26 quit_app`. **Bảo vệ PII:** `codexAccounts[].email` chỉ dùng hiển thị cục bộ trong `state.json`/`AppSnapshot`, bị ẩn `[REDACTED]` trong `Debug` của `CodexAuthInfo` / `StoredCodexAccount` / `CodexAccount` và tuyệt đối không ghi vào `ops.db`, `api_usage.json`, `auto-prime.log`, `CMD-31` (`prepare_assistance`), `CMD-35` (`export_usage`), hay nội dung Windows Toast.
   - `{appData}/proxy-key.dpapi`: API key `aisw_...` mã hóa DPAPI (`CryptProtectData`, cờ `CRYPTPROTECT_UI_FORBIDDEN`).
   - `{appData}/accounts/codex/{accountId}/auth.json`: OAuth Codex cô lập (`!isDefault`), có NTFS Directory Junction `{sessions, skills, rules}` + bản sao `config.toml`.
   - `{appData}/accounts/antigravity/{accountId}/cred.dpapi`: Blob DPAPI của `gemini:antigravity-unified`.
   - `{appData}/api_usage.json`: Tệp log thống kê token chạy ngầm (`ApiUsageReport`, ghi nguyên tử qua `MoveFileExW` dưới khóa `API_USAGE_LOCK`, áp dụng `default-on-missing` & `ignore-unknown`; nếu JSON hỏng cú pháp/sai kiểu thì sao lưu sang `api_usage.corrupt.{epoch}.json` và khởi tạo lại rỗng không chặn ứng dụng; giới hạn tối đa `500` dòng cộng dồn theo `(accountId, model)` — khi loại bỏ dòng `lastUsedAt` cũ nhất thì tính lại `totalRequests` và `total` theo các dòng còn lại, ghi nhận chính xác `cacheReadTokens` từ `input_tokens_details.cached_tokens`). Tuyệt đối không ghi secret/token/prompt/`prompt_cache_key`/email. Dữ liệu legacy không phải nguồn của tab Usage mới (Mục 4); không nhập ngược hay cộng vào `ops.db`.
   - `{appData}/auto-prime.log`: Log chạy `WRK-03`, chỉ ghi `timestamp`, `accountId`, `stage D1..D4`, kết quả (không ghi token/email/payload). Khi vượt `64 KB`, xoay vòng nguyên tử sang `auto-prime.log.1` (giữ tối đa 1 bản cũ).
2. **Ghi Tệp Nguyên Tử (`MoveFileExW`) & Bind IPv4 Loopback Tuyệt Đối:** Luôn giữ mutex nội bộ, ghi tệp tạm cùng thư mục mang hậu tố UUID, flush buffer và gọi Win32 `MoveFileExW` với cờ `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` (retry tối đa 3 lần cách 25ms nếu dính `ERROR_SHARING_VIOLATION`). Local Proxy luôn parse và bind chính xác `SocketAddrV4(127.0.0.1, port)` trực tiếp trên Tokio runtime (không bind wildcard `0.0.0.0` / `*:{port}`).
3. **Thực thi CLI `.exe` / `.cmd` / `.bat` an toàn trên Windows:**
   - Mọi đường dẫn thủ công (`manual` patch) bị kiểm tra loại bỏ shell metacharacters (`&|;><^%!"'\n\r`) tại `CMD-23`.
   - Với `.exe`: gọi trực tiếp qua `CreateProcessW` bằng mảng tham số.
   - Với `.cmd`/`.bat` shim (như `codex.CMD`, `npm.cmd`): ưu tiên phân giải script JS đích để gọi trực tiếp `node.exe` + JS file (riêng `npm.cmd` trỏ thẳng tới `node_modules\npm\bin\npm-cli.js` cùng thư mục); chỉ khi là batch shim đặc biệt không phân giải trực tiếp được mới chạy qua `%SystemRoot%\System32\cmd.exe /d /s /c` với tập động tác tĩnh cho phép (`codex`: `--version`, `login`, `app-server --stdio`; `npm`: `install -g @openai/codex@latest`; `agy`: `--version`, `login`, `login --status`, `logout`, `usage --json`, `update`), truyền `CODEX_HOME` qua biến môi trường, tuyệt đối không nội suy chuỗi từ người dùng vào shell.
   - Gắn cờ **`CREATE_NO_WINDOW` (`0x08000000`)** cho mọi tiến trình kiểm tra/lấy quota nền; riêng luồng interactive OAuth (`codex login`, `agy login`) chạy ở chế độ hiển thị console/browser chuẩn.
4. **Junction & Startup Registry:** Trước mọi lệnh xóa đệ quy (`CMD-07`, `CMD-13`, `CMD-25`), bắt buộc quét gỡ Reparse Point / NTFS Junction con để không xóa xuyên sang `{userProfile}/.codex`. Khóa `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AISwitcher` luôn ghi dạng bọc ngoặc kép `"{exe_path}" --minimized`.

---

## 4. Vận hành Codex: CMD-28..36 và telemetry

Bổ sung ngày 17/12/2026 theo yêu cầu triển khai plan Switcher Ops. Các giới hạn và chính sách dưới đây là mặc định triển khai; phần này bổ sung hợp đồng cũ, giữ nguyên Fill-first, API HTTP và cơ chế cô lập profile.

### 4.1. Phạm vi và quyền

CMD-28..36 dùng Tauri invoke, không thêm HTTP hay đổi API-PROXY-01..07. Chỉ webview nội bộ main của người dùng Windows hiện tại, kiểm tra ở backend theo caller thật và capability. Tray chỉ mở main qua CMD-26. Từ chối caller khác trước đọc dữ liệu. Không nhận URL, lệnh shell, đường dẫn, nội dung lỗi tự do hoặc khóa từ UI. DTO Rust serde camelCase là chuẩn, TypeScript phản chiếu. Từ chối trường dư. Thời gian UTC RFC3339, khoảng nửa mở [from,to), độ trễ ms không âm, ID mới UUID v4, accountId theo CMD-04 và phải tồn tại trừ bộ lọc lịch sử. Dấu ? cho phép null, query tùy chọn có thể bỏ. Số đếm nguyên không âm, truyền số lớn ngoài miền an toàn JS bằng chuỗi thập phân.

### 4.2. Request và response

| ID và invoke | Request schema | Kết quả và tác động |
|---|---|---|
| CMD-28 get_today | TodayQuery {} | TodayView {localDate,zone,revision,rules:Rule[],runs:Run[],upcoming:Occurrence[],slots:SlotHealth[],recovery,lastSuccessAt?,recent:Switch[],alerts:Alert[],storage} của ngày hệ thống. Trả 50 lần chuyển mới nhất trong ngày, gồm đổi serving và đổi thực tế được phân loại riêng. |
| CMD-29 save_schedule | ScheduleWrite {expectedRevision,rules:Rule[]} | TodayView sau thay toàn bộ lịch bằng CAS. [] xóa mọi lịch, giữ lượt đã chạy. |
| CMD-30 run_diagnostics | DiagnosticQuery {accountId?} | DiagnosticReport {checkedAt,steps:Step[]}. Kiểm tra theo worker, lỗi từng bước là dữ liệu. |
| CMD-31 prepare_assistance | AssistanceQuery {kind,accountId?} | AssistancePreview {text,generatedAt}. kind thuộc install, import, provider, synara, troubleshoot, report. Render mẫu cố định từ trạng thái hiện tại và kết quả CMD-30 gần nhất trong RAM cùng slot còn dưới 5 phút, thiếu thì ghi rõ. |
| CMD-32 get_usage | UsageQuery {from,to,accountId?,model?,offset?} | UsageView {summary:Stats,buckets:Bucket[],bySlot:Group[],byModel:Group[],switches:Switch[],nextOffset?,storage}. offset mặc định 0, phân trang 50 switch mới nhất theo at rồi id giảm dần, aggregate toàn khoảng. |
| CMD-33 get_switch_detail | SwitchQuery {switchId} | SwitchDetail {event:Switch,before:Sample?,after:Sample?,deltaUncached?,deltaHitPp?,reason?}. Tra cặp theo toàn bộ dữ liệu còn giữ, kể cả ngoài bộ lọc. |
| CMD-34 clear_telemetry | ClearQuery {confirm:true} | ClearResult {clearedAt,epoch}. Chỉ xóa lịch sử telemetry mới. |
| CMD-35 export_usage | ExportQuery giống UsageQuery bỏ offset | ExportView {version:1,from,to,summary,buckets,bySlot,byModel,storage}. Trả JSON cùng phép tính CMD-32, thay slot bằng bí danh đánh số theo lần xuất, bỏ ID, tên và dấu phiên. |
| CMD-36 retry_wakeup | RetryQuery {runId} | Run ở trạng thái queued sau CAS, chỉ một lần thử thủ công trước khi từng gửi, theo WRK-05. |

Rule {id,accountId,enabled,days,time} cho một slot Codex, days là tập 1..7 ISO không rỗng, time HH:mm 24h, giờ địa phương của máy theo ngày chạy. Tối đa 100 rule, ID duy nhất, không trùng slot × thứ × phút kể cả khi tắt. revision nguyên bắt đầu 0. Occurrence {ruleId,accountId,dueAt}. Run {id,ruleId,accountId,dueAt,status,reason?,retryable,sentAt?,finishedAt?} theo WRK-05. SlotHealth {accountId,serving,eligible,reason?,observedAt?,fiveHour,weekly} dùng QuotaWindow hiện có, observedAt là lần đọc thành công. recovery thuộc idle, checking, restored, degraded. storage thuộc ok, partial, unavailable. lastSuccessAt là lần hoàn tất thành công gần nhất của request người dùng được ghi nhận, null khi chưa biết.

Step {key,status,code?,at} theo WRK-06. Alert {id,kind,accountId?,runId?,action} theo bảng UI, chỉ giữ sự cố đang mở trong RAM. Event ops-changed → OpsChanged {area:today|usage|diagnostics} chỉ gửi main, gộp tối đa một lần/giây mỗi area sau khi commit hoặc đổi trạng thái RAM. UI đọc lại khi focus. Giữ nguyên các event cũ. Nếu kho hỏng CMD-28 vẫn trả snapshot với storage unavailable, danh sách phụ rỗng và revision 0, chặn ghi. CMD-30/31 vẫn dùng được.

Mọi lệnh trả Result với ErrorPayload cũ. ERR_UNAUTHORIZED cho sai caller, ERR_VALIDATION cho sai DTO/phạm vi, ERR_NOT_FOUND cho đối tượng đã mất, ERR_CONFLICT cho revision cũ, CAS thua hoặc đang chạy, ERR_INVALID_STATE cho kho không dùng được hoặc lượt không thể chạy lại. Không trả lỗi I/O thô. Query tối đa 31 ngày, from trước to, model phải thuộc mã đã quan sát hoặc unknown, offset nguyên không âm. Bộ lọc lịch sử không khớp trả kết quả rỗng.

Thông báo do main đăng ký, callback click của từng toast giữ Alert.id trong closure nội bộ main. Callback gọi CMD-26 open_main không initialTab rồi đọc CMD-28, chuyển tab today trong React và focus alert khớp id. Không còn id thì chỉ mở Today. Khi app đã thoát, toast cũ hết hiệu lực. Không dùng ops-changed để mang lệnh điều hướng.

Ngoại lệ phạm vi ngày của CMD-28 để bảo toàn cửa sổ CMD-36. runs kèm lượt hôm trước còn retryable tại thời điểm đọc. Không đưa các lượt này vào số lượt của ngày mới. Khi hết quyền retry, lượt hôm trước biến mất ở lần đọc tiếp theo.

### 4.3. Dữ liệu cục bộ

SQLite ops.db trong app data riêng cho user, ACL giới hạn cả WAL và backup, migration v1 trong transaction khi mở. Một writer, read snapshot nhất quán. Không đụng api_usage.json, không nhập ngược lịch sử thiếu chi tiết. Không gửi telemetry đi. Chỉ ghi trường liệt kê dưới đây. Cấm payload, prompt, output, đường dẫn, IP, header, token bí mật, lỗi thô, tên người dùng. Model chỉ lấy mã trong registry tin cậy, còn lại unknown.

| Bảng | Khóa và dữ liệu |
|---|---|
| meta, rules | singleton revision, epoch, clearedAt?, partialSince?, appRunning boolean (đặt true khi mở, false sau flush thành công khi quit). Rule theo id kèm effectiveFrom UTC do backend ghi cùng transaction lưu lịch theo WRK-05, index accountId. |
| runs | Run cộng localDate, minute gốc theo lịch, ruleVersion (bản Rule kèm effectiveFrom lúc tạo), retryCount, claimAt?. UNIQUE(accountId,localDate,minute), index dueAt. |
| requests | id, epoch, startedAt, endedAt, sessionTag?, model, status (success/error/cancelled), finalSlot?, ttftMs?, durationMs, attemptCount. Index (sessionTag,model,startedAt), endedAt. |
| attempts | PK (requestId,ordinal) FK cascade requests. accountId, startedAt, endedAt, HTTP status?, outcome (success/network/http/aborted), input?, cached?, output?, complete. Index (accountId,endedAt). |
| switches | Switch {id,at,kind:serving hoặc session,fromSlot?,toSlot?,reason,model?,beforeId?,afterId?}. ID request tham chiếu có thể null khi hết hạn. Index at. |
| quota_samples | PK (accountId,observedAt), fiveHour, weekly từ WRK-01 thành công, index observedAt. |

Giữ 30 ngày cho runs và telemetry, dọn mỗi ngày và khi mở. Không dọn rule hay run chưa kết thúc. CMD-34 tăng epoch, xóa requests, attempts, switches, quota_samples và reset partialSince cùng transaction. Xóa cả cache hiển thị và mốc ghép phiên trong RAM, bỏ mọi ghi epoch cũ kể cả request đang bay. Giữ lịch, runs, quota vận hành, api_usage.json và bản xuất của user. Khi CMD-13 xóa slot, chặn lịch bằng tra cứu state mới nhất, loại rule và tăng revision trong transaction riêng, đối soát lúc mở và trước mỗi lượt nếu crash giữa hai kho. Không tái sử dụng ID đã xóa. Lịch sử hiển thị “Slot đã xóa”. Không giữ khóa DB qua mạng.

### 4.4. Phép đo

Chỉ request sinh nội dung Codex đã qua xác thực và validation. Một request logic có 0..N lần gửi upstream, gồm retry cùng slot. Loại Prime, wakeup, health, quota, login và discovery. Stats {requests,successes,errors,cancelled,attempts,retries,failovers,input,output,cached,uncached,hitPct,missPct,requestsWithHitPct,p50Input,p95Input,p50TtftMs,p95DurationMs,coverage}. Bucket {start,end,stats} theo giờ UTC nếu khoảng tối đa 24h, dài hơn theo ngày UTC, cắt hai đầu theo query. Group {key,stats}. Chọn request theo endedAt. Slot filter chọn request có attempt trên slot, chỉ cộng attempt tương ứng. Đếm request distinct trong từng nhóm, tổng toàn cục không cộng các nhóm slot. retries là lần gửi tiếp theo cùng slot liền trước, failovers là lần đổi slot liền trước, tính vào slot đích. Switch lọc theo at, một trong hai đầu slot và model nếu chọn.

- Tổng token theo mọi attempt có số liệu cuối hợp lệ kể cả retry. Cộng riêng từng trường đã biết. Chỉ lấy cặp input I và cached C với 0 ≤ C ≤ I để tính cached, uncached = Σ(I−C), hitPct = 100 × ΣC / ΣI, missPct = 100 − hitPct. Mẫu rỗng hay mẫu số 0 trả null. Không làm tròn trước khi tính.
- Phân vị prompt và requestsWithHitPct dùng attempt thành công cuối của mỗi request thành công. Prompt size = I, gồm lịch sử và tool context. Tỷ lệ request có hit là % cặp hợp lệ I dương mà C dương. Phân vị nearest rank ceil(p × n), chỉ tính giá trị có thật. TTFT từ khi nhận đến delta nội dung đầu tiên quan sát được, duration đến kết thúc, dùng đồng hồ đơn điệu. Phân vị latency tính trên request thành công. coverage {inputN,outputN,pairedN,hitRequestDenom,promptN,ttftN,durationN} theo đúng mẫu trên. Không có mẫu trả null cho metric tương ứng.
- Serving là sự kiện auto-switched toàn app, giữ reason gốc, không suy ra đổi phiên. Session là hai request thành công liên tiếp cùng sessionTag đáng tin, cùng model xác định, khác slot cuối, không chồng lấn và cách nhau tối đa 30 phút. reason lấy từ lần failover liên quan nếu có, còn lại observed. Không ghép qua khoảng mất dữ liệu hoặc khởi động lại. Không ghép bằng hash prompt hay prompt_cache_key đơn lẻ.
- Sample {at,accountId,input?,cached?,uncached?,hitPct?,ttftMs?,durationMs,fiveHour?,weekly?,observedAt?} dùng attempt cuối và lần đọc quota cùng slot gần nhất trước hoặc tại endedAt trong 5 phút. Delta = sau trừ trước, hit theo điểm phần trăm. Thiếu trường thì delta liên quan null, reason missing_usage, missing_sample hoặc serving_only. Không quy quota giảm hay toàn bộ uncached cho việc đổi slot.

Khi lọc theo slot hoặc nhóm slot, phân vị và tỷ lệ cấp request thành công chỉ thuộc finalSlot. Ví dụ A lỗi rồi B trả thành công, A có attempt lỗi, B nhận mẫu prompt và latency. Trạng thái request vẫn tính theo kết quả toàn request.

### 4.5. Đọc chi tiết

```mermaid
sequenceDiagram
  participant UI
  participant IPC
  participant DB
  UI->>IPC: CMD-33 SwitchQuery
  alt Caller hoặc DTO sai
    IPC-->>UI: ErrorPayload
  else Hợp lệ
    IPC->>DB: Đọc switch và mẫu trong một snapshot
    alt Mất switch hoặc kho lỗi
      IPC-->>UI: ERR_NOT_FOUND hoặc ERR_INVALID_STATE
    else Còn switch
      IPC-->>UI: SwitchDetail kèm reason nếu thiếu
    end
  end
```

---

## 5. Mở Port LAN & Quản lý Nhiều API Key (`CMD-37..41`, Option K2 — CR 18/12/2026)

Bổ sung ngày 18/12/2026 theo Change Request đã duyệt (kế thừa và mở rộng [Mục 0–3](#0-quy-ước-kiểu-dùng-chung-vòng-đời-trạng-thái--ma-trận-lỗi)) cho hai năng lực mới:
1. **Mở Local Codex Proxy ra mạng LAN nội bộ (`allowLan`, opt-in mặc định TẮT)** kèm phòng vệ tầng socket, chống DNS rebinding và giới hạn tần suất sai xác thực.
2. **Quản lý nhiều API Key (`ProxyApiKeyMeta[]`)** theo phương án **K2** đã chốt (giữ Primary Key tại `proxy-key.dpapi`; lưu các key phụ mã hóa DPAPI tại `proxy-keys.dpapi`, chỉ cho phép xem/sao chép/xoay khóa từ cửa sổ `main`).

> Đồng bộ 1-1 với [UI Mục 8](ui.md#8-mở-port-lan--quản-lý-nhiều-api-key-cr-18122026) và [Worker Mục 6](worker.md#6-recovery-lan--đồng-bộ-lastusedat-nhiều-api-key-cr-18122026).

### 5.0. Quy ước Kiểu Dùng Chung, Phân quyền & Ma trận Lỗi

#### I. Ngữ cảnh Xác thực & Phạm vi Quyền

| Thành phần | Actor được phép | Cơ chế Xác thực & Ràng buộc Dữ liệu |
|---|---|---|
| **`CMD-17` (`reveal_proxy_api_key`), `CMD-18` (`rotate_proxy_api_key`), `CMD-23` (`update_app_settings`), `CMD-37..CMD-41`** | `Local Desktop User`, **chỉ WebView nội bộ `main`** | Thuộc nhóm capability `main`-only (`ops-commands`, tuyệt đối không cấp cho `tray`), bắt buộc gọi kiểm tra runtime `authorize(&webview)` (`webview.label() == "main"`, `window.label() == "main"`, origin thuộc allowlist nội bộ) **trước** khi parse JSON DTO, ghi cấu hình hay truy cập DPAPI/đĩa. Mọi lệnh từ `tray` hoặc origin ngoài bị từ chối ngay bằng `ERR_UNAUTHORIZED`. *(Thay thế [Mục 0.1](#01-ngữ-cảnh-xác-thực--phạm-vi-quyền) đối với `CMD-17`, `CMD-18`, `CMD-23`.)* |
| **`CMD-14` (`start_codex_proxy`) & `CMD-15` (`stop_codex_proxy`)** | `Local Desktop User` (`main` hoặc `tray`) | Thuộc `legacy-commands` trên cả `main` và `tray`. Chỉ bật/dừng listener theo đúng cấu hình `allowLan` / `bindHost` / `port` đã được `main` lưu bền trong `state.json`; cửa sổ `tray` không thể đổi `allowLan`, đọc secret hay xoay khóa. |
| **`API-PROXY-01..07` khi `allowLan == false` (Mặc định)** | `Local Client` (`127.0.0.1`) | Chỉ bind socket IPv4 loopback **`127.0.0.1:{port}`**. Kiểm tra TCP peer phải là `127.0.0.1` (giải bọc `::ffff:127.0.0.1` nếu IPv4-mapped IPv6), header `Host` phải là `127.0.0.1:{port}` hoặc `localhost:{port}` (không phân biệt hoa/thường), tắt toàn bộ CORS. `API-PROXY-01` (`GET /health`) trên `127.0.0.1` luôn miễn xác thực khóa; `API-PROXY-02..07` kiểm tra khóa hằng thời gian với toàn bộ khóa đang bật. |
| **`API-PROXY-01..07` khi `allowLan == true` (Opt-in)** | `Local Client` + `Private LAN Client` (chỉ dải nội bộ RFC 1918) | Bind socket **`0.0.0.0:{port}`**. Áp dụng bộ lọc 4 lớp tuần tự: (1) TCP peer thật (bỏ qua `X-Forwarded-For`/`Forwarded`) chỉ cho phép `127.0.0.1` hoặc RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); (2) Header `Host` chỉ nhận `127.0.0.1:{port}`, `localhost:{port}` (không phân biệt hoa/thường) hoặc `{local_lan_ipv4}:{port}` thuộc adapter IPv4 đang hoạt động của máy; (3) Giới hạn tần suất ngoài loopback (`>= 30` lần sai xác thực trước đó trong cửa sổ trượt `60s` → chặn từ lần thử thứ `31` bằng `429 ERR_RATE_LIMITED`); (4) `GET /health` từ IP khác `127.0.0.1` **bắt buộc** xác thực API key (`401 ERR_UNAUTHORIZED` nếu thiếu/sai), còn loopback `127.0.0.1` luôn miễn xác thực cho Diagnostics/Recovery. |

#### II. Danh mục Canonical Schemas Bổ sung / Cập nhật (`camelCase`)

Các trường mới trong cấu hình lưu trữ áp dụng **`default-on-missing`** và **`ignore-unknown`**; mọi request DTO của `CMD-37..CMD-41` áp dụng **`deny_unknown_fields`**.

| Tên Schema | Trường & Kiểu dữ liệu | Ràng buộc & Quy ước |
|---|---|---|
| `ProxyApiKeyMeta` | `{ id: string, name: string, keyPrefix: string, keyLast4: string, enabled: boolean, createdAt: string, lastUsedAt: string \| null }` | `id` sinh theo định dạng `pkey_{8hex}` (regex `^pkey_[0-9a-f]{8}$`). **Thứ tự chuẩn hóa `name` (áp dụng đồng nhất ở cả Rust & TypeScript):** kiểm tra `is_control()` trên chuỗi đầu vào thô (`\r`, `\n`, `\0` hoặc mọi ký tự điều khiển phải bị từ chối **trước** khi `trim()`), sau đó `trim()` và kiểm tra độ dài từ `1..=64` ký tự Unicode scalar; cho phép trùng tên (phân biệt bằng `id` và `keyLast4`). `keyPrefix` cố định `"aisw_"`; `keyLast4` là 4 ký tự cuối (`^[A-Za-z0-9]{4}$`) của secret `aisw_{32 Alphanumeric OsRng}`. Cài đặt `impl Debug` cho `ProxyApiKeyMeta` ẩn `name` và `key_last4` thành `"[REDACTED]"`. `createdAt` và `lastUsedAt` định dạng RFC 3339 UTC. |
| `ProxyConfig` (mở rộng) | `{ bindHost: "127.0.0.1" \| "0.0.0.0", allowLan: boolean, port: number, maxBodyBytes: number, failoverRemainingPct: 10 \| 5 \| 0, keyPrefix: string, keyLast4: string, extraKeys: ProxyApiKeyMeta[] }` | `allowLan` mặc định `false`, `bindHost` mặc định `"127.0.0.1"`, `extraKeys` mặc định `[]` và tối đa **`20`** key. Cài đặt custom `impl Debug` trên `ProxyConfig` ẩn `key_last4` thành `"[REDACTED]"`. **Chuẩn hóa bất biến & deserializer dung sai `serde_json::Value` cho TOÀN BỘ các trường của `ProxyConfig` (tuyệt đối không kích hoạt `MSG22` khi thiếu/`null`/sai kiểu trường bên trong `proxyConfig`):** (0) **Các trường cũ (`port`, `maxBodyBytes`, `failoverRemainingPct`, `keyPrefix`, `keyLast4`):** nếu thiếu, `null` hoặc sai kiểu JSON → rơi về mặc định an toàn (`8783`, `64 MB` (`67_108_864`), `5`, `"aisw_"`, `""`) rồi qua hàm chuẩn hóa phạm vi hiện hành; (1) **`allowLan` & `bindHost`:** nếu `allowLan` thiếu, `null` hoặc không phải boolean `true` tường minh → **fail-closed `allowLan = false, bindHost = "127.0.0.1"`**; nếu `bindHost` thiếu, `null` hoặc sai kiểu → `""`, nếu mang giá trị lạ ngoài `{"", "127.0.0.1", "0.0.0.0"}` → ép về `allowLan = false, bindHost = "127.0.0.1"`, và đồng bộ bất biến `bindHost = allowLan ? "0.0.0.0" : "127.0.0.1"`; (2) **`extraKeys[]`:** nếu thiếu, `null` hoặc không phải mảng JSON → đặt **`extraKeys = []`**; khi là mảng thì đọc từng phần tử qua `serde_json::Value`: phần tử bắt buộc là object có `id` string khớp `^pkey_[0-9a-f]{8}$`, `name` string hợp lệ `MSG33` (kiểm tra ký tự điều khiển trước `trim()`, độ dài `1..=64` sau `trim()`) và `keyLast4` string khớp `^[A-Za-z0-9]{4}$` (thiếu, `null` hoặc sai kiểu/định dạng ở bất kỳ trường nào trong 3 trường này → **bỏ qua loại phần tử**, không kích hoạt `MSG22`); với các trường còn lại: **`enabled` bắt buộc fail-closed** (thiếu, `null` hoặc không phải boolean JSON → ép **`enabled = false`**, tuyệt đối không fail-open thành `true`), mọi `keyPrefix != "aisw_"` ép về `"aisw_"`, `createdAt` thiếu/sai RFC 3339 → `""`, `lastUsedAt` thiếu/sai RFC 3339 → `null`; chuẩn hóa `name = name.trim()`, khử trùng `id` giữ phần tử đầu và cắt tối đa `20` phần tử. |
| `ProxyStatus` (mở rộng) | `{ state: "stopped" \| "running" \| "errored", baseUrl: string, lanBaseUrls: string[], servingAccountId: string \| null, servingAccountName: string \| null, error: string \| null }` | `baseUrl` luôn là `http://127.0.0.1:{port}/v1`. `lanBaseUrls` bằng `[]` khi `allowLan == false`; khi `allowLan == true`, chứa các URL `http://{ipv4}:{port}/v1` trích từ mọi interface IPv4 đang hoạt động (`IfOperStatusUp`) thuộc RFC 1918 (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, loại bỏ `127.0.0.0/8` và link-local `169.254.0.0/16`), loại trùng và sắp xếp ưu tiên `192.168.*` → `10.*` → `172.16–31.*`, cùng nhóm sắp tăng dần theo giá trị IPv4 32-bit. Vẫn trả `lanBaseUrls` dự kiến ngay cả khi Proxy đang `stopped`/`errored` (rỗng `[]` nếu máy không có adapter LAN hoạt động). Cài đặt custom `impl Debug` trên `ProxyStatus` che `lan_base_urls` thành `"[REDACTED]"`. Khi `state == "errored"`, trường `error` lưu chuỗi thông báo lỗi đã định dạng cho người dùng (tương ứng nội dung `MSG07` hoặc `MSG17`, không lưu ký tự placeholder thô). |
| `UpdateSettingsRequest` (`CMD-23`, mở rộng) | `{ codexBinaryPatch?: BinaryPathPatch, agyBinaryPatch?: BinaryPathPatch, proxyPort?: number, proxyMaxBodyMb?: number, allowLan?: boolean, autoStartProxy?: boolean, autoRefreshCodexOauth?: boolean, launchOnStartup?: boolean, minimizeToTrayOnClose?: boolean }` | Bổ sung `allowLan?: boolean`. Giá trị `null`/thiếu giữ nguyên cấu hình đang lưu. |
| `CreateProxyKeyRequest` (`CMD-37`) | `{ name: string }` | `deny_unknown_fields`; `name` kiểm tra không chứa ký tự điều khiển trước `trim()` và độ dài `1..=64` ký tự Unicode scalar sau `trim()` (`MSG33`). |
| `CreateProxyKeyResponse` (`CMD-37`) | `{ key: ProxyApiKeyMeta, secret: string, snapshot: AppSnapshot }` | Trả về metadata key vừa tạo, chuỗi `secret` đầy đủ (`aisw_...`) để UI hiển thị banner sao chép ngay và `AppSnapshot` mới nhất. Bổ sung `impl Drop` gọi `zeroize` cho `secret` (cùng `Debug` in `[REDACTED]`) trên **cả 3 DTO** `CreateProxyKeyResponse`, `RevealProxyKeyResponse` và `RotateProxyKeyResponse` trong tầng hợp đồng DTO Rust. |
| `ProxyKeyIdRequest` (`CMD-38`, `CMD-41`) | `{ keyId: string }` | `deny_unknown_fields`; `keyId` phải khớp regex `^pkey_[0-9a-f]{8}$` (`ERR_VALIDATION`). |
| `SetProxyKeyEnabledRequest` (`CMD-39`) | `{ keyId: string, enabled: boolean }` | `deny_unknown_fields`; `keyId` khớp regex `^pkey_[0-9a-f]{8}$`. |
| `RenameProxyKeyRequest` (`CMD-40`) | `{ keyId: string, name: string }` | `deny_unknown_fields`; `keyId` khớp regex `^pkey_[0-9a-f]{8}$`, `name` theo quy tắc `MSG33`. |
| `RevealProxyKeyResponse` (`CMD-17`, `CMD-38`) | `{ secret: string }` | Trả secret plaintext qua IPC **chỉ trên cửa sổ `main`**; cài đặt `Debug` in `[REDACTED]` và `impl Drop` gọi `zeroize` cho `secret`. |

#### III. Bảng Mã Lỗi Bổ sung (`ErrorCode` & `MSG*`)

Kế thừa toàn bộ [Bảng ErrorCode hiện hành](#04-bảng-mã-lỗi-thống-nhất-errorcode) và bổ sung/chính xác hóa các ánh xạ sau:

| `ErrorCode` | HTTP Status (Proxy) | Mã UI tương ứng (`MSG*`) | Điều kiện phát sinh |
|---|---|---|---|
| `ERR_UNAUTHORIZED` | `401` | — | Gọi `CMD-17`, `CMD-18`, `CMD-23`, `CMD-37..41` từ `tray` hoặc origin ngoài `main`; hoặc trên Proxy LAN: peer IP ngoài `127.0.0.1` + RFC 1918, `Host` không khớp allowlist, thiếu/sai API key (kể cả `GET /health` từ IP khác `127.0.0.1`). |
| `ERR_VALIDATION` | `400` | `MSG33` (cho `name`) / `MSG20` (fallback `keyId`) | `name` của key phụ rỗng / > 64 ký tự / chứa ký tự điều khiển (`MSG33`), hoặc `keyId` sai định dạng `^pkey_[0-9a-f]{8}$` (phòng vệ tầng IPC — UI hợp lệ không phát sinh; nếu xảy ra không ánh xạ nhầm sang thông báo tên `MSG33` mà fallback `MSG20`). |
| `ERR_CONFLICT` | `409` | `MSG07`, `MSG34` | `CMD-37`: số lượng `extraKeys` đã chạm trần `20` (`MSG34`); `CMD-14` / `CMD-23`: cổng bị tiến trình khác chiếm khi bật Proxy, đổi cổng hoặc chuyển `allowLan` (`MSG07`). |
| `ERR_NOT_FOUND` | `404` | `MSG20` | `CMD-38..41` chỉ tới `keyId` không tồn tại trong `state.json.proxyConfig.extraKeys`; HOẶC thiếu tệp/thiếu secret `keyId` tương ứng trong `proxy-keys.dpapi` riêng đối với `CMD-38` (`reveal_proxy_extra_key`) và `CMD-39` khi `enabled == true` (các lệnh `CMD-39 enabled == false`, `CMD-40` rename, và `CMD-41` xóa metadata orphan không thất bại nếu thiếu secret trong kho phụ). |
| `ERR_CREDENTIAL_STORE` | `500` | `MSG17` (`warnings`: `MSG35`) | Lỗi DPAPI / hỏng định dạng `proxy-key.dpapi` tại `CMD-14` / `CMD-17`, lỗi DPAPI `CryptProtectData` khi mã hóa key mới tại `CMD-18`, hoặc **double-fault** ở `CMD-18` / `CMD-37` / `CMD-41` (ghi `state.json` lỗi VÀ khôi phục/xóa DPAPI thất bại); tại `CMD-37` (không nhận `keyId`): lỗi DPAPI, tệp `proxy-keys.dpapi` hỏng/sai schema gốc hoặc chứa entry hiện hữu sai regex key/value; tại `CMD-38` / `CMD-39 (enabled == true)`: lỗi DPAPI, sai schema gốc hoặc giá trị `secret` của `keyId` được đọc sai định dạng `^aisw_[A-Za-z0-9]{32}$`; tại `CMD-41`: lỗi DPAPI, sai schema gốc hoặc entry khác ngoài `keyId` mục tiêu sai định dạng. Kho phụ hỏng bị khóa không cho ghi đè. **Quy tắc gắn `MSG35` tại `CMD-01` / `CMD-14`:** chỉ gắn **chuỗi thông báo tiếng Việt đầy đủ của `MSG35`** (`MSG35_EXTRA_KEY_STORE`, đồng bộ quy ước `MSG17`/`MSG22` trong `AppSnapshot.warnings`) khi tệp `proxy-keys.dpapi` tồn tại nhưng hỏng/sai schema gốc/lỗi DPAPI, HOẶC khi `extraKeys[]` có ít nhất 1 mục thiếu secret hoặc secret sai định dạng `^aisw_[A-Za-z0-9]{32}$` trong kho phụ; trường hợp cài mới (`!exists("proxy-keys.dpapi") && extraKeys.is_empty()`) hoàn toàn hợp lệ (không bật `MSG35`), và mọi entry mồ côi trong `proxy-keys.dpapi` không có trong `extraKeys[]` đều bị bỏ qua (không nạp RAM và không bật `MSG35`). *(Chủ đích bảo toàn kho: luồng đọc khởi động bỏ qua entry mồ côi khỏi RAM và không bật `MSG35`, còn lệnh ghi `CMD-37`/`CMD-41` thẩm định nghiêm ngặt toàn bộ entry hiện hữu để cấm ghi đè làm mất dữ liệu khi kho còn chứa entry sai định dạng.)* Primary Key vẫn hoạt động bình thường. |
| `ERR_UPSTREAM` | `502` | `MSG40` / `MSG41` (trả sẵn trong `ErrorPayload.message`) | Lưu cấu hình xuống `state.json` hoặc cập nhật `HKCU Run` thất bại trong `CMD-18`, `CMD-23`, `CMD-37`, `CMD-39`, `CMD-40`, `CMD-41`. **Hợp đồng `ErrorPayload`:** giữ nguyên schema `{ code, message, retryAfterSeconds? }`; Backend định dạng sẵn toàn văn chuỗi tiếng Việt **`MSG40`** (hoàn tác sạch) hoặc **`MSG41`** (nhánh **double-fault của `CMD-23`** khi hoàn tác `HKCU Run` ở Bước 4 hoặc phục hồi socket 2(b) ở Bước 3/4 cũng thất bại) kèm `{detail}` đã khử thông tin nhạy cảm / đường dẫn OS thô trực tiếp vào `ErrorPayload.message` để Frontend hiển thị thẳng `ErrorPayload.message` (không map tĩnh theo `ErrorCode`). |
| `ERR_RATE_LIMITED` | `429` | — | Peer LAN ngoài loopback có từ `30` lần sai xác thực trở lên (`>= 30` lần trước đó trong cửa sổ trượt đơn điệu `60s` theo `Instant`, chặn từ lần thử thứ `31`) trên HTTP Proxy (kèm header `Retry-After` từ `1..=60` giây). |

### 5.1. Hợp đồng Lệnh IPC & Thứ tự Khóa Đồng bộ

#### I. Quy ước Thứ tự Khóa (*Lock Ordering*) & `Merge-Under-Lock`

Để loại bỏ tuyệt đối nguy cơ deadlock và chống mất dữ liệu (*Lost Update*), mọi thao tác backend phải tuân thủ thứ tự khóa một chiều từ ngoài vào trong (`1 → 2 → 3 → 4`):
1. **`proxy_lifecycle_lock` (async):** bảo vệ mọi thao tác start/stop/rebind `ProxyServerHandle` **và mọi thao tác thay đổi `ProxyStatus` / reset `errored → stopped` (`CMD-01` Pha 1, `CMD-14`, `CMD-15`, `CMD-18`, `CMD-23`, `WRK-06`)**.
2. **`rotate_key_lock` (async):** tuần tự hóa thao tác đọc/xoay Primary Key và tạo/xem/bật-tắt/đổi tên/xóa `extraKeys` (`CMD-01` Pha 1, `CMD-14`, `CMD-15`, `CMD-17`, `CMD-18`, `CMD-23` nhánh lỗi/5b-2, `CMD-37..CMD-41`).
3. **`PROXY_KEY_LOCK` (sync mutex):** bảo vệ I/O đọc/ghi nguyên tử `MoveFileExW` lên `proxy-key.dpapi` và `proxy-keys.dpapi`. **Quy tắc lồng khóa bắt buộc:** bất kỳ lệnh nào ghi cả kho DPAPI và `state.json` (`CMD-18`, `CMD-37`, `CMD-41`) phải **giữ liên tục `PROXY_KEY_LOCK` bao ngoài `STATE_IO_LOCK` (`3 → 4`)**:
   - Đọc/cập nhật DPAPI dưới `PROXY_KEY_LOCK`, giành `STATE_IO_LOCK` ngắn hạn để ghi `state.json`, giải phóng `STATE_IO_LOCK` ngay sau khi `MoveFileExW` hoàn tất hoặc thất bại, sau đó (nếu cần hoàn tác) khôi phục byte cũ (hoặc xóa tệp mới nếu trước đó chưa tồn tại) lên tệp DPAPI trong khi vẫn giữ `PROXY_KEY_LOCK`, rồi mới nhả `PROXY_KEY_LOCK`. Không bao giờ nhả `3` rồi giành lại `3` khi đang giữ `4`.
4. **`STATE_IO_LOCK` (sync mutex, ngắn hạn):** chỉ giữ khi đọc-sửa-ghi `state.json` (tuyệt đối không giữ qua I/O mạng hay chờ lâu). Mọi lệnh ghi `state.json` bắt buộc dùng mẫu `Merge-Under-Lock`: đọc lại bản `state.json` mới nhất dưới `STATE_IO_LOCK`, chỉ vá trường thuộc phạm vi lệnh rồi ghi nguyên tử qua `MoveFileExW`.

*(Quy ước khóa lá `key_ram`, khóa `proxy_intent`, `warning_flags` & khóa nguyên tử `lan_state` trong `ProxyRuntimeState`)*:
- **Gom hai lớp bí mật vào MỘT khóa lá duy nhất `key_ram: RwLock<ProxyKeyRamState>` (`Debug` in `[REDACTED]`, xóa trắng bằng `zeroize_string` trước mỗi lần ghi đè/xóa/`Drop`):**
  - `ProxyKeyRamState` gồm:
    1. `api_key_secret: String`: chuỗi plaintext Primary Key chỉ tồn tại khi `ProxyServerState::Running` phục vụ `CMD-30` (`run_diagnostics` bước `models` gọi `GET http://127.0.0.1:{port}/v1/models`). Khi `CMD-30` kết thúc bước `models`, bản clone trong `DiagnosticContext` tự `zeroize` khi `Drop`; nếu `CMD-30` gặp `401` đúng lúc `CMD-18` vừa xoay khóa xong, được đọc lại `key_ram.api_key_secret` và thử lại `GET /v1/models` đúng `1` lần (trong hạn `5s`).
    2. `valid_key_hashes: { primary_hash: Option<[u8; 32]>, extra_hashes: Vec<(KeyId, [u8; 32])> }`: bảng hash SHA-256 `32`-byte trong RAM (tuyệt đối không giữ plaintext key phụ) dùng cho Proxy Bước 4.
  - **Bất biến & cập nhật nguyên tử:** cả `api_key_secret` lẫn `valid_key_hashes` đều rỗng khi Proxy không ở trạng thái `Running`, và mọi chuyển đổi trạng thái vào/ra `Running` (`CMD-14`, `CMD-15`, `CMD-23 errored`) đều giữ **`rotate_key_lock`** (`1 → 2`: `proxy_lifecycle_lock → rotate_key_lock`). `CMD-18` khi đang `Running` cập nhật đồng thời cả `api_key_secret` lẫn `valid_key_hashes.primary_hash` **trong cùng một write-lock `key_ram`** (loại trừ hoàn toàn race `401` giả với `CMD-30`). `CMD-37` & `CMD-39` chỉ cập nhật `key_ram` khi `ProxyServerState::Running` (dưới `rotate_key_lock`); `CMD-41` luôn xóa ngay `keyId` khỏi cả `key_ram.valid_key_hashes.extra_hashes` lẫn `extra_key_last_used`.
- **Khóa lá `proxy_intent: Mutex<{ desired: bool, epoch: u64 }>` (chống race `CMD-14` vs `CMD-15`/`CMD-18`):** mọi lệnh chủ động đổi ý định (`CMD-14` đặt `desired = true, epoch += 1`; `CMD-15` đặt `desired = false, epoch += 1`; `CMD-18`/`CMD-23` đặt `desired = false, epoch += 1` khi reset `errored → stopped`) đều ghi nhận `my_epoch` trước/khi chuyển trạng thái; mọi thao tác reset `errored → stopped` + cập nhật `proxy_intent` (`CMD-18`, `CMD-23`) đều chạy bên trong `proxy_lifecycle_lock` (`1 → 2`), còn `CMD-14` kiểm tra lại đúng `(desired == true && epoch == my_epoch)` **cả ngay khi vào `proxy_lifecycle_lock` lẫn ngay sau khi giành `rotate_key_lock`** trước khi đọc `state.json`, dừng listener cũ, nạp khóa và bind listener (tương tự `CMD-15` kiểm tra `(desired == false && epoch == my_epoch)` trong `proxy_lifecycle_lock`; còn `WRK-06` đọc cặp `(desired, my_epoch)` không tăng `epoch` và kiểm tra lại bên trong `proxy_lifecycle_lock`).
- **Tách cờ nguồn cảnh báo nội bộ trong `ProxyRuntimeState` (`warning_flags`):** tách `startup_warnings` theo 4 cờ nguồn độc lập (`corrupt_state_warning`, `proxy_key_warning`, `agy_key_warning`, `extra_key_warning`) và để `build_app_snapshot` tổng hợp `AppSnapshot.warnings[]` theo thứ tự khử trùng (`MSG22` nếu `corrupt_state_warning`, `MSG17` nếu `proxy_key_warning || agy_key_warning`, `MSG35` nếu `extra_key_warning`) — bảo đảm `CMD-14`/`CMD-18` chỉ gỡ `proxy_key_warning = false` mà tuyệt đối **không** xóa nhầm `MSG17` phát sinh từ Antigravity `CredReadW` lúc khởi động.
- **Khóa nguyên tử `lan_state`, chống self-deadlock `RwLock` & chống ghi đè kết quả quét cũ:** gom `(allow_lan, port, allowed_lan_ips, lanBaseUrls, last_scan)` vào một khóa `RwLock` đồng bộ (`lan_state`) của `ProxyRuntimeState`. Mọi nhánh quét OS adapter (chủ động `CMD-01`/`CMD-14`/`CMD-23` và thụ động `API-PROXY` Bước 2/`WRK-06`) đều chụp **`scan_started_at = Instant::now()` ngay trước khi quét adapter `IfOperStatusUp` ngoài mọi khóa RAM**; khi giành write-lock `lan_state` thuần RAM, các đường thụ động (`API-PROXY` Bước 2 và `WRK-06`, cũng như nhánh tái đồng bộ cùng cấu hình của `CMD-01`/`CMD-23`) bắt buộc kiểm tra thêm **`lan_state.last_scan.map_or(true, |prev| scan_started_at >= prev)`** cùng `lan_state.allow_lan == true && lan_state.port == scanned_port` rồi mới ghi `(allowed_lan_ips, lanBaseUrls, last_scan = Some(scan_started_at))` (tránh lượt quét chậm ghi đè kết quả mới hơn), **sau đó BẮT BUỘC nhả write-lock `lan_state` (và khóa tiết lưu quét adapter nếu có) rồi mới gọi `build_app_snapshot` / phát `snapshot-changed`**. Không bao giờ giữ `lan_state` qua I/O hay giành `rotate_key_lock` bên trong `lan_state`.

#### II. Quy tắc Dựng `AppSnapshot` (`build_app_snapshot`)
Khi dựng `AppSnapshot` cho `CMD-01`, `CMD-02`, sự kiện `snapshot-changed` và mọi lệnh trả `AppSnapshot`: tổng hợp `warnings[]` từ `warning_flags`, tính `proxyStatus.baseUrl = http://127.0.0.1:{lan_state.port}/v1` và `lanBaseUrls` từ `lan_state`, đồng thời hợp nhất `proxyConfig.extraKeys[].lastUsedAt` với bộ đệm RAM `runtime.extra_key_last_used` theo phép `max(stored.lastUsedAt, ram_ts)` sau khi **parse về `DateTime<Utc>`** (bỏ qua giá trị `null` hoặc không hợp lệ RFC 3339), giúp UI `ProxyKeysModal` hiển thị ngay thời điểm dùng gần nhất mà không phải chờ chu kỳ flush `60s`.

#### III. Bảng Hợp đồng Lệnh IPC (`CMD-01`, `CMD-02`, `CMD-14`, `CMD-15`, `CMD-17`, `CMD-18`, `CMD-23`, `CMD-37..CMD-41`)

| ID & Tên lệnh | Request Schema | Response Schema | Quy tắc Xử lý, Khóa & Rollback | Mã lỗi |
|---|---|---|---|---|
| `CMD-01` `load_snapshot` (cập nhật) | `EmptyRequest` | `AppSnapshot` | **Pha 1 (dưới `proxy_lifecycle_lock → rotate_key_lock → PROXY_KEY_LOCK → STATE_IO_LOCK`) với cờ nội bộ `boot_initialized: bool` (mặc định `false`, đọc/ghi bên trong `proxy_lifecycle_lock`):** đọc & chuẩn hóa `state.json` (Mục 5.0.II), đặt `corrupt_state_warning` nếu hỏng, đọc `proxy-key.dpapi` (lỗi → đặt `proxy_key_warning = true`, ngược lại `false`; riêng khi `boot_initialized == true && ProxyStatus.state == "running"` nếu thiếu `proxy-key.dpapi` thì **không tự sinh lại tệp**, chỉ bật `proxy_key_warning = true`) và `proxy-keys.dpapi` theo schema chặt Mục 5.3.II. **Quy tắc `extra_key_warning` (`MSG35`):** bỏ qua mọi entry mồ côi trong `proxy-keys.dpapi` không nằm trong `extraKeys[]`; nếu tệp `proxy-keys.dpapi` tồn tại mà hỏng/sai schema gốc/lỗi DPAPI, hoặc có mục trong `state.json.proxyConfig.extraKeys[]` thiếu secret hoặc secret sai định dạng `^aisw_[A-Za-z0-9]{32}$` trong kho phụ → giữ metadata để user thấy/xóa được, giữ Primary Key hoạt động và đặt `extra_key_warning = true`; ngược lại (kể cả cài mới `!exists("proxy-keys.dpapi") && extraKeys.is_empty()`) đặt `extra_key_warning = false`. **Xóa trắng (`zeroize`) toàn bộ buffer plaintext / JSON giải mã của `proxy-key.dpapi` và `proxy-keys.dpapi`.** **(a) Lần khởi động đầu (`!boot_initialized`):** khởi tạo `proxy_intent = { desired: settings.autoStartProxy, epoch: 0 }` (khớp `worker.md`), giữ `key_ram` rỗng trong RAM trước Pha 2, đánh dấu `boot_initialized = true`; nếu `proxy_key_ok == false` → đặt `ProxyStatus.state = "errored"` (`MSG17`) ngay trong `proxy_lifecycle_lock → rotate_key_lock` và bỏ qua Pha 2. **(b) Lần gọi lại lũy đẳng sau khởi động (`boot_initialized == true`, ví dụ WebView2 reload/remount):** chỉ đồng bộ lại `state.json` và `warning_flags`; **khi `ProxyStatus.state == "running"`, nếu `proxy-key.dpapi` bị thiếu thì KHÔNG tự sinh lại tệp (tránh lệch `state.json.proxyConfig.keyLast4` với `key_ram` đang phục vụ, chỉ bật `proxy_key_warning = true`), tuyệt đối KHÔNG ghi đè `proxy_intent`, KHÔNG xóa trắng `key_ram` (chỉ giữ `key_ram` rỗng khi Proxy không chạy), KHÔNG chuyển `ProxyStatus.state` từ `"running"` sang `"errored"` mà không dừng handle (giữ nguyên listener và `key_ram` đang phục vụ nếu đang chạy), và BỎ QUA hoàn toàn Pha 2 (`start_proxy_internal`)**. Nhả lần lượt **`STATE_IO_LOCK → PROXY_KEY_LOCK → rotate_key_lock`**, sau đó khi vẫn còn giữ `proxy_lifecycle_lock` (ngoài `rotate_key_lock` và `lan_state`): xác định `(eff_allow_lan, eff_port)` — **khi `ProxyStatus.state == "running"`, nếu `state.json` bị sửa ngoài tiến trình làm lệch `(allowLan, port)` so với listener thực tế đang giữ trên `ProxyServerHandle`, luôn bám theo `(allow_lan, port)` của listener đang chạy cho tới khi dừng/rebind để không lệch `owns_listener` và `API-PROXY` Bước 1–2**; nếu `eff_allow_lan == true` chụp **`scan_started_at = Instant::now()` ngay trước khi quét** các adapter `IfOperStatusUp` ngoài khóa lấy `(ips, urls, Some(scan_started_at))`, ngược lại `(Vec::new(), Vec::new(), None)`, rồi giành write-lock `lan_state`: nếu đây là lần gọi lại sau khởi động (`was_boot_initialized`) và `(lan_state.allow_lan, lan_state.port) == (eff_allow_lan, eff_port)` thì chỉ ghi khi **`lan_state.last_scan.map_or(true, |prev| scan_started_at >= prev)`** (tránh ghi đè kết quả quét mới hơn từ `API-PROXY` Bước 2), còn lại **cập nhật đầy đủ `(port = eff_port, allow_lan = eff_allow_lan, allowed_lan_ips = ips, lanBaseUrls = urls, last_scan)`** (bảo đảm `ProxyStatus.baseUrl` luôn đúng ngay cả khi bỏ qua Pha 2) và nhả `lan_state`. Sau đó **nhả `proxy_lifecycle_lock`** trước Pha 2 và trước các kiểm tra CLI / AGY ngoài tiến trình. **Pha 2 (chỉ chạy ở lần khởi động đầu `!boot_initialized`):** nếu `settings.autoStartProxy == true` và `proxy_key_ok == true`, đọc `(desired == true, my_epoch)` từ `proxy_intent` rồi gọi quy trình `start_proxy_internal` của `CMD-14` (tự giành `proxy_lifecycle_lock → rotate_key_lock`, nếu bind thất bại thì `start_proxy_internal` đặt `ProxyStatus.state = "errored"` `MSG07`, xóa trắng `key_ram`, xóa `sessionAffinity`, phát `snapshot-changed` + `rebuild_tray`, và `CMD-01` nuốt lỗi trả `Ok(AppSnapshot)`). Không bao giờ trả lỗi chặn khởi động app. | `—` |
| `CMD-02` `get_snapshot` (cập nhật) | `EmptyRequest` | `AppSnapshot` | Dựng `AppSnapshot` từ bộ nhớ/trạng thái hiện tại: đọc `ProxyStatus.baseUrl` + `lanBaseUrls` từ `lan_state`, `warnings` từ `warning_flags` (`AppSnapshot.warnings` trả chuỗi thông báo đầy đủ giống `CMD-01`) và hợp nhất `extraKeys[].lastUsedAt` trực tiếp từ cache RAM `ProxyRuntimeState` kết hợp `lan_state` (không quét lại adapter mạng gây chặn UI). | — |
| `CMD-14` `start_codex_proxy` (cập nhật) | `EmptyRequest` | `AppSnapshot` | Cho phép gọi từ `main` hoặc `tray`. `CMD-14` cập nhật `proxy_intent = { desired: true, epoch += 1 }` lấy `my_epoch` trước khi vào `start_proxy_internal` (`WRK-06` đọc `(desired == true, my_epoch)` từ `proxy_intent` mà **không** tự tăng `epoch` hay sửa `desired`). Dưới **`proxy_lifecycle_lock` (`1`)**: kiểm tra **`proxy_intent.desired == true && proxy_intent.epoch == my_epoch`** (nếu lệch do `CMD-15` mới hơn → nhả `proxy_lifecycle_lock`, thoát sạch không chạm state/listener và trả **`Ok(AppSnapshot)`** cho `CMD-14` / `Ok(())` cho `WRK-06`). **Tiếp theo giành ngay `rotate_key_lock` (`1 → 2`)** *(giữ xuyên suốt tới khi hoàn tất hoặc lỗi)* và **kiểm tra lại `proxy_intent.desired == true && proxy_intent.epoch == my_epoch` TRƯỚC khi đọc `state.json` hay dừng listener nào** (nếu lệch do `CMD-15`/`CMD-18` vừa xen vào lúc chờ `rotate_key_lock` → nhả `rotate_key_lock → proxy_lifecycle_lock`, thoát sạch không dừng handle/không giải mã DPAPI/không bind và trả `Ok(AppSnapshot)` cho `CMD-14` / `Ok(())` cho `WRK-06`). Khi đã giữ đồng thời `proxy_lifecycle_lock → rotate_key_lock`, **giành ngắn `STATE_IO_LOCK` (`1 → 2 → 4`, nhả ngay lập tức trước khi chạm `PROXY_KEY_LOCK` để giữ đúng chiều khóa một chiều)** đọc lại bản `state.json` mới nhất lấy `(allowLan, bindHost, port, extraKeys)` — loại bỏ hoàn toàn TOCTOU với cả `CMD-23` lẫn `CMD-37..41`. **(1) Lũy đẳng:** nếu `ProxyStatus.state == "running"` và `owns_listener(port, allowLan) == true` → nhả `rotate_key_lock → proxy_lifecycle_lock` và trả ngay `AppSnapshot` (`Ok(())` cho `WRK-06`). **(2) Khởi chạy khi chưa chạy hoặc listener chưa khớp:** nếu còn handle listener cũ đang sống nhưng lệch `(bindHost, port)`, dừng handle cũ (`stop`, tối đa `3s`), xóa `sessionAffinity`, xóa trắng (`zeroize`) `key_ram`, và đặt tạm `ProxyStatus.state = "stopped"`, `servingAccountId = null`, `servingAccountName = null`, `error = null` (bảo toàn bất biến `key_ram` rỗng khi không `Running` ngay cả khi bước DPAPI/bind phía sau lỗi). Dưới `proxy_lifecycle_lock → rotate_key_lock → PROXY_KEY_LOCK` (`1 → 2 → 3`), giải mã Primary Key từ `proxy-key.dpapi` (lỗi → đặt `proxy_key_warning = true`, xóa trắng `key_ram`, đặt `ProxyStatus = { state: "errored", baseUrl, lanBaseUrls, servingAccountId: null, servingAccountName: null, error: <chuỗi đã format từ MSG17> }`, xóa `sessionAffinity`, nhả hết `PROXY_KEY_LOCK → rotate_key_lock → proxy_lifecycle_lock`, phát `snapshot-changed` + `rebuild_tray`, trả `ERR_CREDENTIAL_STORE` `MSG17`) và đọc `proxy-keys.dpapi` theo schema chặt Mục 5.3.II (thành công giải mã Primary Key → đặt `proxy_key_warning = false`, giữ nguyên `agy_key_warning`; áp dụng cùng quy tắc `extra_key_warning` `MSG35` của `CMD-01`). **Lọc & tính sẵn hash (`next_hashes`)** từ chính bản `extraKeys` vừa đọc trong `rotate_key_lock`: chỉ tính `SHA-256(secret)` và nạp vào `extra_hashes` các mục thỏa **đồng thời `key.enabled == true` VÀ tồn tại giá trị `secret` khớp regex `^aisw_[A-Za-z0-9]{32}$`** (thiếu hoặc sai regex → bỏ qua tuyệt đối không băm/nạp RAM). **Xóa trắng (`zeroize`) toàn bộ buffer JSON/secret giải mã từ `proxy-keys.dpapi` và nhả `PROXY_KEY_LOCK`** (vẫn giữ `rotate_key_lock`). Nếu `allowLan == true` chụp **`scan_started_at = Instant::now()` trước khi quét OS adapter `IfOperStatusUp` ngoài khóa** (hoặc lấy rỗng + `None` nếu `false`), cập nhật write-lock `lan_state` (`port`, `allow_lan`, `allowed_lan_ips`, `lanBaseUrls`, `last_scan`) và `ProxyStatus.baseUrl = http://127.0.0.1:{port}/v1`, rồi thực hiện `TcpListener::bind` **`0.0.0.0:{port}`** khi `allowLan == true` hoặc **`127.0.0.1:{port}`** khi `allowLan == false`. Lỗi bind cổng → xóa trắng `primary_secret` & `key_ram`, đặt `ProxyStatus = { state: "errored", baseUrl, lanBaseUrls, servingAccountId: null, servingAccountName: null, error: <chuỗi thông báo đã format từ MSG07> }`, xóa `sessionAffinity`, nhả `rotate_key_lock → proxy_lifecycle_lock`, phát `snapshot-changed` + `rebuild_tray` và trả `ERR_CONFLICT` (`MSG07`). Bind thành công → dưới write-lock `key_ram` nạp nguyên tử `api_key_secret` + `valid_key_hashes` (`primary_hash` + `extra_hashes`), chọn `servingAccountId = first_eligible?.id` (hoặc `null`), đặt `ProxyStatus.state = "running"`, `error = null` **TRƯỚC** khi gọi `spawn_with_listener(listener, router_state)` và lưu vào `ProxyServerHandle` (cập nhật cặp `(expected_bind_ip, port)` cho `owns_listener`), rồi mới nhả `rotate_key_lock → proxy_lifecycle_lock`, phát `snapshot-changed` và gọi `rebuild_tray`. | `ERR_CONFLICT`, `ERR_CREDENTIAL_STORE` |
| `CMD-15` `stop_codex_proxy` (cập nhật) | `EmptyRequest` | `AppSnapshot` | Cho phép gọi từ `main` hoặc `tray`. Cập nhật `proxy_intent = { desired: false, epoch += 1 }` lấy `my_epoch`, sau đó giành `proxy_lifecycle_lock`: **kiểm tra lại `proxy_intent.desired == false && proxy_intent.epoch == my_epoch`** (nếu có `CMD-14` mới hơn đã tăng `epoch` → thoát sạch không dừng listener, nhả khóa và trả `Ok(AppSnapshot)`). Ngược lại, dừng listener (`stop`, tối đa `3s`) bất kể đang bind `127.0.0.1` hay `0.0.0.0`. Sau đó **giành `rotate_key_lock` (`1 → 2`)** để đồng thời **xóa trắng `zeroize` toàn bộ `key_ram` (`api_key_secret` + `valid_key_hashes`)**, xóa `sessionAffinity`, giữ nguyên `lanBaseUrls` dự kiến nếu `allowLan == true`, cập nhật `ProxyStatus.state = "stopped"`, `servingAccountId = null`, `servingAccountName = null`, `error = null`, rồi nhả `rotate_key_lock` và `proxy_lifecycle_lock`; phát `snapshot-changed` và `rebuild_tray`. | — |
| `CMD-17` `reveal_proxy_api_key` (cập nhật) | `EmptyRequest` | `RevealProxyKeyResponse` | Kiểm tra `authorize(&webview)` (`main`-only) **trước** parse DTO. Tuần tự dưới `rotate_key_lock → PROXY_KEY_LOCK`: giải mã `proxy-key.dpapi`, trả `RevealProxyKeyResponse { secret }` (`zeroize` khi `Drop`). | `ERR_UNAUTHORIZED`, `ERR_NOT_FOUND`, `ERR_CREDENTIAL_STORE` |
| `CMD-18` `rotate_proxy_api_key` (cập nhật) | `EmptyRequest` | `RotateProxyKeyResponse` | Kiểm tra `authorize(&webview)` (`main`-only) **trước** parse DTO. Dưới **`proxy_lifecycle_lock → rotate_key_lock → PROXY_KEY_LOCK`** (`1 → 2 → 3`): đọc **raw byte cũ** của `proxy-key.dpapi` (không giải mã file cũ để vẫn tự phục hồi được khi `proxy-key.dpapi` từng bị hỏng lúc khởi động như `CMD-01`), sinh & mã hóa DPAPI Primary Key mới ghi qua `MoveFileExW`. Trong khi **vẫn giữ `PROXY_KEY_LOCK`**, giành `STATE_IO_LOCK` `Merge-Under-Lock` lưu `keyPrefix`/`keyLast4` mới vào `state.json` rồi nhả `STATE_IO_LOCK`. Nếu ghi `state.json` lỗi → cố khôi phục raw byte cũ lên `proxy-key.dpapi` (hoặc xóa tệp mới tạo nếu trước đó chưa tồn tại) khi vẫn giữ `PROXY_KEY_LOCK`: **(a) Hoàn tác DPAPI thành công:** nhả `PROXY_KEY_LOCK → rotate_key_lock → proxy_lifecycle_lock`, xóa trắng `secret` mới và trả `ERR_UPSTREAM` (`MSG40` dựng sẵn vào `ErrorPayload.message`); **(b) Double-fault (hoàn tác/xóa DPAPI cũng thất bại):** đặt `proxy_key_warning = true`, giữ nguyên `key_ram` hiện hành (không nạp secret chưa trả về), xóa trắng `secret` mới, **nhả lần lượt `PROXY_KEY_LOCK → rotate_key_lock → proxy_lifecycle_lock`** rồi phát `snapshot-changed` + `rebuild_tray` và trả **`ERR_CREDENTIAL_STORE` (`MSG17`)** *(không trả `MSG40`)*. Thành công → nếu Proxy đang ở trạng thái `ProxyServerState::Running` thì **dưới một write-lock `key_ram` duy nhất** cập nhật nguyên tử đồng thời `api_key_secret` (zeroize cũ) và `valid_key_hashes.primary_hash = SHA-256(secret)` (khi Proxy dừng giữ `key_ram` rỗng — `CMD-14` sẽ nạp lại khi bật); đọc trước **`was_proxy_key_errored = warning_flags.proxy_key_warning`** rồi đặt **`proxy_key_warning = false`** (giữ nguyên `agy_key_warning`); nếu **`ProxyStatus.state == "errored" && was_proxy_key_errored`** thì ngay trong `proxy_lifecycle_lock` đặt lại `ProxyStatus.state = "stopped"`, `error = null` và cập nhật **`proxy_intent = { desired: false, epoch += 1 }`** (chống `WRK-06` tự bật Proxy ngoài ý muốn và loại trừ race với `CMD-14`, đồng thời không xóa nhầm `errored` do `MSG07`; nếu đang `Running` thì giữ nguyên `Running` và `proxy_intent`); **bắt buộc giữ nguyên** kho `proxy-keys.dpapi` và (nếu Proxy đang chạy) toàn bộ `extra_hashes` trong `key_ram`. **Nhả lần lượt `PROXY_KEY_LOCK → rotate_key_lock → proxy_lifecycle_lock`** rồi mới dựng snapshot, phát `snapshot-changed` + **`rebuild_tray`**; xóa trắng biến tạm `secret` sau khi dựng `RotateProxyKeyResponse`. | `ERR_UNAUTHORIZED`, `ERR_CREDENTIAL_STORE`, `ERR_UPSTREAM` |
| `CMD-23` `update_app_settings` (cập nhật) | `UpdateSettingsRequest` | `AppSnapshot` | **Bước 1 — Phân quyền & Validate fail-fast:** gọi `authorize(&webview)` (`main`-only) **trước** deserialize DTO; validate `proxyPort`, `proxyMaxBodyMb`, binary paths. **Bước 2 — Giành `proxy_lifecycle_lock` (giữ xuyên Bước 2–5 chống TOCTOU với `CMD-14`/`15`) & Rebind:** trong khóa, đọc bản `state.json` mới nhất (dưới `STATE_IO_LOCK` ngắn rồi nhả) và đọc `proxyRunning`, `oldAllowLan`, `oldBindHost`, `oldPort`, `oldBaseUrl`, `oldLanBaseUrls`, `oldRouterState` từ `ProxyRuntimeState`/`ProxyServerHandle`. Nếu `proxyRunning == true` và (`targetPort != oldPort` hoặc `targetAllowLan != oldAllowLan`): (a) Nếu đổi `port`: pre-bind `TcpListener(targetBindHost, targetPort)` (giữ listener cũ chạy); thất bại → trả `ERR_CONFLICT` (`MSG07`); (b) Nếu cùng `port` & đổi `allowLan`: dừng listener cũ (`ProxyServerHandle::stop`, tối đa `3s`) rồi bind `(targetBindHost, port)`; thất bại → lập tức bind lại `(oldBindHost, port)`, dựng `ProxyRouterState` cũ, **gọi `ProxyServerHandle::spawn_with_listener` và gán lại handle phục hồi vào `ProxyServerHandle` (đồng thời khôi phục cặp `(expected_bind_ip, port)` của `owns_listener` về `(oldBindHost, port)`)** (nếu phục hồi/spawn lỗi → **giành `rotate_key_lock` (`1 → 2`)** đặt `ProxyStatus = { state: "errored", baseUrl: oldBaseUrl, lanBaseUrls: oldLanBaseUrls, servingAccountId: null, servingAccountName: null, error: <chuỗi đã format từ MSG07> }`, xóa trắng `zeroize` `key_ram`, xóa `sessionAffinity`, **nhả `rotate_key_lock` và `proxy_lifecycle_lock` trước khi phát `snapshot-changed` + `rebuild_tray`**), không sửa `state.json` và trả `ERR_CONFLICT` (`MSG07`). **Bước 3 — Cập nhật `HKCU Run` (nếu `launchOnStartup` đổi):** nếu ghi Registry lỗi → thả `new_listener` ở 2(a) trả `ERR_UPSTREAM` (`MSG40` dựng sẵn vào `ErrorPayload.message`), hoặc nếu đã qua 2(b) thì thả `new_listener`, bind lại `(oldBindHost, oldPort)`, **dựng `ProxyRouterState` cũ và `spawn_with_listener` gán lại vào `ProxyServerHandle` (đồng thời khôi phục cặp `(expected_bind_ip, port)` của `owns_listener` về `(oldBindHost, oldPort)`)** (phục hồi socket thành công → trả `ERR_UPSTREAM` `MSG40`; **double-fault** phục hồi socket cũng lỗi → **giành `rotate_key_lock`** đặt `ProxyStatus = { state: "errored", baseUrl: oldBaseUrl, lanBaseUrls: oldLanBaseUrls, servingAccountId: null, servingAccountName: null, error: <chuỗi đã format từ MSG07> }`, xóa trắng `zeroize` `key_ram`, xóa `sessionAffinity`, **nhả `rotate_key_lock` và `proxy_lifecycle_lock` trước khi phát `snapshot-changed` + `rebuild_tray`** và trả **`ERR_UPSTREAM` (`MSG41` dựng sẵn vào `ErrorPayload.message`)**). **Bước 4 — Lưu `state.json` dưới `STATE_IO_LOCK` (`Merge-Under-Lock`):** vá `bindHost`, `allowLan`, `port`, `maxBodyBytes`, `settings`, `toolSetups` và ghi `MoveFileExW`. Nếu ghi đĩa lỗi → hoàn tác `HKCU Run` (nếu đã đổi ở Bước 3, ghi nhận cờ `reg_rollback_ok`), đồng thời thả `new_listener` của 2(a) hoặc thả `new_listener`, bind lại `(oldBindHost, oldPort)` và **`spawn_with_listener` gán lại vào `ProxyServerHandle` (đồng thời khôi phục cặp `(expected_bind_ip, port)` của `owns_listener` về `(oldBindHost, oldPort)`)** của 2(b) (ghi nhận cờ `sock_rollback_ok`; nếu phục hồi socket lỗi → **giành `rotate_key_lock`** đặt `ProxyStatus = { state: "errored", baseUrl: oldBaseUrl, lanBaseUrls: oldLanBaseUrls, servingAccountId: null, servingAccountName: null, error: <chuỗi đã format từ MSG07> }`, xóa trắng `zeroize` `key_ram`, xóa `sessionAffinity`, **nhả `rotate_key_lock` và `proxy_lifecycle_lock` trước khi phát `snapshot-changed` + `rebuild_tray`**), giữ nguyên cấu hình cũ trong RAM: nếu cả `reg_rollback_ok && sock_rollback_ok` thì trả `ERR_UPSTREAM` (`MSG40` dựng sẵn vào `ErrorPayload.message`), ngược lại (**double-fault**) trả **`ERR_UPSTREAM` (`MSG41` dựng sẵn vào `ErrorPayload.message`)** *(khử chi tiết nhạy cảm)*. **Bước 5 — Kích hoạt theo thứ tự chống `401` giả & giữ đúng chiều khóa (`proxy_lifecycle_lock → rotate_key_lock → lan_state`):** (5a) nếu đã pre-bind ở nhánh 2(a), lấy và dừng `old_handle.stop().await` (tối đa `3s`) để đóng socket cũ; **(5b) cập nhật đồng bộ TRƯỚC khi mở listener mới nhận kết nối** theo đúng 3 tiểu bước tách biệt (không lồng khóa, không OS I/O trong khóa): **(5b-1)** nếu `targetAllowLan == true` chụp **`scan_started_at = Instant::now()`** rồi quét OS adapter `IfOperStatusUp` **ngoài mọi khóa RAM** lấy `(scanned_ips, scanned_urls, Some(scan_started_at))` (nếu `false` → `(Vec::new(), Vec::new(), None)`); **(5b-2)** nếu Proxy đang ở `state == "errored"` do xung đột cổng cũ `MSG07` (`!warning_flags.proxy_key_warning`) mà **`targetPort != oldPort || targetAllowLan != oldAllowLan`** → giành **`rotate_key_lock` (`1 → 2`)** đặt `ProxyStatus.state = "stopped"`, `error = null`, cập nhật **`proxy_intent = { desired: false, epoch += 1 }`** (để `WRK-06` không tự bật trước khi user bấm Start) rồi nhả `rotate_key_lock`; **(5b-3)** cập nhật RAM thuần dưới khóa lá ngắn (không I/O): `max_body_bytes`, `minimize_to_tray_on_close`, và write-lock `lan_state`: **nếu `proxyRunning && targetAllowLan == oldAllowLan && targetPort == oldPort && targetAllowLan == true` thì kiểm tra thêm `lan_state.last_scan.map_or(true, |prev| scan_started_at >= prev)` trước khi cập nhật** (đồng nhất `API-PROXY` Bước 2 / `WRK-06`), còn lại ghi trực tiếp `(port = targetPort, allow_lan = targetAllowLan, allowed_lan_ips = scanned_ips, lanBaseUrls = scanned_urls, last_scan)` rồi nhả ngay `lan_state` (`ProxyStatus.baseUrl = http://127.0.0.1:{targetPort}/v1` dẫn xuất trực tiếp từ `lan_state.port`); (5c) nếu có `new_listener` (nhánh 2(a) hoặc 2(b)), gọi `ProxyServerHandle::spawn_with_listener(new_listener, router_state)` và lưu vào `ProxyServerHandle` (cập nhật `(expected_bind_ip, targetPort)` cho `owns_listener`); (5d) nhả `proxy_lifecycle_lock`, phát `snapshot-changed`, gọi `rebuild_tray` và trả `AppSnapshot`. | `ERR_UNAUTHORIZED`, `ERR_VALIDATION`, `ERR_CONFLICT`, `ERR_CLI_MISSING`, `ERR_UPSTREAM` |
| `CMD-37` `create_proxy_api_key` | `CreateProxyKeyRequest` | `CreateProxyKeyResponse` | Gọi `authorize(&webview)` (`main`-only) trước parse DTO; validate `name` (`MSG33`). Giành `rotate_key_lock → PROXY_KEY_LOCK`: giành `STATE_IO_LOCK` ngắn đọc/chuẩn hóa `state.json` kiểm tra `extraKeys.len() < 20` rồi **nhả `STATE_IO_LOCK`** (nếu `>= 20` → trả `ERR_CONFLICT` `MSG34` trước khi đụng DPAPI). Đọc/giải mã `proxy-keys.dpapi` theo schema chặt Mục 5.3.II (khởi tạo kho rỗng `{ version: 1, secrets: {} }` nếu chưa có tệp; nếu tệp tồn tại mà hỏng/sai schema gốc/có bất kỳ entry hiện hữu nào sai regex key/value → trả `ERR_CREDENTIAL_STORE` `MSG17`, **cấm** ghi đè). Sinh `id = pkey_{8hex}` không trùng với cả `state.json.extraKeys` lẫn key sẵn có trong `proxy-keys.dpapi`, sinh `secret = aisw_{32 Alphanumeric OsRng}`. Sao lưu byte cũ `proxy-keys.dpapi` (ghi nhớ tệp có tồn tại hay không), thêm `secret` mới vào map và ghi DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) qua `MoveFileExW` + ACL user hiện tại (xóa trắng buffer JSON plaintext sau khi mã hóa). **Trong khi vẫn giữ `PROXY_KEY_LOCK`**, giành `STATE_IO_LOCK` `Merge-Under-Lock`: đọc lại `state.json`, kiểm tra `extraKeys.len() < 20` (nếu `>= 20` thì nhả `STATE_IO_LOCK`, cố khôi phục byte cũ `proxy-keys.dpapi` — hoặc xóa tệp nếu trước đó chưa tồn tại — dưới `PROXY_KEY_LOCK`: hoàn tác DPAPI thành công thì nhả `PROXY_KEY_LOCK → rotate_key_lock`, xóa trắng `secret` và trả `ERR_CONFLICT` `MSG34`; **double-fault** khôi phục/xóa DPAPI thất bại thì đặt `extra_key_warning = true`, xóa trắng `secret`, **nhả lần lượt `PROXY_KEY_LOCK → rotate_key_lock`** rồi phát `snapshot-changed` và trả **`ERR_CREDENTIAL_STORE` (`MSG17`)**), thêm `ProxyApiKeyMeta` (`enabled: true`, `lastUsedAt: null`), ghi `MoveFileExW` rồi nhả `STATE_IO_LOCK`; nếu ghi `state.json` lỗi → cố khôi phục byte cũ `proxy-keys.dpapi` (hoặc xóa tệp mới tạo) dưới `PROXY_KEY_LOCK`: hoàn tác DPAPI thành công → nhả `PROXY_KEY_LOCK → rotate_key_lock` và trả `ERR_UPSTREAM` (`MSG40` dựng sẵn vào `ErrorPayload.message`); **double-fault** (khôi phục/xóa DPAPI cũng thất bại) → đặt `extra_key_warning = true`, xóa trắng `secret`, **nhả lần lượt `PROXY_KEY_LOCK → rotate_key_lock`** rồi phát `snapshot-changed` và trả **`ERR_CREDENTIAL_STORE` (`MSG17`)**. **Nhả `PROXY_KEY_LOCK`**, rồi dưới `rotate_key_lock`: nếu `ProxyServerState::Running`, dưới write-lock `key_ram` nạp hash `(keyId, SHA-256(secret))` vào `valid_key_hashes.extra_hashes` (khi Proxy dừng giữ `key_ram` rỗng); cập nhật lại `extra_key_warning = false` nếu kho vừa đọc hợp lệ và mọi `extraKeys[]` đều có secret khớp hợp lệ `^aisw_[A-Za-z0-9]{32}$`; **nhả `rotate_key_lock`**, dựng `AppSnapshot` + phát `snapshot-changed`, xóa trắng biến `secret` tạm sau khi tạo response. *(Lưu ý chủ đích: UI ưu tiên kiểm tra `extraKeys.length >= 20` / `MSG34` trước `MSG33` để báo chạm trần ngay cho người dùng; Backend `CMD-37` validate `name` / `MSG33` fail-fast trước khi giành khóa đọc `state.json` kiểm tra `< 20` / `MSG34`.)* | `ERR_UNAUTHORIZED`, `ERR_VALIDATION`, `ERR_CONFLICT`, `ERR_CREDENTIAL_STORE`, `ERR_UPSTREAM` |
| `CMD-38` `reveal_proxy_extra_key` | `ProxyKeyIdRequest` | `RevealProxyKeyResponse` | Gọi `authorize(&webview)` (`main`-only) trước parse DTO; validate `keyId`. Dưới `rotate_key_lock → PROXY_KEY_LOCK`: giành `STATE_IO_LOCK` ngắn xác nhận `keyId` tồn tại trong `state.json` (`ERR_NOT_FOUND` `MSG20`) rồi **nhả `STATE_IO_LOCK`**; giữ `PROXY_KEY_LOCK` giải mã `proxy-keys.dpapi` theo schema chặt Mục 5.3.II (`ERR_NOT_FOUND` `MSG20` nếu thiếu tệp hoặc thiếu `keyId` trong kho; `ERR_CREDENTIAL_STORE` `MSG17` nếu tệp hỏng/sai schema gốc hoặc giá trị `secret` của `keyId` sai định dạng `^aisw_[A-Za-z0-9]{32}$`), trả `RevealProxyKeyResponse { secret }` (`zeroize` khi `Drop`) và xóa trắng buffer JSON giải mã ngay sau khi trả. | `ERR_UNAUTHORIZED`, `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CREDENTIAL_STORE` |
| `CMD-39` `set_proxy_extra_key_enabled` | `SetProxyKeyEnabledRequest` | `AppSnapshot` | Gọi `authorize(&webview)` (`main`-only) trước parse DTO; validate `keyId`. Dưới `rotate_key_lock`: giành `STATE_IO_LOCK` ngắn kiểm tra `keyId` có trong `state.json` (`ERR_NOT_FOUND` `MSG20`) rồi **nhả `STATE_IO_LOCK`**. Nếu `enabled == true`: giành `PROXY_KEY_LOCK` giải mã `proxy-keys.dpapi` theo schema chặt Mục 5.3.II, kiểm tra `keyId` tồn tại & `secret` khớp `^aisw_[A-Za-z0-9]{32}$` **trước** khi sửa `state.json` (`ERR_CREDENTIAL_STORE` `MSG17` nếu kho hỏng/sai schema gốc hoặc giá trị secret sai định dạng; `ERR_NOT_FOUND` `MSG20` nếu thiếu file/secret), tính `hash = SHA-256(secret)`, **xóa trắng (`zeroize`) ngay `secret` tạm và buffer JSON giải mã** rồi nhả `PROXY_KEY_LOCK`. Sau đó giành `STATE_IO_LOCK` `Merge-Under-Lock` cập nhật `enabled` trong `state.json` (lỗi → `ERR_UPSTREAM` `MSG40` dựng sẵn vào `ErrorPayload.message`). Dưới `rotate_key_lock`: nếu `ProxyServerState::Running`, dưới write-lock `key_ram` cập nhật ngay `valid_key_hashes.extra_hashes` (`enabled == true` → **upsert theo `keyId`** thay thế/chèn `(keyId, hash)` tránh đẩy trùng; `enabled == false` → gỡ `keyId` khỏi `key_ram` để request kế tiếp nhận `401`); khi Proxy dừng giữ `key_ram` rỗng. **Nhả `rotate_key_lock`** rồi dựng `AppSnapshot`, phát `snapshot-changed` và trả `AppSnapshot`. | `ERR_UNAUTHORIZED`, `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CREDENTIAL_STORE`, `ERR_UPSTREAM` |
| `CMD-40` `rename_proxy_extra_key` | `RenameProxyKeyRequest` | `AppSnapshot` | Gọi `authorize(&webview)` (`main`-only) trước parse DTO; validate `keyId` và `name` (`MSG33`). Dưới `rotate_key_lock → STATE_IO_LOCK` `Merge-Under-Lock`: cập nhật `name` đã trim trong `state.json` (`ERR_NOT_FOUND` `MSG20` nếu thiếu `keyId`; `ERR_UPSTREAM` `MSG40` dựng sẵn vào `ErrorPayload.message` nếu ghi đĩa lỗi). Không chạm `proxy-keys.dpapi`. **Nhả lần lượt `STATE_IO_LOCK → rotate_key_lock`** rồi dựng `AppSnapshot`, phát `snapshot-changed` và trả `AppSnapshot`. | `ERR_UNAUTHORIZED`, `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_UPSTREAM` |
| `CMD-41` `delete_proxy_extra_key` | `ProxyKeyIdRequest` | `AppSnapshot` | Gọi `authorize(&webview)` (`main`-only) trước parse DTO; validate `keyId`. Dưới `rotate_key_lock → PROXY_KEY_LOCK`: kiểm tra `keyId` có trong `state.json` dưới `STATE_IO_LOCK` ngắn (`ERR_NOT_FOUND` `MSG20`), rồi nhả `STATE_IO_LOCK`. Nếu `proxy-keys.dpapi` tồn tại: giải mã theo schema chặt Mục 5.3.II (cho phép xóa đúng `keyId` mục tiêu nếu schema gốc và mọi entry khác trong `secrets` đều hợp lệ; nếu kho hỏng/sai schema gốc hoặc entry khác hỏng → `ERR_CREDENTIAL_STORE` `MSG17`, **cấm** ghi đè), sao lưu byte cũ, xóa `keyId` khỏi map và ghi lại DPAPI nguyên tử qua `MoveFileExW` (nếu kho hợp lệ mà vốn thiếu `keyId` thì giữ nguyên kho vẫn thành công), xóa trắng buffer JSON giải mã (`zeroize`). **Trong khi vẫn giữ `PROXY_KEY_LOCK`**, giành `STATE_IO_LOCK` `Merge-Under-Lock` xóa `keyId` khỏi `state.json.proxyConfig.extraKeys` rồi nhả `STATE_IO_LOCK`. Nếu ghi `state.json` lỗi → cố khôi phục byte cũ `proxy-keys.dpapi` dưới `PROXY_KEY_LOCK`: hoàn tác DPAPI thành công → nhả `PROXY_KEY_LOCK → rotate_key_lock` và trả `ERR_UPSTREAM` (`MSG40` dựng sẵn vào `ErrorPayload.message`); **double-fault** (khôi phục DPAPI cũng thất bại) → lập tức gỡ `keyId` khỏi `key_ram.valid_key_hashes.extra_hashes` và `extra_key_last_used`, đặt `extra_key_warning = true` (`MSG35`), **nhả lần lượt `PROXY_KEY_LOCK → rotate_key_lock`** rồi phát `snapshot-changed` và trả **`ERR_CREDENTIAL_STORE` (`MSG17`)**. Thành công → lập tức gỡ `keyId` khỏi `key_ram.valid_key_hashes.extra_hashes`, **xóa mục `keyId` khỏi bộ đệm `lastUsedAt` trong RAM** để flush `60s` không hồi sinh, cập nhật lại `extra_key_warning` (đặt `false` nếu `!exists("proxy-keys.dpapi") && extraKeys.is_empty()` hoặc kho hợp lệ và mọi key phụ còn lại đều khớp secret hợp lệ `^aisw_[A-Za-z0-9]{32}$`), **nhả lần lượt `PROXY_KEY_LOCK → rotate_key_lock`** rồi mới dựng snapshot, phát `snapshot-changed` và trả `AppSnapshot`. | `ERR_UNAUTHORIZED`, `ERR_VALIDATION`, `ERR_NOT_FOUND`, `ERR_CREDENTIAL_STORE`, `ERR_UPSTREAM` |

### 5.2. Quy tắc Bảo mật & Xử lý trên HTTP Proxy (`API-PROXY-01..07`)

Giữ nguyên toàn bộ luồng Fill-First, Prompt Cache, `Content-Encoding`, `maxBodyBytes`, WHAM passthrough và Telemetry ở [Mục 2](#2-phần-b--local-openai-compatible-codex-http-proxy-api-proxy-0107), chỉ thay thế **Thứ tự kiểm tra vào cổng (Mục 2.2.1)** theo 5 bước tuần tự bắt buộc sau:

1. **Bước 1 — Kiểm tra Peer IP tầng TCP Socket (chống lộ Internet & spoofing):**
   - Đọc địa chỉ TCP peer thật từ socket (`ConnectInfo`), bỏ qua hoàn toàn mọi header `X-Forwarded-For`, `X-Real-IP`, `Forwarded`. Nếu peer là IPv4-mapped IPv6 (`::ffff:a.b.c.d`) thì giải bọc về `Ipv4Addr`; từ chối IPv6 thuần khác.
   - Khi `allowLan == false`: chỉ chấp nhận `peer == 127.0.0.1`.
   - Khi `allowLan == true`: chỉ chấp nhận `peer == 127.0.0.1` HOẶC thuộc 3 dải mạng riêng RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Từ chối link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`) và mọi IP công cộng bằng **`401 ERR_UNAUTHORIZED`** (JSON OpenAI).
2. **Bước 2 — Kiểm tra `Host` Header & Tắt CORS (chống DNS Rebinding):**
   - Bắt buộc có đúng `1` header `Host` ASCII hợp lệ có hậu tố cổng khớp `:{port}` của Proxy đang chạy; tuyệt đối không gắn header `Access-Control-Allow-Origin` cho bất kỳ origin nào và **lọc bỏ mọi header có tiền tố `Access-Control-*` (nếu upstream trả về, bao gồm `Access-Control-Allow-*`, `Access-Control-Expose-Headers`, v.v.) trên toàn bộ route `API-PROXY-03..07`** kế thừa [Mục 2](#2-phần-b--local-openai-compatible-codex-http-proxy-api-proxy-0107).
   - Khi `allowLan == false`: chỉ chấp nhận `127.0.0.1:{port}` hoặc `localhost:{port}` (không phân biệt hoa/thường cho `localhost`).
   - Khi `allowLan == true`: chấp nhận `127.0.0.1:{port}`, `localhost:{port}` (không phân biệt hoa/thường), hoặc `{lan_ipv4}:{port}` khi `{lan_ipv4}` là một `Ipv4Addr` hợp lệ nằm trong tập `allowed_lan_ips` của máy.
   - **Làm mới `allowed_lan_ips` có khóa tiết lưu (`30s`):** chỉ áp dụng cho đường HTTP Proxy Bước 2 này (các lệnh chủ động `CMD-01`, `CMD-14`, `CMD-23`, `WRK-06` luôn quét adapter ngay không bị khóa `30s` bỏ qua và đồng thời cập nhật mốc `last_scan = Some(scan_started_at)`). Trước hết đọc ngắn `lan_state` rồi nhả: chỉ khi **`lan_state.allow_lan == true`**, `Host` có dạng `{ipv4_literal}:{port}` với cổng khớp `lan_state.port` và `{ipv4_literal}` thuộc RFC 1918 nhưng chưa có trong cache `allowed_lan_ips`, dưới khóa đơn luồng/atomic tránh quét trùng đồng thời: nếu dùng **đồng hồ đơn điệu (`std::time::Instant`)** thỏa **`lan_state.last_scan.map_or(true, |prev| now.saturating_duration_since(prev) >= Duration::from_secs(30))`**, chụp **`scan_started_at = Instant::now()` trước khi** quét lại adapter `IfOperStatusUp` của máy đúng `1` lần để nhận IP LAN mới; sau đó giành **write-lock `lan_state`** chỉ để kiểm tra lại **`lan_state.allow_lan == true && lan_state.port == scanned_port && lan_state.last_scan.map_or(true, |prev| scan_started_at >= prev)`** + cập nhật `allowed_lan_ips`, `lanBaseUrls` và `last_scan = Some(scan_started_at)` (tính biến `lan_urls_changed`), **NHẢ ngay cả khóa tiết lưu đơn luồng quét adapter lẫn write-lock `lan_state` rồi mới** gọi `build_app_snapshot` / phát `snapshot-changed` nếu `lan_urls_changed == true` (tuyệt đối không phát event khi đang giữ write-lock `lan_state` hay khóa tiết lưu quét adapter, chống self-deadlock). Tuyệt đối không quét adapter khi `allow_lan == false`, `Host` sai cổng, là tên miền, hoặc IP ngoài RFC 1918. Không khớp → **`401 ERR_UNAUTHORIZED`**.
3. **Bước 3 — Kiểm soát Giới hạn Tần suất Brute-Force (`non-loopback`, thực thi nguyên tử cùng Bước 4 dưới `rate_limiter`):**
   - Áp dụng **chỉ cho `peer != 127.0.0.1`** (loopback `127.0.0.1` được miễn hoàn toàn để không tự khóa `Diagnostics` / `Recovery`).
   - Duy trì bảng RAM theo **đồng hồ đơn điệu (`std::time::Instant`)** chứa tối đa **`256` IP**, mỗi IP giữ cửa sổ trượt `60s` các mốc thất bại xác thực (`VecDeque<Instant>`). Kiểm tra hết hạn bằng phép tính an toàn **`now.saturating_duration_since(failure) >= Duration::from_secs(60)`** (tránh panic underflow khi Windows vừa boot dưới 60 giây). Khi cần chèn IP thứ `257`: trước hết xóa mọi IP đã hết toàn bộ mốc lỗi cũ (`>= 60s`); nếu vẫn đủ `256` IP thì loại IP có mốc lỗi gần nhất cũ nhất.
   - Thực thi Bước 3 + Bước 4 trong **cùng một critical section ngắn hạn** của `rate_limiter` (`std::sync::Mutex`, `< 1µs` CPU thuần, tuyệt đối không giữ qua `.await` hay I/O) đối với `peer != 127.0.0.1`: loại bỏ mốc cũ `>= 60s` của `peer`; nếu đạt **`>= 30`** (chặn từ lần thử thứ `31`), nhả mutex và từ chối ngay (không tiết lộ kết quả so sánh khóa) bằng **`429 ERR_RATE_LIMITED`** (JSON OpenAI) kèm HTTP header **`Retry-After: {secs}`** với `secs = ceil(60s - now.saturating_duration_since(oldest_failure))`, kẹp trong `[1, 60]`.
4. **Bước 4 — Xác thực API Key Đa khóa Hằng thời gian (nằm trong mutex `rate_limiter` khi `peer != 127.0.0.1`):**
   - **Ngoại lệ `GET /health` (`API-PROXY-01`):** nếu `peer == 127.0.0.1`, luôn miễn xác thực API key (và miễn rate limit) trả ngay `200 ProxyHealthResponse` theo hợp đồng local hiện hành. Nếu `peer != 127.0.0.1` (từ LAN) → đi qua cả Bước 3 và Bước 4 **bắt buộc** xác thực API key trước khi trả `200 ProxyHealthResponse`.
   - **Trích xuất & Băm trước khi giữ khóa `rate_limiter` (chỉ CPU, không I/O):** không chấp nhận nhiều header `Authorization` hoặc nhiều `x-api-key`. Kiểm tra `Authorization: Bearer {secret}` trước; nếu `Authorization` có mặt mà sai scheme/rỗng → không fallback sang `x-api-key`. Chỉ đọc `x-api-key` khi không có `Authorization`. Tính `candidate_hash = SHA-256(token)` (`32` byte) `1` lần (`None` nếu thiếu/trùng/sai scheme) và dưới read-lock lá ngắn `key_ram` chỉ sao chụp `valid_key_hashes` (`<= 21` phần tử `[u8; 32]`, tuyệt đối không sao chép `api_key_secret` trên đường HTTP) rồi nhả ngay **trước** khi vào Bước 3.
   - **So sánh hằng thời gian nguyên tử chống Burst Race:** nếu Bước 3 cho qua (`< 30` lần sai), với `candidate_hash == Some(h)` duyệt hết toàn bộ bản sao `valid_key_hashes` bằng `ct_eq`, còn khi `candidate_hash == None` chạy vòng `ct_eq` giả qua `[0u8; 32]` rồi luôn gán `matched = None` (**không ngắt sớm `no early return`**):
     - Nếu `matched == None`: nếu `peer != 127.0.0.1`, **ghi nhận ngay `1` mốc `now` vào cửa sổ trượt `60s` của `peer` (và áp dụng giới hạn `256` IP) trước khi nhả mutex `rate_limiter`** — khóa chặt số lần sai của một peer trong `60s` luôn `<= 30` ngay cả khi có burst nhiều request đồng thời — rồi trả **`401 ERR_UNAUTHORIZED`**.
     - Nếu khớp hợp lệ (`matched == Some(key_id_opt)`): nhả mutex `rate_limiter` mà **không** tăng bộ đếm lỗi (request hợp lệ đồng thời không bao giờ tự chặn nhau bằng `429`), sau đó nếu là key phụ (`keyId`) giành mutex lá riêng `extra_key_last_used` (`std::sync::Mutex`, `< 1µs`, tuyệt đối nằm ngoài `rate_limiter`) ghi `extra_key_last_used[keyId] = Utc::now()` vào RAM (không chạm đĩa trên đường HTTP), rồi định tuyến: `GET /health` (LAN) → `200 ProxyHealthResponse`; `API-PROXY-02`, `API-PROXY-06..07` → handler `models` / `wham` hiện hành; `API-PROXY-03..05` → tiếp Bước 5; route khác → **`404 ERR_NOT_FOUND`**.
5. **Bước 5 — `Content-Encoding`, `maxBodyBytes` & `model` (`API-PROXY-03..05`):** thực hiện đúng như đặc tả hiện hành.

### 5.3. Lưu trữ Bảo mật & Biên Dữ liệu Riêng tư (`proxy-keys.dpapi`)

1. **Quy định Bind Socket (Thay thế [Mục 3.2](#3-phần-c--mô-hình-lưu-trữ-cục-bộ-nền-tảng-windows--bảo-mật) khi `allowLan == true`):** giữ mặc định `127.0.0.1:{port}` khi `allowLan == false`; chỉ bind `0.0.0.0:{port}` khi người dùng chủ động bật `allowLan = true` từ cửa sổ `main` kèm đủ 4 lớp phòng vệ tại Mục 5.2.
2. **Tệp `{appData}/proxy-keys.dpapi`:**
   - Định dạng trước mã hóa: JSON UTF-8 `{"version":1,"secrets":{"pkey_a1b2c3d4":"aisw_..."}}`.
   - **Quy tắc giải tuần tự & xác thực cấu trúc chặt (`strict deserialize`):** struct gốc bắt buộc dùng `#[serde(deny_unknown_fields)]` và **tuyệt đối không dùng `#[serde(default)]`**; bắt buộc có đủ `version` và `secrets`; kiểm tra `version == 1`; mọi key trong `secrets` phải khớp `^pkey_[0-9a-f]{8}$` và mọi value phải là chuỗi JSON (`String`). Sai bất kỳ điều kiện nào → coi là hỏng cấu trúc (cấm ghi đè!). Với giá trị value sai regex `^aisw_[A-Za-z0-9]{32}$`: luồng đọc (`CMD-01` / `CMD-14`) bỏ qua entry mồ côi, **bỏ qua tuyệt đối không băm/nạp `valid_key_hashes.extra_hashes` với mục thuộc `extraKeys[]` có secret thiếu/sai regex** và đặt `extra_key_warning = true` (`MSG35`); `CMD-37` từ chối ghi đè (`ERR_CREDENTIAL_STORE` `MSG17`) nếu có bất kỳ entry nào sai regex; `CMD-38` / `CMD-39 (enabled == true)` từ chối khi `keyId` mục tiêu sai regex; `CMD-41` cho phép xóa đúng `keyId` mục tiêu nếu schema gốc và các entry còn lại hợp lệ, ngược lại trả `ERR_CREDENTIAL_STORE` (`MSG17`, cấm ghi đè). *(Chủ đích bảo toàn dữ liệu kho: luồng đọc khởi động bỏ qua entry mồ côi khỏi RAM và không bật `MSG35`, nhưng các lệnh ghi `CMD-37`/`CMD-41` chặn ghi đè bất cứ kho nào còn chứa entry sai định dạng.)*
   - Mã hóa bằng Win32 DPAPI `CryptProtectData` với cờ `CRYPTPROTECT_UI_FORBIDDEN` gắn chặt tài khoản Windows hiện tại, ghi nguyên tử qua tệp tạm cùng thư mục + `MoveFileExW` (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`) dưới `PROXY_KEY_LOCK`, và gắn ACL NTFS chỉ cấp quyền đọc/ghi cho SID chủ sở hữu hiện tại.
   - Mọi buffer chứa JSON plaintext hoặc `secret` đơn lẻ phải được xóa trắng (`zeroize`) khi `Drop` hoặc ngay sau mã hóa/trả IPC; `Debug` impl phải in `[REDACTED]`.
3. **Ranh giới Không rò rỉ Bí mật, Tên Key & LAN URL:**
   - **`ops.db`, `api_usage.json`, `auto-prime.log`, `CMD-35` (`export_usage`), Windows Toast & log chẩn đoán:** tuyệt đối không lưu hoặc in API key phụ, `ProxyApiKeyMeta.name`, `keyLast4`, `peer IP` của LAN client hay `lanBaseUrls`; **cấm in thô `AppSnapshot` / `ProxyConfig` / `ProxyStatus` / `ProxyApiKeyMeta` qua `{:?}` vào log chẩn đoán** và cài đặt custom `impl Debug` ẩn `name` + `key_last4` trên `ProxyApiKeyMeta`, ẩn `key_last4` trên `ProxyConfig`, và che `lan_base_urls` trên `ProxyStatus` thành `"[REDACTED]"`.
   - **`CMD-31` (`prepare_assistance` / Ask AI):** giữ nguyên xuất `Local endpoint: http://127.0.0.1:{port}/v1` và placeholder `<API_KEY>`; không chèn danh sách LAN URL hay secret thật vào prompt mẫu.

### 5.4. Sơ đồ Tuần tự Chính

#### I. Bật/Tắt `Allow LAN` / Đổi Port & Rollback Nguyên tử (`CMD-23`)

```mermaid
sequenceDiagram
    participant U as Desktop User (main)
    participant IPC as CMD-23 Handler
    participant Lock as proxy_lifecycle_lock
    participant Sock as Tokio TcpListener
    participant Reg as HKCU Run & state.json

    U->>IPC: update_app_settings(req)
    IPC->>IPC: Bước 1 authorize(webview) == main? (trước parse DTO)
    alt Caller là tray hoặc origin lạ
        IPC-->>U: ERR_UNAUTHORIZED
    else Validate DTO thất bại (port / maxBodyMb / cliPath)
        IPC-->>U: ERR_VALIDATION / ERR_CLI_MISSING
    else Hợp lệ -> Bước 2 Giành proxy_lifecycle_lock
        IPC->>Lock: Đọc state.json & proxyRunning/oldAllowLan/oldBindHost/oldPort/oldBaseUrl/oldLanBaseUrls trong khóa
        alt Proxy running và đổi port
            IPC->>Sock: Pre-bind targetBindHost:targetPort (giữ listener cũ)
            alt Pre-bind thất bại
                IPC-->>U: ERR_CONFLICT (MSG07, listener cũ giữ nguyên)
            else Pre-bind thành công
                IPC->>Reg: Bước 3 & 4 HKCU Run -> state.json (Merge-Under-Lock)
                alt Ghi Registry hoặc state.json thất bại
                    IPC->>Reg: Rollback HKCU Run (nếu đã đổi)
                    IPC->>Sock: Thả listener mới (giữ listener cũ)
                    IPC-->>U: ERR_UPSTREAM (MSG40 nếu hoàn tác đủ; MSG41 nếu double-fault)
                else Thành công
                    IPC->>Sock: Bước 5a Dừng old_handle.stop().await (<= 3s)
                    IPC->>Sock: Bước 5b Quét OS (scan_started_at ngoài khóa) -> cập nhật RAM & write-lock lan_state
                    IPC->>Sock: Bước 5c Spawn new_handle từ new_listener & lưu ProxyServerHandle -> nhả lock
                    IPC-->>U: AppSnapshot + emit snapshot-changed + rebuild_tray
                end
            end
        else Proxy running, cùng port và đổi allowLan
            IPC->>Sock: Dừng listener cũ (tối đa 3s) -> Bind targetBindHost:port
            alt Bind mới thất bại
                IPC->>Sock: Bind lại oldBindHost:port -> spawn_with_listener & khôi phục owns_listener (lỗi -> rotate_key_lock errored MSG07, zeroize secret/hash, clear affinity -> nhả lock -> emit + rebuild_tray)
                IPC-->>U: ERR_CONFLICT (MSG07)
            else Bind mới thành công
                IPC->>Reg: Bước 3 & 4 HKCU Run -> state.json (Merge-Under-Lock)
                alt Ghi Registry hoặc state.json thất bại
                    IPC->>Reg: Rollback HKCU Run (nếu đã đổi)
                    IPC->>Sock: Thả listener mới -> Bind lại oldBindHost:port -> spawn_with_listener & khôi phục owns_listener (lỗi -> rotate_key_lock errored MSG07, zeroize secret/hash, clear affinity -> nhả lock -> emit + rebuild_tray)
                    IPC-->>U: ERR_UPSTREAM (MSG40 nếu hoàn tác đủ; MSG41 nếu double-fault)
                else Thành công
                    IPC->>Sock: Bước 5b Quét OS (scan_started_at ngoài khóa) -> cập nhật RAM & write-lock lan_state
                    IPC->>Sock: Bước 5c Spawn new_handle từ new_listener & lưu ProxyServerHandle -> nhả lock
                    IPC-->>U: AppSnapshot + emit snapshot-changed + rebuild_tray
                end
            end
        else Proxy stopped/errored hoặc không đổi bind/port
            IPC->>Reg: Bước 3 & 4 HKCU Run -> state.json (Merge-Under-Lock)
            alt Ghi Registry hoặc state.json thất bại
                IPC->>Reg: Rollback HKCU Run (nếu đã đổi)
                IPC-->>U: ERR_UPSTREAM (MSG40 nếu hoàn tác đủ; MSG41 nếu double-fault)
            else Thành công
                IPC->>Sock: Bước 5b Quét OS (scan_started_at ngoài khóa) -> reset errored MSG07 đổi port/allowLan -> write-lock lan_state -> nhả lock
                IPC-->>U: AppSnapshot + emit snapshot-changed + rebuild_tray
            end
        end
    end
```

#### II. Chuỗi Xử lý Request HTTP Proxy khi Bật LAN (`API-PROXY-01..07`)

```mermaid
sequenceDiagram
    participant C as HTTP Client
    participant P as Proxy Gate (Axum)
    participant RL as RAM RateLimiter & Keys
    participant F as Handlers & Upstream

    C->>P: HTTP Request + Peer SocketAddr
    P->>P: Bước 1 Check Peer IP (127.0.0.1 hoặc RFC 1918 nếu allowLan)
    alt Peer IP không hợp lệ
        P-->>C: 401 ERR_UNAUTHORIZED
    else Peer IP hợp lệ
        P->>P: Bước 2 Check đúng 1 Host (cổng khớp & loopback / allowed_lan_ips) + lọc Access-Control-*
        alt Host sai hoặc lặp
            P-->>C: 401 ERR_UNAUTHORIZED
        else Host hợp lệ
            alt Route == GET /health và peer == 127.0.0.1
                P-->>C: 200 ProxyHealthResponse (miễn rate limit & API key)
            else Cần xác thực (LAN /health, API-PROXY-02..07 hoặc route khác)
                P->>RL: Trích header & SHA-256(token) + copy valid_key_hashes (trước khóa)
                RL->>RL: Nếu peer != 127.0.0.1, dưới mutex ngắn hạn kiểm tra >= 30 lỗi/60s (Instant)
                alt Đạt ngưỡng chặn (>= 30, chặn từ lần 31)
                    P-->>C: 429 ERR_RATE_LIMITED + Retry-After (1..60s)
                else Kiểm tra hằng thời gian (ct_eq toàn bộ valid_key_hashes, không early-exit)
                    alt Sai/thiếu header hoặc không khớp khóa nào
                        RL->>RL: Nếu peer != 127.0.0.1, ghi ngay mốc Instant vào bucket trước khi nhả mutex
                        P-->>C: 401 ERR_UNAUTHORIZED
                    else Khớp Primary hoặc Extra Key
                        RL->>RL: Nhả rate_limiter; nếu Extra Key, dưới mutex lá riêng ghi lastUsedAt vào RAM
                        alt Route == GET /health (LAN)
                            P-->>C: 200 ProxyHealthResponse
                        else Route == /v1/models hoặc WHAM (API-PROXY-02/06/07)
                            P->>F: Chuyển handler Models / WHAM passthrough
                        else Route == API-PROXY-03..05 (Chat/Responses)
                            P->>F: Bước 5 Content-Encoding, maxBodyBytes, model & Fill-First
                        else Route không tồn tại
                            P-->>C: 404 ERR_NOT_FOUND
                        end
                    end
                end
            end
        end
    end
```

#### III. Tạo / Mở khóa / Xóa Key Phụ Đồng bộ DPAPI & `state.json` (`CMD-37`, `CMD-38`, `CMD-41`)

```mermaid
sequenceDiagram
    participant UI as ProxyKeysModal (main)
    participant IPC as Backend IPC
    participant Vault as proxy-keys.dpapi (PROXY_KEY_LOCK)
    participant State as state.json (STATE_IO_LOCK) & RAM

    Note over UI,State: Luồng Tạo Key Phụ (CMD-37)
    UI->>IPC: CMD-37 create_proxy_api_key({ name })
    IPC->>IPC: authorize(main) & validate name (MSG33)
    alt Sai caller hoặc name
        IPC-->>UI: ERR_UNAUTHORIZED / ERR_VALIDATION (MSG33)
    else Hợp lệ -> giành rotate_key_lock -> PROXY_KEY_LOCK
        IPC->>State: Đọc/chuẩn hóa state.json (STATE_IO_LOCK ngắn rồi nhả) kiểm tra extraKeys.len() < 20
        alt Đã đủ 20 key (>= 20)
            IPC-->>UI: ERR_CONFLICT (MSG34, chưa chạm DPAPI)
        else Còn chỗ (< 20)
            IPC->>Vault: Đọc/giải mã proxy-keys.dpapi (rỗng nếu chưa có tệp)
            alt Kho phụ hỏng/lỗi DPAPI
                IPC-->>UI: ERR_CREDENTIAL_STORE (MSG17, cấm ghi đè)
            else Kho hợp lệ -> sao lưu byte cũ & ghi DPAPI mới qua MoveFileExW
                IPC->>State: Giành STATE_IO_LOCK -> Merge-Under-Lock check lại < 20 & ghi state.json
                alt Đã đủ 20 key hoặc lỗi ghi state.json
                    IPC->>Vault: Nhả STATE_IO_LOCK -> cố khôi phục byte cũ (hoặc xóa tệp nếu trước đó chưa tồn tại) dưới PROXY_KEY_LOCK
                    alt Hoàn tác DPAPI thành công
                        IPC-->>UI: Nhả lock, zeroize secret -> ERR_CONFLICT (MSG34) hoặc ERR_UPSTREAM (MSG40)
                    else Double-fault khôi phục/xóa DPAPI thất bại
                        IPC->>State: Đặt extra_key_warning = true -> nhả lock -> emit snapshot-changed
                        IPC-->>UI: ERR_CREDENTIAL_STORE (MSG17, zeroize secret)
                    end
                else Thành công
                    IPC->>State: Nhả STATE_IO_LOCK & PROXY_KEY_LOCK -> dưới rotate_key_lock cập nhật key_ram & MSG35 -> nhả lock -> emit snapshot-changed
                    IPC-->>UI: CreateProxyKeyResponse { key, secret, snapshot } (zeroize secret tạm & Drop)
                end
            end
        end
    end

    Note over UI,State: Luồng Sao chép Key Phụ (CMD-38)
    UI->>IPC: CMD-38 reveal_proxy_extra_key({ keyId })
    IPC->>IPC: authorize(main) & validate keyId
    alt Sai caller hoặc keyId
        IPC-->>UI: ERR_UNAUTHORIZED / ERR_VALIDATION
    else Hợp lệ -> rotate_key_lock -> PROXY_KEY_LOCK
        IPC->>State: STATE_IO_LOCK ngắn kiểm tra keyId trong state.json rồi nhả
        alt Không có trong state.json
            IPC-->>UI: ERR_NOT_FOUND (MSG20)
        else Tồn tại -> giải mã proxy-keys.dpapi & check regex ^aisw_[A-Za-z0-9]{32}$
            alt Kho hỏng hoặc secret sai định dạng
                IPC-->>UI: ERR_CREDENTIAL_STORE (MSG17)
            else Thiếu file hoặc thiếu keyId trong kho
                IPC-->>UI: ERR_NOT_FOUND (MSG20)
            else Secret hợp lệ
                IPC-->>UI: RevealProxyKeyResponse { secret } (zeroize buffer JSON & Drop)
            end
        end
    end

    Note over UI,State: Luồng Xóa Key Phụ (CMD-41)
    UI->>IPC: CMD-41 delete_proxy_extra_key({ keyId })
    IPC->>IPC: authorize(main) & validate keyId
    alt Sai caller hoặc keyId
        IPC-->>UI: ERR_UNAUTHORIZED / ERR_VALIDATION
    else Hợp lệ -> rotate_key_lock -> PROXY_KEY_LOCK
        IPC->>State: STATE_IO_LOCK ngắn kiểm tra keyId trong state.json rồi nhả
        alt Không có trong state.json
            IPC-->>UI: ERR_NOT_FOUND (MSG20)
        else Tồn tại -> xử lý proxy-keys.dpapi (nếu tồn tại)
            alt Kho phụ hỏng/lỗi DPAPI
                IPC-->>UI: ERR_CREDENTIAL_STORE (MSG17, từ chối ghi đè)
            else Xóa khỏi DPAPI (hoặc kho không có file) & zeroize buffer JSON
                IPC->>State: Merge-Under-Lock xóa khỏi state.json
                alt Ghi state.json lỗi
                    IPC->>Vault: Nhả STATE_IO_LOCK -> cố khôi phục byte cũ DPAPI dưới PROXY_KEY_LOCK
                    alt Hoàn tác DPAPI thành công
                        IPC-->>UI: ERR_UPSTREAM (MSG40)
                    else Double-fault khôi phục DPAPI thất bại
                        IPC->>State: Gỡ keyId khỏi RAM/pending, đặt extra_key_warning = true -> nhả lock -> emit snapshot-changed
                        IPC-->>UI: ERR_CREDENTIAL_STORE (MSG17)
                    end
                else Thành công
                    IPC->>State: Gỡ hash RAM, xóa pending lastUsedAt & cập nhật MSG35 -> nhả lock -> emit snapshot-changed
                    IPC-->>UI: AppSnapshot
                end
            end
        end
    end
```
