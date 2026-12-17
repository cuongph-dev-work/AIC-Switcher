# Đặc tả API, Tauri IPC & Local Codex Proxy — AI Switcher (Windows)

Tài liệu đặc tả hợp đồng dữ liệu dùng chung, các lệnh Tauri IPC (`CMD-01..CMD-36`), máy chủ HTTP Local Proxy tương thích OpenAI cho Synara Codex (`API-PROXY-01..API-PROXY-07`), cùng mô hình lưu trữ cục bộ DPAPI / Windows Credential Manager / Windows Registry và SQLite Ops.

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
