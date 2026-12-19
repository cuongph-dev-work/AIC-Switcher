import type { ErrorPayload, FailoverEvent, ProxyStatus } from "../types";
import { redactSensitiveUiText } from "./redact";

export { redactSensitiveUiText };

export const MESSAGES = {
  MSG01: "Tên tài khoản phải từ 1 đến 64 ký tự và không được để trống.",
  MSG02: "Ngưỡng khóa tuần phải nằm trong khoảng 1% đến 99% quota còn lại.",
  MSG03: "Ngưỡng failover chỉ hỗ trợ 10%, 5% hoặc 0% quota còn lại.",
  MSG04: "Cần tắt Weekly Lock hoặc đăng nhập lại tài khoản trước khi đưa vào pool.",
  MSG05: "Đã sao chép Proxy Endpoint vào clipboard.",
  MSG06: "Đã sao chép API Key vào clipboard.",
  MSG07:
    "Cổng {port} đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings.",
  MSG08: "Đã mở cửa sổ 5 giờ mới thành công cho {accountName}.",
  MSG09: "Không thể Prime now: {detail}.",
  MSG10: "Tài khoản này hiện đã được kích hoạt trong agy CLI.",
  MSG11:
    "Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings.",
  MSG12:
    "Bản sao lưu cục bộ sẽ bị xóa khỏi AI Switcher (phiên đang chạy ngoài agy CLI giữ nguyên).",
  MSG13:
    "Đã chuyển agy CLI sang {email}. Hãy chạy Synara Handoff để áp dụng ở lượt mới.",
  MSG14: "Cổng Proxy phải là số nguyên từ 1024 đến 65535.",
  MSG15: "Đường dẫn tệp thực thi không hợp lệ hoặc không tồn tại trên máy.",
  MSG16:
    "Thư mục profile vừa có hoạt động gần đây (< 15 phút) nên tạm khóa thao tác xóa.",
  MSG17:
    "Không thể đọc/ghi Windows Credential Manager hoặc giải mã DPAPI. Vui lòng kiểm tra quyền phiên Windows.",
  MSG18:
    "Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi, vui lòng đợi hoàn tất.",
  MSG19:
    "Không thể làm mới quota hoặc kết nối upstream ({detail}). Dữ liệu còn hạn được giữ tạm nếu có.",
  MSG20: "Không tìm thấy dữ liệu hoặc tài khoản yêu cầu.",
  MSG21:
    "Đang có tiến trình đăng nhập Codex khác đang mở, vui lòng hoàn tất hoặc hủy trước.",
  MSG22:
    "Tệp cấu hình cũ bị hỏng đã được sao lưu dự phòng và đặt lại về mặc định an toàn.",
  MSG23:
    "Đã tạo mới API Key cho Codex Local Proxy (khóa cũ đã ngừng hiệu lực).",
  MSG24:
    "Không tìm thấy tệp đăng nhập mặc định tại thư mục người dùng (.codex/auth.json).",
  MSG25:
    "Tài khoản Machine Default (~/.codex) đã được nhập vào danh sách.",
  MSG26: "Đang có tác vụ Prime now khác đang chạy, vui lòng đợi hoàn tất.",
  MSG27:
    "Đang có thao tác làm mới quota thủ công khác cho công cụ này, vui lòng đợi hoàn tất.",
  MSG28:
    "Tài khoản Google vừa đăng nhập khác với tài khoản cần xác thực lại (phiên mới đã được lưu riêng).",
  MSG29: "Giới hạn kích thước request body phải là số nguyên từ 2 MB đến 256 MB.",
  MSG30: "Đang có tác vụ cập nhật CLI khác cho công cụ này, vui lòng đợi hoàn tất.",
  MSG31: "Đã cập nhật {toolName} CLI thành công ({version}).",
  MSG32: "Không thể cập nhật CLI ({detail}).",
  MSG33: "Tên API key phải từ 1 đến 64 ký tự và không được để trống.",
  MSG34: "Đã đạt giới hạn tối đa 20 API key phụ. Hãy xóa bớt key cũ trước khi tạo thêm.",
  MSG35:
    "Không thể đọc kho khóa phụ (proxy-keys.dpapi). Key chính vẫn hoạt động; hãy kiểm tra quyền phiên Windows, xóa mục key thiếu trong hộp thoại Keys nếu có, hoặc sao lưu/xóa tệp kho phụ rồi khởi động lại ứng dụng.",
  MSG36: "Đã tạo API key mới ({keyName}).",
  MSG37: "Đã đổi tên API key thành {keyName}.",
  MSG38: "Đã xóa API key ({keyName}).",
  MSG39: "Đã sao chép LAN Endpoint vào clipboard.",
  MSG40: "Không thể lưu cấu hình cục bộ ({detail}). Mọi thay đổi chưa lưu đã được hoàn tác.",
  MSG41:
    "Không thể lưu cấu hình cục bộ và hoàn tác hoàn toàn thay đổi ({detail}). Vui lòng kiểm tra lại trạng thái Proxy và Settings.",
} as const;

export const LOCAL_CONFIG_SAVE_FALLBACK =
  "Không thể lưu cấu hình cục bộ. Mọi thay đổi chưa lưu đã được hoàn tác.";

export type MessageId = keyof typeof MESSAGES;

export type OperationContext =
  | "refresh_all"
  | "refresh_single"
  | "import_default"
  | "codex_login"
  | "codex_login_done"
  | "codex_reorder"
  | "codex_pool"
  | "codex_weekly_lock"
  | "codex_prime"
  | "rename_account"
  | "delete_account"
  | "proxy_toggle"
  | "proxy_failover"
  | "proxy_key"
  | "proxy_key_create"
  | "proxy_key_reveal"
  | "proxy_key_toggle"
  | "proxy_key_rename"
  | "proxy_key_delete"
  | "agy_swap"
  | "agy_login"
  | "agy_login_done"
  | "settings_cli"
  | "settings_cli_update"
  | "settings_proxy_port"
  | "settings_proxy_max_body"
  | "settings_general"
  | "orphan_delete"
  | "generic";

export interface MessageParams {
  port?: number;
  accountName?: string;
  keyName?: string;
  email?: string;
  detail?: string;
  toolName?: string;
  version?: string;
  platformOs?: "windows" | "macos";
}

const MACOS_KEYCHAIN_ERR_MESSAGE =
  "Không thể đọc/ghi Apple Keychain cho Proxy API Key. Vui lòng kiểm tra trạng thái mở khóa Keychain và quyền truy cập của ứng dụng.";
const UNSUPPORTED_PLATFORM_FALLBACK =
  "Tính năng này chưa được hỗ trợ trên nền tảng hiện tại.";

function credentialStoreMessage(safeMessage: string, params?: MessageParams): string {
  if (params?.platformOs === "macos" || safeMessage.includes("Apple Keychain")) {
    return safeMessage || MACOS_KEYCHAIN_ERR_MESSAGE;
  }
  return MESSAGES.MSG17;
}

const PRIME_ERROR_PREFIX = "Không thể Prime now:";
const DEFAULT_ERROR_DETAIL = "Lỗi kết nối";
const DEFAULT_PROXY_PORT = 8783;

export function formatMsg(id: MessageId, params?: MessageParams): string {
  let text: string = MESSAGES[id];
  if (!params) return text;
  if (params.port !== undefined) {
    const portText = String(params.port);
    text = text.replace("{port}", () => portText);
  }
  if (params.accountName !== undefined) {
    const nameText = redactSensitiveUiText(params.accountName);
    text = text.replace("{accountName}", () => nameText);
  }
  if (params.keyName !== undefined) {
    const keyText = redactSensitiveUiText(params.keyName);
    text = text.replace("{keyName}", () => keyText);
  }
  if (params.email !== undefined) {
    const emailText = redactSensitiveUiText(params.email);
    text = text.replace("{email}", () => emailText);
  }
  if (params.detail !== undefined) {
    const detailText =
      redactSensitiveUiText(params.detail).trim() || DEFAULT_ERROR_DETAIL;
    text = text.replace("{detail}", () => detailText);
  }
  if (params.toolName !== undefined) {
    const toolText = redactSensitiveUiText(params.toolName).trim() || "CLI";
    text = text.replace("{toolName}", () => toolText);
  }
  if (params.version !== undefined) {
    const versionText = redactSensitiveUiText(params.version).trim() || "latest";
    text = text.replace("{version}", () => versionText);
  }
  return text;
}

export function getDefaultUpstreamError(): string {
  return formatMsg("MSG19", { detail: DEFAULT_ERROR_DETAIL });
}

export function formatLocalConfigUpstreamError(rawMessage: string): string {
  return redactSensitiveUiText(rawMessage).trim() || LOCAL_CONFIG_SAVE_FALLBACK;
}

export function formatPrimeNowError(rawMessage: string): string {
  const trimmed = redactSensitiveUiText(rawMessage).trim();
  const stripped = trimmed.toLowerCase().startsWith(PRIME_ERROR_PREFIX.toLowerCase())
    ? trimmed.slice(PRIME_ERROR_PREFIX.length).trim()
    : trimmed;
  const withoutTrailingPeriod = stripped.replace(/\.+$/, "").trim();
  const detail = withoutTrailingPeriod || "Lỗi không xác định";
  return formatMsg("MSG09", { detail });
}

function buildDetail(
  err: ErrorPayload,
  params: MessageParams | undefined,
  safeMessage: string,
): string {
  if (params?.detail) {
    const explicit = redactSensitiveUiText(params.detail).trim();
    if (explicit && explicit !== "{detail}") {
      return explicit;
    }
  }
  if (safeMessage && safeMessage !== "{detail}") {
    return safeMessage;
  }
  if (err.retryAfterSeconds !== undefined) {
    return `HTTP 429 (${err.retryAfterSeconds}s)`;
  }
  return DEFAULT_ERROR_DETAIL;
}

function isAgyBusyMessage(message: string): boolean {
  const lower = message.toLowerCase();
  return lower.includes("antigravity") || lower.includes("swap");
}

export function mapErrorToMessage(
  context: OperationContext,
  err: ErrorPayload,
  params?: MessageParams,
): string {
  const safeMessage = redactSensitiveUiText(err.message).trim();
  const detail = buildDetail(err, params, safeMessage);
  const credMsg = credentialStoreMessage(safeMessage, params);

  if (err.code === "UNSUPPORTED_PLATFORM") {
    return safeMessage || UNSUPPORTED_PLATFORM_FALLBACK;
  }

  switch (context) {
    case "refresh_all":
    case "refresh_single":
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CONFLICT") {
        return isAgyBusyMessage(err.message) ? MESSAGES.MSG18 : MESSAGES.MSG27;
      }
      if (err.code === "ERR_UPSTREAM" || err.code === "ERR_RATE_LIMITED") {
        return formatMsg("MSG19", { detail });
      }
      break;

    case "import_default":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG01;
      if (err.code === "ERR_NOT_FOUND") {
        return params?.platformOs === "macos" && safeMessage
          ? safeMessage
          : MESSAGES.MSG24;
      }
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG25;
      break;

    case "codex_login":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG01;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG21;
      if (err.code === "ERR_UPSTREAM") {
        return safeMessage || formatMsg("MSG19", { detail });
      }
      break;

    case "codex_login_done":
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG21;
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG01;
      return safeMessage || formatMsg("MSG19", { detail });

    case "codex_reorder":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "codex_pool":
      if (err.code === "ERR_INVALID_STATE") return MESSAGES.MSG04;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "codex_weekly_lock":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG02;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "codex_prime":
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG26;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (
        err.code === "ERR_INVALID_STATE" ||
        err.code === "ERR_UPSTREAM" ||
        err.code === "ERR_RATE_LIMITED"
      ) {
        return formatPrimeNowError(detail);
      }
      break;

    case "rename_account":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG01;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "delete_account":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CONFLICT") {
        const lower = err.message.toLowerCase();
        if (lower.includes("prime")) return MESSAGES.MSG26;
        if (isAgyBusyMessage(err.message)) return MESSAGES.MSG18;
        return MESSAGES.MSG21;
      }
      break;

    case "proxy_toggle":
      if (err.code === "ERR_CONFLICT") {
        return formatMsg("MSG07", { port: params?.port ?? DEFAULT_PROXY_PORT });
      }
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      break;

    case "proxy_failover":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG03;
      break;

    case "proxy_key":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_UPSTREAM") return formatLocalConfigUpstreamError(err.message);
      break;

    case "proxy_key_create":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG33;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG34;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_UPSTREAM") return formatLocalConfigUpstreamError(err.message);
      break;

    case "proxy_key_reveal":
      if (err.code === "ERR_NOT_FOUND" || err.code === "ERR_VALIDATION") return MESSAGES.MSG20;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      break;

    case "proxy_key_toggle":
      if (err.code === "ERR_NOT_FOUND" || err.code === "ERR_VALIDATION") return MESSAGES.MSG20;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_UPSTREAM") return formatLocalConfigUpstreamError(err.message);
      break;

    case "proxy_key_rename":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_VALIDATION") {
        return safeMessage === MESSAGES.MSG20 ? MESSAGES.MSG20 : MESSAGES.MSG33;
      }
      if (err.code === "ERR_UPSTREAM") return formatLocalConfigUpstreamError(err.message);
      break;

    case "proxy_key_delete":
      if (err.code === "ERR_NOT_FOUND" || err.code === "ERR_VALIDATION") return MESSAGES.MSG20;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_UPSTREAM") return formatLocalConfigUpstreamError(err.message);
      break;

    case "agy_swap":
      if (err.code === "ERR_INVALID_STATE") return MESSAGES.MSG10;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG18;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "agy_login":
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG18;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "agy_login_done":
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG28;
      if (err.code === "ERR_CREDENTIAL_STORE") return credMsg;
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      return formatMsg("MSG19", { detail });

    case "settings_cli":
      if (err.code === "ERR_VALIDATION" || err.code === "ERR_CLI_MISSING") {
        return MESSAGES.MSG15;
      }
      if (err.code === "ERR_UPSTREAM") {
        return formatLocalConfigUpstreamError(err.message);
      }
      break;

    case "settings_cli_update":
      if (err.code === "ERR_CLI_MISSING") {
        return safeMessage || MESSAGES.MSG11;
      }
      if (err.code === "ERR_CONFLICT") {
        const lower = err.message.toLowerCase();
        if (isAgyBusyMessage(err.message)) return MESSAGES.MSG18;
        if (lower.includes("đăng nhập") || lower.includes("login")) {
          return MESSAGES.MSG21;
        }
        return MESSAGES.MSG30;
      }
      if (err.code === "ERR_UPSTREAM") {
        return formatMsg("MSG32", { detail });
      }
      break;

    case "settings_proxy_port":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG14;
      if (err.code === "ERR_CONFLICT") {
        return formatMsg("MSG07", { port: params?.port ?? DEFAULT_PROXY_PORT });
      }
      if (err.code === "ERR_UPSTREAM") {
        return formatLocalConfigUpstreamError(err.message);
      }
      break;

    case "settings_proxy_max_body":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG29;
      if (err.code === "ERR_UPSTREAM") {
        return formatLocalConfigUpstreamError(err.message);
      }
      break;

    case "settings_general":
      if (err.code === "ERR_CONFLICT") {
        return formatMsg("MSG07", { port: params?.port ?? DEFAULT_PROXY_PORT });
      }
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG15;
      if (err.code === "ERR_UPSTREAM") {
        return formatLocalConfigUpstreamError(err.message);
      }
      break;

    case "orphan_delete":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CONFLICT") {
        return err.message.toLowerCase().includes("codex")
          ? MESSAGES.MSG21
          : MESSAGES.MSG16;
      }
      break;

    case "generic":
      break;
  }

  switch (err.code) {
    case "ERR_CREDENTIAL_STORE":
      return credMsg;
    case "ERR_CLI_MISSING":
      return MESSAGES.MSG11;
    case "ERR_NOT_FOUND":
      return MESSAGES.MSG20;
    case "ERR_UPSTREAM":
    case "ERR_RATE_LIMITED":
      return formatMsg("MSG19", { detail });
    case "ERR_VALIDATION":
      return safeMessage || MESSAGES.MSG01;
    default:
      return safeMessage || formatMsg("MSG19", { detail });
  }
}

export function formatFailoverToast(event: FailoverEvent): string {
  const fromName = redactSensitiveUiText(event.fromAccountName);
  const target = event.toAccountName
    ? redactSensitiveUiText(event.toAccountName)
    : "No eligible slot";
  return `${fromName} → ${target} (${event.reason})`;
}

export function filterVisibleWarnings(
  warnings: readonly string[],
  dismissedWarnings: ReadonlySet<string>,
  activeAlertMessage?: string | null,
): string[] {
  const redactedActive = activeAlertMessage
    ? redactSensitiveUiText(activeAlertMessage)
    : null;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of warnings) {
    const clean = redactSensitiveUiText(raw);
    if (!clean.trim() || seen.has(clean)) continue;
    seen.add(clean);
    if (dismissedWarnings.has(clean) || clean === redactedActive) continue;
    out.push(clean);
  }
  return out;
}

export function reconcileDismissedWarnings(
  prevDismissed: Set<string>,
  nextWarnings: readonly string[],
): Set<string> {
  if (prevDismissed.size === 0) {
    return prevDismissed;
  }
  const activeSet = new Set(nextWarnings.map((w) => redactSensitiveUiText(w)));
  let changed = false;
  const next = new Set<string>();
  for (const entry of prevDismissed) {
    if (activeSet.has(entry)) {
      next.add(entry);
    } else {
      changed = true;
    }
  }
  return changed ? next : prevDismissed;
}

export function collectDismissedOnAlertClose(
  prevDismissed: ReadonlySet<string>,
  closingMessage: string | null | undefined,
  snapshotWarnings: readonly string[],
): Set<string> {
  if (!closingMessage) {
    return new Set(prevDismissed);
  }
  const redactedClosing = redactSensitiveUiText(closingMessage);
  const activeSet = new Set(snapshotWarnings.map((w) => redactSensitiveUiText(w)));
  const next = new Set(prevDismissed);
  if (activeSet.has(redactedClosing)) {
    next.add(redactedClosing);
  }
  return next;
}

export function shouldShowProxyStartButton(
  proxyStatus: Pick<ProxyStatus, "state">,
): boolean {
  return proxyStatus.state !== "running";
}

export interface ProxyStatusMeta {
  label: string;
  shellSubline: string;
  deckSubline: string;
  trayPillText: string;
}

export function getProxyStatusMeta(
  proxyStatus: Pick<ProxyStatus, "state" | "servingAccountName" | "error">,
  port?: number,
): ProxyStatusMeta {
  const safeServing = proxyStatus.servingAccountName
    ? redactSensitiveUiText(proxyStatus.servingAccountName)
    : null;
  const servingText = safeServing ? `Serving ${safeServing}` : "No eligible slot";
  const safeError = proxyStatus.error
    ? redactSensitiveUiText(proxyStatus.error).trim()
    : "";

  switch (proxyStatus.state) {
    case "running":
      return {
        label: "Proxy running",
        shellSubline: servingText,
        deckSubline: servingText,
        trayPillText: port !== undefined ? `• Running :${port}` : "• Running",
      };
    case "errored":
      return {
        label: "Proxy errored",
        shellSubline: safeError || "Check port or key",
        deckSubline: "Start failed or credential unavailable",
        trayPillText: "Error",
      };
    case "stopped":
      return {
        label: "Proxy stopped",
        shellSubline: "No eligible slot",
        deckSubline: "Start proxy to serve Synara Codex",
        trayPillText: "Stopped",
      };
  }
}
