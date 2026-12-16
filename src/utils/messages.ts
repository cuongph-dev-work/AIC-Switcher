import type { ErrorPayload, FailoverEvent, ProxyStatus } from "../types";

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
} as const;

export type MessageId = keyof typeof MESSAGES;

export type OperationContext =
  | "refresh_all"
  | "refresh_single"
  | "import_default"
  | "codex_login"
  | "codex_reorder"
  | "codex_pool"
  | "codex_weekly_lock"
  | "codex_prime"
  | "rename_account"
  | "delete_account"
  | "proxy_toggle"
  | "proxy_failover"
  | "proxy_key"
  | "agy_swap"
  | "agy_login"
  | "agy_login_done"
  | "settings_cli"
  | "settings_proxy_port"
  | "settings_proxy_max_body"
  | "settings_general"
  | "orphan_delete"
  | "generic";

export interface MessageParams {
  port?: number;
  accountName?: string;
  email?: string;
  detail?: string;
}

const PRIME_ERROR_PREFIX = "Không thể Prime now:";

export function formatMsg(id: MessageId, params?: MessageParams): string {
  let text: string = MESSAGES[id];
  if (!params) return text;
  if (params.port !== undefined) {
    text = text.replace("{port}", String(params.port));
  }
  if (params.accountName !== undefined) {
    text = text.replace("{accountName}", params.accountName);
  }
  if (params.email !== undefined) {
    text = text.replace("{email}", params.email);
  }
  if (params.detail !== undefined) {
    text = text.replace("{detail}", params.detail);
  }
  return text;
}

export function formatPrimeNowError(rawMessage: string): string {
  const trimmed = rawMessage.trim();
  const stripped = trimmed.toLowerCase().startsWith(PRIME_ERROR_PREFIX.toLowerCase())
    ? trimmed.slice(PRIME_ERROR_PREFIX.length).trim()
    : trimmed;
  const withoutTrailingPeriod = stripped.replace(/\.+$/, "").trim();
  const detail = withoutTrailingPeriod || "Lỗi không xác định";
  return formatMsg("MSG09", { detail });
}

function buildDetail(err: ErrorPayload, params?: MessageParams): string {
  if (params?.detail && params.detail.trim()) {
    return params.detail.trim();
  }
  const msg = err.message.trim();
  if (msg) {
    return msg;
  }
  if (err.retryAfterSeconds !== undefined) {
    return `HTTP 429 (${err.retryAfterSeconds}s)`;
  }
  return "Lỗi kết nối";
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
  const detail = buildDetail(err, params);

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
      return err.message || formatMsg("MSG19", { detail });

    case "import_default":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG01;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG24;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG25;
      break;

    case "codex_login":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG01;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG21;
      if (err.code === "ERR_UPSTREAM") {
        return err.message.trim() || formatMsg("MSG19", { detail });
      }
      break;

    case "codex_reorder":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      return err.message || MESSAGES.MSG20;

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
        return formatMsg("MSG07", { port: params?.port ?? 8783 });
      }
      if (err.code === "ERR_CREDENTIAL_STORE") return MESSAGES.MSG17;
      break;

    case "proxy_failover":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG03;
      break;

    case "proxy_key":
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      if (err.code === "ERR_CREDENTIAL_STORE") return MESSAGES.MSG17;
      break;

    case "agy_swap":
      if (err.code === "ERR_INVALID_STATE") return MESSAGES.MSG10;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG18;
      if (err.code === "ERR_CREDENTIAL_STORE") return MESSAGES.MSG17;
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "agy_login":
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      if (err.code === "ERR_CREDENTIAL_STORE") return MESSAGES.MSG17;
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG18;
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG20;
      break;

    case "agy_login_done":
      if (err.code === "ERR_CONFLICT") return MESSAGES.MSG28;
      if (err.code === "ERR_CREDENTIAL_STORE") return MESSAGES.MSG17;
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG11;
      return formatMsg("MSG19", { detail });

    case "settings_cli":
      if (err.code === "ERR_VALIDATION" || err.code === "ERR_CLI_MISSING") {
        return MESSAGES.MSG15;
      }
      break;

    case "settings_proxy_port":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG14;
      if (err.code === "ERR_CONFLICT") {
        return formatMsg("MSG07", { port: params?.port ?? 8783 });
      }
      break;

    case "settings_proxy_max_body":
      if (err.code === "ERR_VALIDATION") return MESSAGES.MSG29;
      break;

    case "settings_general":
      if (err.code === "ERR_CONFLICT") {
        return formatMsg("MSG07", { port: params?.port ?? 8783 });
      }
      if (err.code === "ERR_CLI_MISSING") return MESSAGES.MSG15;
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
      return MESSAGES.MSG17;
    case "ERR_CLI_MISSING":
      return MESSAGES.MSG11;
    case "ERR_NOT_FOUND":
      return MESSAGES.MSG20;
    case "ERR_UPSTREAM":
    case "ERR_RATE_LIMITED":
      return formatMsg("MSG19", { detail });
    case "ERR_VALIDATION":
      return err.message.trim() || MESSAGES.MSG01;
    default:
      return err.message.trim() || formatMsg("MSG19", { detail });
  }
}

export function formatFailoverToast(event: FailoverEvent): string {
  const target = event.toAccountName ?? "No eligible slot";
  return `${event.fromAccountName} → ${target} (${event.reason})`;
}

export function filterVisibleWarnings(
  warnings: readonly string[],
  dismissedWarnings: ReadonlySet<string>,
): string[] {
  return warnings.filter((w) => w.trim().length > 0 && !dismissedWarnings.has(w));
}

export function shouldShowProxyStartButton(
  proxyStatus: Pick<ProxyStatus, "state">,
): boolean {
  return proxyStatus.state !== "running";
}
