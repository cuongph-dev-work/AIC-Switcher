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
const DEFAULT_ERROR_DETAIL = "Lỗi kết nối";

const DSN_CREDENTIALS_REGEX =
  /(?<![a-zA-Z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/)([^/\s:@]*):([^/\s@]+)@/g;
const SENSITIVE_KEY_NAMES =
  "authorization|proxy[-_]authorization|x[-_]api[-_]key|x[-_]auth[-_]token|x[-_]access[-_]token|x[-_]secret[-_]key|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|client[-_]?secret|private[-_]?key|token|secret|password";
const AUTH_SCHEME_PREFIX =
  "(?:Bearer|Basic|Token|ApiKey|Api-Key|OAuth2?|Digest|DPoP|Negotiate|NTLM)";
const KV_SECRET_REGEX = new RegExp(
  `((?:(\\\\?["'\`])(?:${SENSITIVE_KEY_NAMES})\\2|(?<![a-zA-Z0-9_-])(?:${SENSITIVE_KEY_NAMES})(?![a-zA-Z0-9_-]))[ \\t]*[:=][ \\t]*)(?:${AUTH_SCHEME_PREFIX}[ \\t]+)?(\\\\"[^"\\r\\n]*?\\\\"|\\\\'[^'\\r\\n]*?\\\\'|"[^"\\r\\n]*"|'[^'\\r\\n]*'|\`[^\`\\r\\n]*\`|[^\\s,;'"\`\\]})]+)`,
  "gi",
);
const AUTH_SCHEME_REGEX =
  /\b(Bearer|Basic)\s+(?:"[^"\r\n]*"|'[^'\r\n]*'|`[^`\r\n]*`|[^\s,;'"`\]})]+)/gi;
const PROXY_KEY_REGEX = /\baisw_[A-Za-z0-9_-]+/g;

// Linear O(n) two-marker scan on raw UTF-16 input (never shift indices with toLowerCase()).
function redactPemBlocks(input: string): string {
  const beginRe = /-----begin /gi;
  const endRe = /-----end /gi;
  let cursor = 0;
  let output = "";

  while (cursor < input.length) {
    beginRe.lastIndex = cursor;
    const beginMatch = beginRe.exec(input);
    if (!beginMatch) {
      output += input.slice(cursor);
      break;
    }
    const beginIdx = beginMatch.index;
    const beginLineEnd = input.indexOf("-----", beginIdx + 11);
    if (beginLineEnd === -1) {
      output += input.slice(cursor);
      break;
    }

    output += input.slice(cursor, beginIdx);
    output += "[REDACTED_PEM]";

    endRe.lastIndex = beginLineEnd + 5;
    const endMatch = endRe.exec(input);
    if (!endMatch) {
      cursor = input.length;
      break;
    }
    const afterEnd = endMatch.index + 9;
    let q = afterEnd;
    while (q < input.length) {
      if (input[q] === "\n") {
        q += 1;
        break;
      }
      if (input.startsWith("-----", q)) {
        let k = q + 5;
        while (k < input.length && input[k] === "-") {
          k += 1;
        }
        q = input.slice(k, k + 6).toLowerCase() === "begin " ? k - 5 : q + 5;
        break;
      }
      q += 1;
    }
    cursor = q;
  }

  return output;
}

export function redactSensitiveUiText(text: string): string {
  if (!text) return text;
  let sanitized = redactPemBlocks(text);
  sanitized = sanitized.replace(DSN_CREDENTIALS_REGEX, "$1$2:[REDACTED]@");
  sanitized = sanitized.replace(
    KV_SECRET_REGEX,
    (_full, prefix: string, _quote: string | undefined, value: string) => {
      if (
        (value.length >= 4 && value.startsWith('\\"') && value.endsWith('\\"')) ||
        (value.length >= 4 && value.startsWith("\\'") && value.endsWith("\\'"))
      ) {
        const delim = value.slice(0, 2);
        const inner = value.slice(2, -2).trim();
        return `${prefix}${delim}${inner === "[REDACTED_PEM]" ? "[REDACTED_PEM]" : "[REDACTED]"}${delim}`;
      }
      if (
        value.length >= 2 &&
        ((value.startsWith('"') && value.endsWith('"')) ||
          (value.startsWith("'") && value.endsWith("'")) ||
          (value.startsWith("`") && value.endsWith("`")))
      ) {
        const inner = value.slice(1, -1).trim();
        return `${prefix}${value[0]}${inner === "[REDACTED_PEM]" ? "[REDACTED_PEM]" : "[REDACTED]"}${value[0]}`;
      }
      return `${prefix}${value === "[REDACTED_PEM]" ? "[REDACTED_PEM]" : "[REDACTED]"}`;
    },
  );
  sanitized = sanitized.replace(
    AUTH_SCHEME_REGEX,
    (_full, scheme: string) => `${scheme} [REDACTED]`,
  );
  sanitized = sanitized.replace(PROXY_KEY_REGEX, "[REDACTED_KEY]");
  return sanitized;
}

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
  if (params.email !== undefined) {
    const emailText = redactSensitiveUiText(params.email);
    text = text.replace("{email}", () => emailText);
  }
  if (params.detail !== undefined) {
    const detailText =
      redactSensitiveUiText(params.detail).trim() || DEFAULT_ERROR_DETAIL;
    text = text.replace("{detail}", () => detailText);
  }
  return text;
}

export function getDefaultUpstreamError(): string {
  return formatMsg("MSG19", { detail: DEFAULT_ERROR_DETAIL });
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

function buildDetail(err: ErrorPayload, params?: MessageParams): string {
  if (params?.detail) {
    const explicit = redactSensitiveUiText(params.detail).trim();
    if (explicit && explicit !== "{detail}") {
      return explicit;
    }
  }
  const msg = redactSensitiveUiText(err.message).trim();
  if (msg && msg !== "{detail}") {
    return msg;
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
  const detail = buildDetail(err, params);
  const safeMessage = redactSensitiveUiText(err.message).trim();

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
      if (err.code === "ERR_NOT_FOUND") return MESSAGES.MSG24;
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
      if (err.code === "ERR_CREDENTIAL_STORE") return MESSAGES.MSG17;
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
): string[] {
  return warnings
    .map((w) => redactSensitiveUiText(w))
    .filter((w) => w.trim().length > 0 && !dismissedWarnings.has(w));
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
