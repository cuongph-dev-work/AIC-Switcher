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

const PEM_REDACTION_MARKER = "[REDACTED_PEM]";

const NON_SECRET_KEYS = new Set<string>([
  "max-token",
  "max_token",
  "token-count",
  "token_count",
  "non-secret",
  "non_secret",
  "public-key",
  "public_key",
  "cache-key",
  "cache_key",
  "prompt_cache_key",
  "idempotency-key",
  "idempotency_key",
  "key-id",
  "key_id",
  "secret-type",
  "secret_type",
]);

const SECRET_EXACT_KEYS = new Set<string>([
  "authorization",
  "password",
  "passwd",
  "secret",
  "token",
  "api_key",
  "api-key",
  "apikey",
  "client_secret",
  "client-secret",
  "access_token",
  "access-token",
  "refresh_token",
  "refresh-token",
  "id_token",
  "id-token",
  "private_key",
  "private-key",
]);

const SECRET_KEY_SUFFIXES = [
  "_token",
  "-token",
  "_secret",
  "-secret",
  "_password",
  "-password",
  "_passwd",
  "-passwd",
  "_api_key",
  "-api-key",
  "_apikey",
  "-apikey",
  "_auth_key",
  "-auth-key",
  "_secret_key",
  "-secret-key",
  "_private_key",
  "-private-key",
  "_authorization",
  "-authorization",
];

const KNOWN_AUTH_SCHEMES = new Set<string>([
  "bearer",
  "basic",
  "token",
  "apikey",
  "dpop",
  "digest",
  "oauth",
  "negotiate",
  "ntlm",
]);

type SensitiveKeyKind = "none" | "quoted_only" | "secret";

function isIdentCode(c: number): boolean {
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95
  );
}

function isKeyBoundaryCode(c: number): boolean {
  return !isIdentCode(c) && c !== 45;
}

function isSpaceOrTab(c: number): boolean {
  return c === 32 || c === 9;
}

function isLineBreakCode(c: number): boolean {
  return c === 10 || c === 13;
}

function isAnyWhitespaceCode(c: number): boolean {
  return c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12;
}

function isQuoteCode(c: number): boolean {
  return c === 34 || c === 39 || c === 96;
}

function isAsciiAlphabeticCode(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function classifySensitiveKey(fullKey: string): SensitiveKeyKind {
  if (!fullKey) return "none";
  const lower = fullKey.toLowerCase();
  if (NON_SECRET_KEYS.has(lower)) {
    return "none";
  }
  if (lower === "key") {
    return "quoted_only";
  }
  if (SECRET_EXACT_KEYS.has(lower)) {
    return "secret";
  }
  if (SECRET_KEY_SUFFIXES.some((suffix) => lower.endsWith(suffix))) {
    return "secret";
  }
  return "none";
}

function isAuthSchemeWord(tok: string, isAuthHeader: boolean): boolean {
  const lower = tok.toLowerCase();
  if (KNOWN_AUTH_SCHEMES.has(lower)) {
    return true;
  }
  if (!isAuthHeader || tok.length < 1 || tok.length > 24) {
    return false;
  }
  if (!isAsciiAlphabeticCode(tok.charCodeAt(0))) {
    return false;
  }
  for (let i = 0; i < tok.length; i++) {
    const c = tok.charCodeAt(i);
    if (!isIdentCode(c) && c !== 45) {
      return false;
    }
  }
  return true;
}

function parseQuotedValueSpan(
  input: string,
  pos: number,
): { valStart: number; valEnd: number; nextI: number } | null {
  const len = input.length;
  if (
    pos + 1 < len &&
    input[pos] === "\\" &&
    (input[pos + 1] === '"' || input[pos + 1] === "'")
  ) {
    const q = input[pos + 1];
    const valStart = pos + 2;
    let valEnd = valStart;
    let innerEscaped = false;
    while (valEnd < len && !isLineBreakCode(input.charCodeAt(valEnd))) {
      if (innerEscaped) {
        if (input[valEnd] === q) {
          return { valStart, valEnd, nextI: valEnd };
        }
        if (
          input[valEnd] === "\\" &&
          valEnd + 1 < len &&
          (input[valEnd + 1] === "\\" || input[valEnd + 1] === q)
        ) {
          valEnd += 2;
        } else {
          valEnd += 1;
        }
        innerEscaped = false;
        continue;
      }
      if (input[valEnd] === "\\") {
        if (valEnd + 1 < len && input[valEnd + 1] === q) {
          return { valStart, valEnd, nextI: valEnd + 2 };
        }
        if (valEnd + 1 < len && input[valEnd + 1] === "\\") {
          innerEscaped = true;
          valEnd += 2;
          continue;
        }
        if (valEnd + 1 < len) {
          valEnd += 2;
          continue;
        }
      } else if (input[valEnd] === q) {
        return { valStart, valEnd, nextI: valEnd };
      }
      valEnd += 1;
    }
    return { valStart, valEnd, nextI: valEnd };
  }

  if (pos < len && isQuoteCode(input.charCodeAt(pos))) {
    const q = input[pos];
    const valStart = pos + 1;
    let valEnd = valStart;
    let escaped = false;
    while (valEnd < len && !isLineBreakCode(input.charCodeAt(valEnd))) {
      if (escaped) {
        escaped = false;
      } else if (input[valEnd] === "\\" && q !== "`") {
        escaped = true;
      } else if (input[valEnd] === q) {
        return { valStart, valEnd, nextI: valEnd + 1 };
      }
      valEnd += 1;
    }
    return { valStart, valEnd, nextI: valEnd };
  }

  return null;
}

function scanUnquotedTokenEnd(
  input: string,
  start: number,
  insideEscapedQuote: boolean,
): number {
  if (input.startsWith(PEM_REDACTION_MARKER, start)) {
    return start + PEM_REDACTION_MARKER.length;
  }
  const len = input.length;
  let end = start;
  while (end < len) {
    const c = input.charCodeAt(end);
    if (
      isAnyWhitespaceCode(c) ||
      c === 38 ||
      c === 44 ||
      c === 59 ||
      c === 34 ||
      c === 39 ||
      c === 96 ||
      c === 41 ||
      c === 125 ||
      c === 93
    ) {
      break;
    }
    if (
      insideEscapedQuote &&
      c === 92 &&
      end + 1 < len &&
      (input[end + 1] === '"' || input[end + 1] === "'")
    ) {
      break;
    }
    end += 1;
  }
  return end;
}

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
    output += input.slice(cursor, beginIdx);
    output += PEM_REDACTION_MARKER;

    endRe.lastIndex = beginIdx + 11;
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

function scanAndRedactSecrets(input: string): string {
  const len = input.length;
  let out = "";
  let i = 0;
  let openQuote: { q: string; escaped: boolean } | null = null;
  let trailingBackslashes = 0;

  while (i < len) {
    // 1. Proxy secret keys: aisw_<alnum/_/-+>
    if (
      input.startsWith("aisw_", i) &&
      (i === 0 || !isIdentCode(input.charCodeAt(i - 1)))
    ) {
      let end = i + 5;
      while (
        end < len &&
        (isIdentCode(input.charCodeAt(end)) || input.charCodeAt(end) === 45)
      ) {
        end += 1;
      }
      if (end > i + 5) {
        out += "[REDACTED_KEY]";
        i = end;
        openQuote = null;
        trailingBackslashes = 0;
        continue;
      }
    }

    // 2. Standalone Bearer / Basic auth tokens followed by horizontal whitespace
    let schemeLen = 0;
    if (i === 0 || isKeyBoundaryCode(input.charCodeAt(i - 1))) {
      const head7 = input.slice(i, i + 7).toLowerCase();
      if (head7 === "bearer " || head7 === "bearer\t") {
        schemeLen = 6;
      } else {
        const head6 = input.slice(i, i + 6).toLowerCase();
        if (head6 === "basic " || head6 === "basic\t") {
          schemeLen = 5;
        }
      }
    }
    if (schemeLen > 0) {
      let tokStart = i + schemeLen + 1;
      while (tokStart < len && isSpaceOrTab(input.charCodeAt(tokStart))) {
        tokStart += 1;
      }
      const scheme = input.slice(i, i + schemeLen);
      const quoted = parseQuotedValueSpan(input, tokStart);
      if (quoted) {
        const innerTrimmed = input.slice(quoted.valStart, quoted.valEnd).trim();
        out += `${scheme} ${input.slice(tokStart, quoted.valStart)}`;
        out += innerTrimmed === PEM_REDACTION_MARKER ? PEM_REDACTION_MARKER : "[REDACTED]";
        out += input.slice(quoted.valEnd, quoted.nextI);
        i = quoted.nextI;
        openQuote = null;
        trailingBackslashes = 0;
        continue;
      }
      const insideEscapedQuote = openQuote?.escaped ?? false;
      const tokEnd = scanUnquotedTokenEnd(input, tokStart, insideEscapedQuote);
      if (tokEnd > tokStart) {
        const tok = input.slice(tokStart, tokEnd);
        out += `${scheme} ${tok === PEM_REDACTION_MARKER ? PEM_REDACTION_MARKER : "[REDACTED]"}`;
        i = tokEnd;
        openQuote = null;
        trailingBackslashes = 0;
        continue;
      }
    }

    // 3. Linear key-value token scanner for quoted, JSON-escaped, truncated, and unquoted pairs
    if (i === 0 || isKeyBoundaryCode(input.charCodeAt(i - 1))) {
      let keyEnd = i;
      while (keyEnd < len && !isKeyBoundaryCode(input.charCodeAt(keyEnd))) {
        keyEnd += 1;
      }
      const fullKey = input.slice(i, keyEnd);
      const keyKind = classifySensitiveKey(fullKey);
      if (keyKind !== "none") {
        let pos = keyEnd;
        const insideEscapedQuote = openQuote?.escaped ?? false;
        if (openQuote && !openQuote.escaped && pos < len && input[pos] === openQuote.q) {
          pos += 1;
        } else if (
          openQuote &&
          openQuote.escaped &&
          pos + 1 < len &&
          input[pos] === "\\" &&
          input[pos + 1] === openQuote.q
        ) {
          pos += 2;
        }
        while (pos < len && isSpaceOrTab(input.charCodeAt(pos))) {
          pos += 1;
        }
        if (pos < len && (input[pos] === "=" || input[pos] === ":")) {
          pos += 1;
          while (pos < len && isSpaceOrTab(input.charCodeAt(pos))) {
            pos += 1;
          }
          const quoted = parseQuotedValueSpan(input, pos);
          if (quoted) {
            const innerTrimmed = input.slice(quoted.valStart, quoted.valEnd).trim();
            out += input.slice(i, quoted.valStart);
            out +=
              innerTrimmed === PEM_REDACTION_MARKER
                ? PEM_REDACTION_MARKER
                : "[REDACTED]";
            out += input.slice(quoted.valEnd, quoted.nextI);
            i = quoted.nextI;
            openQuote = null;
            trailingBackslashes = 0;
            continue;
          }
          if (keyKind === "secret" && pos < len) {
            let valEnd = scanUnquotedTokenEnd(input, pos, insideEscapedQuote);
            if (valEnd > pos) {
              const firstTok = input.slice(pos, valEnd);
              let replacement = "[REDACTED]";
              if (firstTok === PEM_REDACTION_MARKER) {
                replacement = PEM_REDACTION_MARKER;
              } else {
                const lowerKey = fullKey.toLowerCase();
                const isAuthHeader =
                  lowerKey === "authorization" ||
                  lowerKey.endsWith("-authorization") ||
                  lowerKey.endsWith("_authorization");
                if (isAuthSchemeWord(firstTok, isAuthHeader)) {
                  let ws = valEnd;
                  while (ws < len && isSpaceOrTab(input.charCodeAt(ws))) {
                    ws += 1;
                  }
                  if (ws > valEnd && ws < len) {
                    const tok2Quoted = parseQuotedValueSpan(input, ws);
                    if (tok2Quoted) {
                      valEnd = tok2Quoted.nextI;
                    } else {
                      const tok2End = scanUnquotedTokenEnd(input, ws, insideEscapedQuote);
                      if (tok2End > ws) {
                        valEnd = tok2End;
                      }
                    }
                  }
                }
              }
              out += input.slice(i, pos);
              out += replacement;
              i = valEnd;
              openQuote = null;
              trailingBackslashes = 0;
              continue;
            }
          }
        }
      }
    }

    const ch = input[i];
    if (ch === "\\") {
      trailingBackslashes += 1;
      openQuote = null;
    } else if (ch === '"' || ch === "'" || ch === "`") {
      const escaped = ch !== "`" && trailingBackslashes % 2 === 1;
      trailingBackslashes = 0;
      openQuote = { q: ch, escaped };
    } else {
      trailingBackslashes = 0;
      if (isKeyBoundaryCode(ch.charCodeAt(0))) {
        openQuote = null;
      }
    }
    out += ch;
    i += 1;
  }

  return out;
}

export function redactSensitiveUiText(text: string): string {
  if (!text) return text;
  const pemCleaned = redactPemBlocks(text);
  const dsnCleaned = pemCleaned.replace(DSN_CREDENTIALS_REGEX, "$1$2:[REDACTED]@");
  return scanAndRedactSecrets(dsnCleaned);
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
