import { describe, expect, it } from "vitest";
import { normalizeErrorPayload } from "../tauri";
import {
  LOCAL_CONFIG_SAVE_FALLBACK,
  MESSAGES,
  collectDismissedOnAlertClose,
  filterVisibleWarnings,
  formatFailoverToast,
  formatLocalConfigUpstreamError,
  formatMsg,
  formatPrimeNowError,
  getDefaultUpstreamError,
  getProxyStatusMeta,
  mapErrorToMessage,
  reconcileDismissedWarnings,
  redactSensitiveUiText,
  shouldShowProxyStartButton,
} from "./messages";
import { getAgyRowStatus } from "./quota";

describe("message catalog, error mapping, and edge helpers", () => {
  // Absorbs parallel Vitest worker scheduling jitter while still catching O(n^2) regressions.
  const STRESS_BUDGET_MS = 2_000;

  it("contains all MSG01..MSG41 messages and interpolates placeholders", () => {
    expect(Object.keys(MESSAGES)).toHaveLength(41);
    expect(formatMsg("MSG07", { port: 8783 })).toBe(
      "Cổng 8783 đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings.",
    );
    expect(formatMsg("MSG08", { accountName: "Work Slot" })).toBe(
      "Đã mở cửa sổ 5 giờ mới thành công cho Work Slot.",
    );
    expect(formatMsg("MSG13", { email: "dev@example.com" })).toBe(
      "Đã chuyển agy CLI sang dev@example.com. Hãy chạy Synara Handoff để áp dụng ở lượt mới.",
    );
    expect(formatMsg("MSG19", { detail: "HTTP 502" })).toBe(
      "Không thể làm mới quota hoặc kết nối upstream (HTTP 502). Dữ liệu còn hạn được giữ tạm nếu có.",
    );
    expect(formatMsg("MSG31", { toolName: "Codex", version: "0.178.0" })).toBe(
      "Đã cập nhật Codex CLI thành công (0.178.0).",
    );
    expect(formatMsg("MSG32", { detail: "EACCES" })).toBe(
      "Không thể cập nhật CLI (EACCES).",
    );
    expect(formatMsg("MSG36", { keyName: "MacBook & $' LAN" })).toBe(
      "Đã tạo API key mới (MacBook & $' LAN).",
    );
    expect(formatMsg("MSG37", { keyName: "iPad Pro" })).toBe(
      "Đã đổi tên API key thành iPad Pro.",
    );
    expect(formatMsg("MSG38", { keyName: "Old Key" })).toBe(
      "Đã xóa API key (Old Key).",
    );
  });

  it("avoids double-prefixing MSG09 when backend prime-now-done message already starts with Không thể Prime now:", () => {
    expect(formatPrimeNowError("Không thể Prime now: Phiên đăng nhập đã hết hạn.")).toBe(
      "Không thể Prime now: Phiên đăng nhập đã hết hạn.",
    );
    expect(formatPrimeNowError("Upstream timeout")).toBe(
      "Không thể Prime now: Upstream timeout.",
    );
    expect(
      mapErrorToMessage("codex_prime", {
        code: "ERR_INVALID_STATE",
        message: "Không thể Prime now: Tài khoản đang phục vụ.",
      }),
    ).toBe("Không thể Prime now: Tài khoản đang phục vụ.");
  });

  it("maps ERR_* codes accurately per operation context", () => {
    expect(
      mapErrorToMessage("import_default", { code: "ERR_NOT_FOUND", message: "missing" }),
    ).toBe(MESSAGES.MSG24);
    expect(
      mapErrorToMessage(
        "import_default",
        {
          code: "ERR_NOT_FOUND",
          message:
            "Không tìm thấy tệp auth.json tại ~/.codex (trên macOS, Codex CLI có thể lưu đăng nhập trong Apple Keychain).",
        },
        { platformOs: "macos" },
      ),
    ).toContain("Apple Keychain");
    expect(
      mapErrorToMessage(
        "proxy_key",
        { code: "ERR_CREDENTIAL_STORE", message: "disk write error" },
        { platformOs: "macos" },
      ),
    ).toBe("disk write error");
    expect(
      mapErrorToMessage(
        "proxy_toggle",
        { code: "ERR_CREDENTIAL_STORE", message: "" },
        { platformOs: "macos" },
      ),
    ).toContain("Apple Keychain");
    expect(
      mapErrorToMessage("import_default", { code: "ERR_CONFLICT", message: "dup" }),
    ).toBe(MESSAGES.MSG25);

    expect(
      mapErrorToMessage("codex_login", { code: "ERR_CLI_MISSING", message: "missing" }),
    ).toBe(MESSAGES.MSG11);
    expect(
      mapErrorToMessage("codex_login", { code: "ERR_CONFLICT", message: "busy" }),
    ).toBe(MESSAGES.MSG21);

    expect(
      mapErrorToMessage("codex_pool", { code: "ERR_INVALID_STATE", message: "locked" }),
    ).toBe(MESSAGES.MSG04);

    expect(
      mapErrorToMessage(
        "proxy_toggle",
        { code: "ERR_CONFLICT", message: "port in use" },
        { port: 9000 },
      ),
    ).toBe("Cổng 9000 đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings.");

    expect(
      mapErrorToMessage("agy_swap", { code: "ERR_INVALID_STATE", message: "active" }),
    ).toBe(MESSAGES.MSG10);
    expect(
      mapErrorToMessage("agy_swap", { code: "ERR_CREDENTIAL_STORE", message: "dpapi" }),
    ).toBe(MESSAGES.MSG17);
    expect(
      mapErrorToMessage("agy_swap", { code: "ERR_CONFLICT", message: "busy" }),
    ).toBe(MESSAGES.MSG18);

    expect(
      mapErrorToMessage("agy_login_done", { code: "ERR_CONFLICT", message: "mismatch" }),
    ).toBe(MESSAGES.MSG28);
    expect(
      mapErrorToMessage("agy_login_done", { code: "ERR_CLI_MISSING", message: "missing" }),
    ).toBe(MESSAGES.MSG11);
    expect(
      mapErrorToMessage("agy_login_done", { code: "ERR_CREDENTIAL_STORE", message: "dpapi" }),
    ).toBe(MESSAGES.MSG17);
    expect(
      mapErrorToMessage("agy_login_done", { code: "ERR_UPSTREAM", message: "" }),
    ).not.toContain("{detail}");

    expect(
      mapErrorToMessage("codex_login_done", { code: "ERR_CLI_MISSING", message: "missing" }),
    ).toBe(MESSAGES.MSG11);
    expect(
      mapErrorToMessage("codex_login_done", { code: "ERR_CREDENTIAL_STORE", message: "dpapi" }),
    ).toBe(MESSAGES.MSG17);
    expect(
      mapErrorToMessage("codex_login_done", { code: "ERR_CONFLICT", message: "busy" }),
    ).toBe(MESSAGES.MSG21);
    expect(
      mapErrorToMessage("codex_login_done", { code: "ERR_UPSTREAM", message: "" }),
    ).toBe(getDefaultUpstreamError());
    expect(getDefaultUpstreamError()).not.toContain("{detail}");

    expect(
      mapErrorToMessage("refresh_all", { code: "ERR_CREDENTIAL_STORE", message: "dpapi err" }),
    ).toBe(MESSAGES.MSG17);
    expect(
      mapErrorToMessage("refresh_single", { code: "ERR_CREDENTIAL_STORE", message: "dpapi err" }),
    ).toBe(MESSAGES.MSG17);
    expect(
      mapErrorToMessage("codex_reorder", { code: "ERR_CREDENTIAL_STORE", message: "dpapi err" }),
    ).toBe(MESSAGES.MSG17);
    expect(
      mapErrorToMessage("codex_reorder", { code: "ERR_CLI_MISSING", message: "no codex" }),
    ).toBe(MESSAGES.MSG11);

    expect(
      mapErrorToMessage("settings_cli", { code: "ERR_VALIDATION", message: "UNC" }),
    ).toBe(MESSAGES.MSG15);
    expect(
      mapErrorToMessage("settings_cli", { code: "ERR_CLI_MISSING", message: "missing" }),
    ).toBe(MESSAGES.MSG15);
    expect(
      mapErrorToMessage("settings_proxy_port", { code: "ERR_VALIDATION", message: "port" }),
    ).toBe(MESSAGES.MSG14);
    expect(
      mapErrorToMessage("settings_proxy_max_body", { code: "ERR_VALIDATION", message: "mb" }),
    ).toBe(MESSAGES.MSG29);

    expect(
      mapErrorToMessage("orphan_delete", { code: "ERR_CONFLICT", message: "recent activity" }),
    ).toBe(MESSAGES.MSG16);
    expect(
      mapErrorToMessage("refresh_all", { code: "ERR_CONFLICT", message: "busy" }),
    ).toBe(MESSAGES.MSG27);
  });

  it("formats failover toast and keeps dismissed startup warnings hidden across snapshots", () => {
    expect(
      formatFailoverToast({
        fromAccountId: "cdx_1",
        fromAccountName: "Slot 1",
        toAccountId: null,
        toAccountName: null,
        reason: "quota_threshold",
        timestamp: "2026-12-16T05:00:00Z",
      }),
    ).toBe("Slot 1 → No eligible slot (quota_threshold)");

    const dismissed = new Set<string>([MESSAGES.MSG22]);
    expect(filterVisibleWarnings([MESSAGES.MSG22, MESSAGES.MSG17], dismissed)).toEqual([
      MESSAGES.MSG17,
    ]);
  });

  it("shows Start button whenever proxyStatus.state !== running (including errored)", () => {
    expect(shouldShowProxyStartButton({ state: "stopped" })).toBe(true);
    expect(shouldShowProxyStartButton({ state: "errored" })).toBe(true);
    expect(shouldShowProxyStartButton({ state: "running" })).toBe(false);
  });

  it("normalizes Tauri IPC ErrorPayload rejections across object, JSON string, Error, and fallback string", () => {
    expect(
      normalizeErrorPayload({
        code: "ERR_RATE_LIMITED",
        message: "Too many requests",
        retryAfterSeconds: 45,
      }),
    ).toEqual({
      code: "ERR_RATE_LIMITED",
      message: "Too many requests",
      retryAfterSeconds: 45,
    });

    expect(
      normalizeErrorPayload('{"code":"ERR_CONFLICT","message":"Port busy"}'),
    ).toEqual({
      code: "ERR_CONFLICT",
      message: "Port busy",
      retryAfterSeconds: undefined,
    });

    expect(
      normalizeErrorPayload(new Error('{"code":"ERR_NOT_FOUND","message":"Missing"}')),
    ).toEqual({
      code: "ERR_NOT_FOUND",
      message: "Missing",
      retryAfterSeconds: undefined,
    });

    expect(
      normalizeErrorPayload({
        payload: { code: "ERR_CONFLICT", message: "Nested payload conflict" },
      }),
    ).toEqual({
      code: "ERR_CONFLICT",
      message: "Nested payload conflict",
      retryAfterSeconds: undefined,
    });

    expect(normalizeErrorPayload("Plain failure")).toEqual({
      code: "ERR_UPSTREAM",
      message: "Plain failure",
    });
  });

  it("preserves literal $& and $' tokens in formatMsg and redacts sensitive secrets", () => {
    expect(formatMsg("MSG19", { detail: "literal $& $' $1 value" })).toBe(
      "Không thể làm mới quota hoặc kết nối upstream (literal $& $' $1 value). Dữ liệu còn hạn được giữ tạm nếu có.",
    );

    const raw =
      "Key aisw_abcd1234EFGH failed with Authorization: Bearer secret.jwt.tok " +
      'api_key="my-secret" token: \'tok_val\' dsn=redis://:redispass@127.0.0.1:6379 ' +
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEOWIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    const redacted = redactSensitiveUiText(raw);
    expect(redacted).not.toContain("aisw_abcd1234EFGH");
    expect(redacted).not.toContain("secret.jwt.tok");
    expect(redacted).not.toContain("my-secret");
    expect(redacted).not.toContain("tok_val");
    expect(redacted).not.toContain("redispass");
    expect(redacted).not.toContain("MIIEOWIBAAKCAQEA");
    expect(redacted).toContain("[REDACTED_PEM]");
    expect(redacted).toContain("redis://:[REDACTED]@127.0.0.1:6379");

    const adjacentPem =
      "-----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----" +
      "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----";
    expect(redactSensitiveUiText(adjacentPem)).toBe("[REDACTED_PEM][REDACTED_PEM]");
    expect(
      redactSensitiveUiText("Bearer `backtick-token` and Basic dXNlcjpwYXNz and Bearer tok:123|xyz"),
    ).toBe("Bearer `[REDACTED]` and Basic [REDACTED] and Bearer [REDACTED]");

    const jsonSecretPayload =
      '{"access_token":"ya29.super-secret","refresh_token": "1//ref-tok",\'api_key\':\'sk-single\',\\"client_secret\\":\\"cs-esc\\"}';
    const jsonRedacted = redactSensitiveUiText(jsonSecretPayload);
    expect(jsonRedacted).not.toContain("ya29.super-secret");
    expect(jsonRedacted).not.toContain("1//ref-tok");
    expect(jsonRedacted).not.toContain("sk-single");
    expect(jsonRedacted).not.toContain("cs-esc");
    expect(jsonRedacted).toContain('"access_token":"[REDACTED]"');
    expect(jsonRedacted).toContain('\\"client_secret\\":\\"[REDACTED]\\"');
    expect(
      redactSensitiveUiText("max-token=100 token-count=5 non-secret=false"),
    ).toBe("max-token=100 token-count=5 non-secret=false");
    expect(
      redactSensitiveUiText("Authorization: Api-Key custom-secret-val"),
    ).toBe("Authorization: [REDACTED]");
    expect(redactSensitiveUiText('{"access_token":"ya29.secret-trunc')).toBe(
      '{"access_token":"[REDACTED]',
    );
    expect(redactSensitiveUiText('{\\"access_token\\":\\"ya29.trunc')).toBe(
      '{\\"access_token\\":\\"[REDACTED]',
    );
    expect(
      redactSensitiveUiText('{"password":"a\\"secret","user":"bob"}'),
    ).toBe('{"password":"[REDACTED]","user":"bob"}');
    expect(
      redactSensitiveUiText('{"error":"rejected Bearer \\"eyJ.esc\\""}'),
    ).toBe('{"error":"rejected Bearer \\"[REDACTED]\\""}');
    expect(redactSensitiveUiText('Bearer "eyJ.truncated')).toBe(
      'Bearer "[REDACTED]',
    );
    expect(
      redactSensitiveUiText(
        "private_key=-----BEGIN PRIVATE KEY-----\nSEC\n-----END PRIVATE KEY-----",
      ),
    ).toBe("private_key=[REDACTED_PEM]");
    expect(
      redactSensitiveUiText(
        "Bearer -----BEGIN PRIVATE KEY-----\nSEC\n-----END PRIVATE KEY-----",
      ),
    ).toBe("Bearer [REDACTED_PEM]");

    expect(
      getProxyStatusMeta(
        {
          state: "running",
          servingAccountName: "Slot aisw_secret123 Bearer tok-xyz",
          error: null,
        },
        8783,
      ).shellSubline,
    ).toBe("Serving Slot [REDACTED_KEY] Bearer [REDACTED]");

    const unicodeShiftPem = `${"İ".repeat(24)}-----BEGIN PRIVATE KEY-----\nTOP_SECRET_BODY\n-----END PRIVATE KEY-----tail`;
    const unicodeRedacted = redactSensitiveUiText(unicodeShiftPem);
    expect(unicodeRedacted).toBe(`${"İ".repeat(24)}[REDACTED_PEM]tail`);
    expect(unicodeRedacted).not.toContain("TOP_SECRET_BODY");
    expect(unicodeRedacted).not.toContain("-----BEGIN");

    const redosStart = performance.now();
    const badDsnLike = `${"a+".repeat(50_000)}:${"a".repeat(50_000)}`;
    expect(redactSensitiveUiText(badDsnLike)).toBe(badDsnLike);
    const spaceStress = `password ${" ".repeat(50_000)} ${"Bearer\n".repeat(5_000)}`;
    expect(redactSensitiveUiText(spaceStress)).toBe(spaceStress);
    const bearerStress = "Bearer ".repeat(5_000);
    expect(redactSensitiveUiText(bearerStress)).toBe(
      "Bearer [REDACTED] ".repeat(2_500),
    );
    // Hosted Windows runners can be slower than local macOS by a few hundred
    // milliseconds; keep the guard focused on rejecting pathological regressions.
    expect(performance.now() - redosStart).toBeLessThan(STRESS_BUDGET_MS);

    expect(
      redactSensitiveUiText(
        '{"accessToken":"ya29.s","refreshToken":"1//r","idToken":"id.t","clientSecret":"cs","privateKey":"pk","secret_key":"sk","auth_key":"ak"}',
      ),
    ).toBe(
      '{"accessToken":"[REDACTED]","refreshToken":"[REDACTED]","idToken":"[REDACTED]","clientSecret":"[REDACTED]","privateKey":"[REDACTED]","secret_key":"[REDACTED]","auth_key":"[REDACTED]"}',
    );
    expect(
      redactSensitiveUiText(
        '{"JWTToken":"jwt-v","DBPassword":"db-p","APISecret":"api-s","userIDToken":"uid-t","HTTPAuthorization":"Bearer tok","customApiKey":"custom-k"}',
      ),
    ).toBe(
      '{"JWTToken":"[REDACTED]","DBPassword":"[REDACTED]","APISecret":"[REDACTED]","userIDToken":"[REDACTED]","HTTPAuthorization":"[REDACTED]","customApiKey":"[REDACTED]"}',
    );
    expect(
      redactSensitiveUiText(
        "MaxToken=100 maxToken=100 publicKey=ssh-ed25519 promptCacheKey=pck NonSecret=false",
      ),
    ).toBe(
      "MaxToken=100 maxToken=100 publicKey=ssh-ed25519 promptCacheKey=pck NonSecret=false",
    );
    expect(redactSensitiveUiText('"key":"secret-val" key=plain_label')).toBe(
      '"key":"[REDACTED]" key=plain_label',
    );
    expect(
      redactSensitiveUiText(
        "x-api-key: Api-Key sk-1 access_token=OAuth2 ya29-2 token=Custom+Scheme tail Authorization: OAuth2.0 ya29-3 Authorization: Custom+Scheme sec-4",
      ),
    ).toBe(
      "x-api-key: [REDACTED] access_token=[REDACTED] token=[REDACTED] tail Authorization: [REDACTED] Authorization: [REDACTED]",
    );
    expect(
      redactSensitiveUiText(
        "Bearer [REDACTED]my_secret token=[REDACTED]my_secret api_key=[REDACTED_KEY]my_secret Authorization: Bearer [REDACTED]my_secret",
      ),
    ).toBe(
      "Bearer [REDACTED] token=[REDACTED] api_key=[REDACTED] Authorization: [REDACTED]",
    );
    expect(
      redactSensitiveUiText(
        "password=-----BEGIN PRIVATE KEY-----\nSEC\n-----END PRIVATE KEY-----my_secret_suffix password=foo-----BEGIN PRIVATE KEY-----\nSEC\n-----END PRIVATE KEY-----bar",
      ),
    ).toBe("password=[REDACTED] password=[REDACTED]");
    expect(
      redactSensitiveUiText('{"error":"{\\"msg\\":\\"rejected Bearer tok\\"}"}'),
    ).toBe('{"error":"{\\"msg\\":\\"rejected Bearer [REDACTED]\\"}"}');
    expect(
      redactSensitiveUiText('{"error":"rejected Bearer secret\\" tail"}'),
    ).toBe('{"error":"rejected Bearer [REDACTED]\\" tail"}');
    expect(redactSensitiveUiText("Bearer\ttab-secret")).toBe(
      "Bearer\t[REDACTED]",
    );
    expect(redactSensitiveUiText("-----BEGIN PRIVATE KEY\nMIIE_NO_END")).toBe(
      "[REDACTED_PEM]",
    );

    const once = redactSensitiveUiText(
      'private_key=-----BEGIN PRIVATE KEY-----\nS\n-----END PRIVATE KEY----- Authorization: Bearer sec tok=val aisw_1234',
    );
    expect(once).toBe(
      "private_key=[REDACTED_PEM] Authorization: [REDACTED] tok=val [REDACTED_KEY]",
    );
    expect(redactSensitiveUiText(redactSensitiveUiText(once))).toBe(once);
    expect(once).not.toContain("]]");

    expect(
      getProxyStatusMeta(
        {
          state: "errored",
          servingAccountName: null,
          error: "Invalid Bearer topsecret.token",
        },
        8783,
      ).shellSubline,
    ).toBe("Invalid Bearer [REDACTED]");

    expect(
      getAgyRowStatus({ id: "agy_1", state: "needs-login" }, "agy_1"),
    ).toBe("needs-login");

    // Multiline JSON keys/values, colon-delimited schemes, and headers:
    const multilineJson = '{\n  "access_token":\n  "ya29.super-secret-value",\n  "user":"ok"\n}';
    expect(redactSensitiveUiText(multilineJson)).toBe(
      '{\n  "access_token":\n  "[REDACTED]",\n  "user":"ok"\n}',
    );
    expect(redactSensitiveUiText('{\n  "access_token"\n  :\n  "sec-val"\n}')).toBe(
      '{\n  "access_token"\n  :\n  "[REDACTED]"\n}',
    );
    expect(redactSensitiveUiText("Bearer: secret-tok and Basic: dXNlcjpwYXNz and Bearer:nospace")).toBe(
      "Bearer: [REDACTED] and Basic: [REDACTED] and Bearer:[REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie: sid=abc; tok=xyz\nSet-Cookie: session=secret; Path=/; HttpOnly")).toBe(
      "Cookie: [REDACTED]\nSet-Cookie: [REDACTED]",
    );
    const bareJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature1234";
    const twoPartJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ";
    const bareOpenAi = "sk-proj-1234567890abcdef";
    const bareGoogle = "ya29.abcdef12345678";
    const bareLeakLog = `Upstream failed with ${bareOpenAi}, ${bareGoogle}, ${bareJwt}, and ${twoPartJwt}.`;
    const bareRedacted = redactSensitiveUiText(bareLeakLog);
    expect(bareRedacted).toBe("Upstream failed with [REDACTED], [REDACTED], [REDACTED], and [REDACTED].");
    expect(bareRedacted).not.toContain("sk-proj-");
    expect(bareRedacted).not.toContain("ya29.");
    expect(bareRedacted).not.toContain("eyJhbGci");

    // RFC 6265 quoted cookie headers & JSON-embedded cookies
    expect(
      redactSensitiveUiText('Set-Cookie: sid="top_secret_123"; Path=/; HttpOnly'),
    ).toBe("Set-Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText('Cookie: session="secret_val"; other=xyz'),
    ).toBe("Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText('Cookie: "sid"=secret_val; b=2'),
    ).toBe("Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText('Cookie: "sid=abc"; auth=xyz'),
    ).toBe("Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText('{"error":"Cookie: sid=\\"secret_val\\"; auth=xyz"}'),
    ).toBe('{"error":"Cookie: [REDACTED]"}');
    expect(
      redactSensitiveUiText('{"error":"failed: Cookie: sid=abc"}'),
    ).toBe('{"error":"failed: Cookie: [REDACTED]"}');
    expect(
      redactSensitiveUiText('{"Cookie": "sid=\\"secret\\"; auth=xyz", "user": "bob"}'),
    ).toBe('{"Cookie": "[REDACTED]", "user": "bob"}');

    // Structured JSON array/object secret & cookie headers + truncation + idempotency
    expect(
      redactSensitiveUiText('{"set-cookie": ["session=secret_val; Path=/", "csrf=tok"]}'),
    ).toBe('{"set-cookie": [REDACTED]}');
    expect(
      redactSensitiveUiText('{"access_token": ["raw-secret-123"]}'),
    ).toBe('{"access_token": [REDACTED]}');
    expect(
      redactSensitiveUiText('{\n  "access_token":\n  {"value": "raw-secret [keep-depth]"}\n}'),
    ).toBe('{\n  "access_token":\n  [REDACTED]\n}');
    expect(redactSensitiveUiText('{"set-cookie": ["secret_trunc')).toBe(
      '{"set-cookie": [REDACTED]',
    );
    expect(redactSensitiveUiText('{"set-cookie": [REDACTED]}')).toBe(
      '{"set-cookie": [REDACTED]}',
    );

    // 5-part JWE & linear O(n) stress check for structured/cookie inputs
    const jwe = "eyJhbGciOiJSU0EtT0FFUCJ9.eyJrZXkiOiIxIn0.aXYxMjM0.Y2lwaGVydGV4dA.dGFnMTIz";
    expect(redactSensitiveUiText(`token=${jwe} and bare ${jwe}`)).toBe(
      "token=[REDACTED] and bare [REDACTED]",
    );
    const cookieStressStart = performance.now();
    const unclosedNested = `access_token: ${"[".repeat(20_000)}`;
    expect(redactSensitiveUiText(unclosedNested)).toBe("access_token: [REDACTED]");
    expect(performance.now() - cookieStressStart).toBeLessThan(STRESS_BUDGET_MS);
  });

  it("distinguishes conflict reasons for refresh, delete, orphan, and login contexts", () => {
    expect(
      mapErrorToMessage("refresh_all", {
        code: "ERR_CONFLICT",
        message: "Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi",
      }),
    ).toBe(MESSAGES.MSG18);
    expect(
      mapErrorToMessage("delete_account", {
        code: "ERR_CONFLICT",
        message: "Đang có tác vụ Prime now khác đang chạy",
      }),
    ).toBe(MESSAGES.MSG26);
    expect(
      mapErrorToMessage("orphan_delete", {
        code: "ERR_CONFLICT",
        message: "Đang có tiến trình đăng nhập Codex khác đang mở",
      }),
    ).toBe(MESSAGES.MSG21);
    expect(
      mapErrorToMessage("agy_login", {
        code: "ERR_CONFLICT",
        message: "AgyAuthLock busy",
      }),
    ).toBe(MESSAGES.MSG18);
    expect(
      mapErrorToMessage(
        "settings_proxy_port",
        { code: "ERR_CONFLICT", message: "in use" },
        { port: 9100 },
      ),
    ).toBe("Cổng 9100 đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings.");
    expect(
      mapErrorToMessage("settings_cli_update", {
        code: "ERR_CONFLICT",
        message: "update busy",
      }),
    ).toBe(MESSAGES.MSG30);
    expect(
      mapErrorToMessage("settings_cli_update", {
        code: "ERR_CONFLICT",
        message: "Đang có tiến trình đăng nhập Codex khác đang mở",
      }),
    ).toBe(MESSAGES.MSG21);
    expect(
      mapErrorToMessage("settings_cli_update", {
        code: "ERR_CONFLICT",
        message: "Đang có thao tác đăng nhập hoặc swap Antigravity khác",
      }),
    ).toBe(MESSAGES.MSG18);
    expect(
      mapErrorToMessage("settings_cli_update", {
        code: "ERR_UPSTREAM",
        message: "npm install exited with status 1",
      }),
    ).toBe("Không thể cập nhật CLI (npm install exited with status 1).");
  });

  it("isolates nested JSON strings, handles RFC 6265 cookies, dir-mode JWE, and stays linear under adversarial inputs", () => {
    // Cookies embedded in JSON ending with =, ;, :, base64 padding, or empty
    expect(
      redactSensitiveUiText('{"error":"Cookie: sid=","token":"my_secret"}'),
    ).toBe('{"error":"Cookie: [REDACTED]","token":"[REDACTED]"}');
    expect(
      redactSensitiveUiText('{"error":"Set-Cookie: sid=;","api_key":"my_secret"}'),
    ).toBe('{"error":"Set-Cookie: [REDACTED]","api_key":"[REDACTED]"}');
    expect(
      redactSensitiveUiText('{"error":"Cookie: ","password":"my_secret"}'),
    ).toBe('{"error":"Cookie: ","password":"[REDACTED]"}');
    expect(
      redactSensitiveUiText('{"error":"Cookie: sid=YWJj=","access_token":"SECRET_TOKEN_VALUE"}'),
    ).toBe('{"error":"Cookie: [REDACTED]","access_token":"[REDACTED]"}');

    // Double-escaped JSON with quoted cookie or Bearer token
    expect(
      redactSensitiveUiText(
        '{"outer":"{\\"error\\":\\"Cookie: sid=\\\\\\"secret_val\\\\\\"; auth=xyz\\"}"}',
      ),
    ).toBe('{"outer":"{\\"error\\":\\"Cookie: [REDACTED]\\"}"}');
    expect(
      redactSensitiveUiText(
        '{"outer":"{\\"msg\\":\\"Bearer \\\\\\"my_secret_tok\\\\\\"\\"}"}',
      ),
    ).toBe('{"outer":"{\\"msg\\":\\"Bearer \\\\\\"[REDACTED]\\\\\\"\\"}"}');

    // Preserved [REDACTED] / PEM prefix in unquoted cookie header does not leak later cookies
    expect(
      redactSensitiveUiText("Set-Cookie: [REDACTED]; session=secret123; HttpOnly"),
    ).toBe("Set-Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText(
        "Cookie: -----BEGIN PRIVATE KEY-----\nSEC\n-----END PRIVATE KEY-----; sid=real_secret",
      ),
    ).toBe("Cookie: [REDACTED]");
    expect(redactSensitiveUiText("Cookie: [REDACTED]\nAuthorization: Bearer tok")).toBe(
      "Cookie: [REDACTED]\nAuthorization: [REDACTED]",
    );

    // RFC 6265 cookie values containing }, ], ), JSON objects/arrays, or bracketed names
    expect(
      redactSensitiveUiText("Set-Cookie: data={a:1}; session=top_secret_123; HttpOnly"),
    ).toBe("Set-Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText('Set-Cookie: prefs={"theme":"dark"}; session=SECRET_VAL'),
    ).toBe("Set-Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText("Cookie: prefs=[a,b]; session=top_secret_123"),
    ).toBe("Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText("Cookie: ua=(win); session=top_secret_123"),
    ).toBe("Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText("Cookie: [a]=1; session=top_secret_123"),
    ).toBe("Cookie: [REDACTED]");
    expect(
      redactSensitiveUiText("Set-Cookie: {id}=secret_session_value; Path=/"),
    ).toBe("Set-Cookie: [REDACTED]");

    // Multiline folded unquoted cookie with quoted value
    expect(redactSensitiveUiText('Cookie:\n  "sid=secret"')).toBe(
      'Cookie:\n  "[REDACTED]"',
    );

    // Matched bracket stack, trailing raw secret suffix, JSON isolation
    expect(
      redactSensitiveUiText(
        '{"error": "upstream body: access_token=[sec", "refresh_token": "a]SECRET"}',
      ),
    ).toBe('{"error": "upstream body: access_token=[REDACTED]", "refresh_token": "[REDACTED]"}');
    expect(
      redactSensitiveUiText("access_token: [tag]my_raw_secret_123 and safe"),
    ).toBe("access_token: [REDACTED] and safe");
    expect(
      redactSensitiveUiText("password: {tag}my_raw_secret_123\nok"),
    ).toBe("password: [REDACTED]\nok");
    expect(
      redactSensitiveUiText('{"access_token": [1, }, "raw_leak"]}'),
    ).toBe('{"access_token": [REDACTED]}');

    // RFC 7516 JWE alg="dir" 5-part compact token with empty encrypted key (..)
    const jweDir =
      "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..aXYxMjM0NTY3ODkwMTI.Y2lwaGVydGV4dF9zZWNyZXQ.dGFnMTIzNDU2Nzg5MDEyMzQ1Ng";
    expect(redactSensitiveUiText(`token=${jweDir} and bare ${jweDir}`)).toBe(
      "token=[REDACTED] and bare [REDACTED]",
    );
    expect(
      redactSensitiveUiText("leak eyJhbGciOiJkaXIifQ..iv1234.ciphertext.tag done"),
    ).toBe("leak [REDACTED] done");

    // Stray quote before JSON secret field must not break key redaction
    expect(
      redactSensitiveUiText('upstream failed with " before JSON: {"access_token": "SECRET_VAL"}'),
    ).toBe('upstream failed with " before JSON: {"access_token": "[REDACTED]"}');

    // Depth-bounded deep JSON (6 & 10 nested layers) + unclosed-quote stress check stay fast O(n)
    for (const depthCount of [6, 10]) {
      let nested = JSON.stringify({ token: "deep_secret_value", cookie: "sid=deep_cookie" });
      for (let d = 0; d < depthCount; d += 1) {
        nested = JSON.stringify({ wrapped: nested });
      }
      const deepStart = performance.now();
      const redactedDeep = redactSensitiveUiText(nested);
      expect(redactedDeep).not.toContain("deep_secret_value");
      expect(redactedDeep).not.toContain("deep_cookie");
      expect(performance.now() - deepStart).toBeLessThan(STRESS_BUDGET_MS);
    }

    const quoteStressStart = performance.now();
    const unclosedQuotes = `${'"'.repeat(5_000)}${"x".repeat(20_000)} Bearer tail_sec`;
    expect(redactSensitiveUiText(unclosedQuotes)).toContain("Bearer [REDACTED]");
    expect(redactSensitiveUiText(unclosedQuotes)).not.toContain("tail_sec");
    expect(performance.now() - quoteStressStart).toBeLessThan(STRESS_BUDGET_MS);

    // HTTP obs-fold Cookie / Set-Cookie continuations & preservation boundaries
    expect(redactSensitiveUiText("Cookie:\n  sid=secret")).toBe("Cookie:\n  [REDACTED]");
    expect(redactSensitiveUiText("Set-Cookie:\r\n  session=secret; HttpOnly")).toBe(
      "Set-Cookie:\r\n  [REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie: a=1;\r\n  sid=secret")).toBe(
      "Cookie: [REDACTED]",
    );
    expect(redactSensitiveUiText('Cookie:\n  "sid=secret"; auth=xyz')).toBe(
      "Cookie:\n  [REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie: [REDACTED]\n  sid=secret")).toBe(
      "Cookie: [REDACTED]",
    );
    expect(
      redactSensitiveUiText("  Cookie: [REDACTED]\n  X-Request-Id: req-123"),
    ).toBe("  Cookie: [REDACTED]\n  X-Request-Id: req-123");
    expect(redactSensitiveUiText("Cookie:\n\n  safe text")).toBe(
      "Cookie:\n\n  safe text",
    );

    // Multiline structured set-cookie alongside single-line RFC 6265 bracket cookie names
    expect(
      redactSensitiveUiText('set-cookie: [\n  "session=secret_val",\n  "csrf=tok"\n]'),
    ).toBe("set-cookie: [REDACTED]");
    expect(
      redactSensitiveUiText(
        'set-cookie:\n  [\n    "session=secret_val",\n    "csrf=tok"\n  ]\nX-Safe: ok',
      ),
    ).toBe("set-cookie:\n  [REDACTED]\nX-Safe: ok");

    // Truncated / malformed multi-backslash escaped JSON secrets + long backslash stress test
    const truncatedDoubleEscaped =
      '{"outer":"{\\"msg\\":\\"Bearer \\\\\\"my_secret_tok\\\\\\"';
    const truncatedRedacted = redactSensitiveUiText(truncatedDoubleEscaped);
    expect(truncatedRedacted).toContain("[REDACTED]");
    expect(truncatedRedacted).not.toContain("my_secret_tok");

    const malformedNewlineBearer =
      '{"outer":"line1\n{\\"msg\\":\\"Bearer \\\\\\"my_secret_tok\\\\\\"\\"}"}';
    const malformedBearerRedacted = redactSensitiveUiText(malformedNewlineBearer);
    expect(malformedBearerRedacted).toContain("[REDACTED]");
    expect(malformedBearerRedacted).not.toContain("my_secret_tok");

    const malformedNewlineKey =
      '{"outer":"line1\n{\\\\\\"access_token\\\\\\":\\\\\\"SECRET\\\\\\"}"}';
    const malformedKeyRedacted = redactSensitiveUiText(malformedNewlineKey);
    expect(malformedKeyRedacted).toContain("[REDACTED]");
    expect(malformedKeyRedacted).not.toContain("SECRET");

    const bsStressStart = performance.now();
    const longBackslashes = `Bearer ${"\\".repeat(50_000)}x`;
    expect(redactSensitiveUiText(longBackslashes)).toBe("Bearer [REDACTED]");
    expect(performance.now() - bsStressStart).toBeLessThan(STRESS_BUDGET_MS);

    // Linear O(n) backslash stress inside structured values (within STRESS_BUDGET_MS)
    const structBsStart = performance.now();
    expect(redactSensitiveUiText(`access_token: [${"\\".repeat(50_000)}]`)).toBe(
      "access_token: [REDACTED]",
    );
    expect(redactSensitiveUiText(`set-cookie: {${"\\".repeat(50_000)}}`)).toBe(
      "set-cookie: [REDACTED]",
    );
    expect(performance.now() - structBsStart).toBeLessThan(STRESS_BUDGET_MS);

    // Column-0 & post-blank-line multiline cookies + non-cookie boundary preservation
    expect(
      redactSensitiveUiText('set-cookie:\n[\n  "session=secret_val",\n  "csrf=tok"\n]'),
    ).toBe("set-cookie:\n[REDACTED]");
    expect(
      redactSensitiveUiText('cookie:\n{\n  "sid": "secret_val"\n}'),
    ).toBe("cookie:\n[REDACTED]");
    expect(
      redactSensitiveUiText('set-cookie:\n"session=secret_val; HttpOnly"'),
    ).toBe('set-cookie:\n"[REDACTED]"');
    expect(
      redactSensitiveUiText('set-cookie:\n\n"session=secret_val"'),
    ).toBe('set-cookie:\n\n"[REDACTED]"');
    expect(redactSensitiveUiText('Cookie:\n"sid=secret"; session=top_secret')).toBe(
      "Cookie:\n[REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie:\n[a]=1; session=top_secret")).toBe(
      "Cookie:\n[REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie:\nAuthorization: Bearer tok")).toBe(
      "Cookie:\nAuthorization: [REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie:\n[REDACTED]\nAuthorization: Bearer tok")).toBe(
      "Cookie:\n[REDACTED]\nAuthorization: [REDACTED]",
    );
    expect(redactSensitiveUiText("Cookie:\n[REDACTED]; session=top_secret")).toBe(
      "Cookie:\n[REDACTED]",
    );

    // Even-backslash-prefixed quoted secrets (plain, key=value, Authorization, valid JSON, quoted key)
    const evenBearer = redactSensitiveUiText('Bearer \\\\"secret\\\\"');
    expect(evenBearer).toContain("[REDACTED]");
    expect(evenBearer).not.toContain("secret");

    expect(redactSensitiveUiText('access_token=\\\\"secret\\\\", next=ok')).toBe(
      'access_token=\\\\"[REDACTED]", next=ok',
    );
    const evenAuth = redactSensitiveUiText('Authorization: Bearer \\\\"secret\\\\"');
    expect(evenAuth).toBe("Authorization: [REDACTED]");
    expect(evenAuth).not.toContain("secret");

    const jsonEvenBearer = redactSensitiveUiText(
      JSON.stringify({ error: 'Bearer \\\\"my_secret_tok\\\\"' }),
    );
    expect(jsonEvenBearer).toContain("[REDACTED]");
    expect(jsonEvenBearer).not.toContain("my_secret_tok");

    const evenQuotedKey = redactSensitiveUiText('\\\\"access_token\\\\": \\\\"secret\\\\"');
    expect(evenQuotedKey).toContain("[REDACTED]");
    expect(evenQuotedKey).not.toContain("secret");
  });

  it("maps LAN/multi-key ERR_UPSTREAM directly without MSG19, redacts Windows profile paths, and deduplicates warnings", () => {
    const msg40FromBackend =
      "Không thể lưu cấu hình cục bộ (Access denied on C:\\Users\\John Doe\\AppData\\Local\\AI Account Switcher\\state.json). Mọi thay đổi chưa lưu đã được hoàn tác.";
    for (const ctx of [
      "proxy_key",
      "proxy_key_create",
      "proxy_key_toggle",
      "proxy_key_rename",
      "proxy_key_delete",
      "settings_cli",
      "settings_proxy_port",
      "settings_proxy_max_body",
      "settings_general",
    ] as const) {
      const mapped = mapErrorToMessage(ctx, {
        code: "ERR_UPSTREAM",
        message: msg40FromBackend,
      });
      expect(mapped).not.toContain("John Doe");
      expect(mapped).not.toContain("state.json");
      expect(mapped).toBe(
        "Không thể lưu cấu hình cục bộ (Access denied on [REDACTED]). Mọi thay đổi chưa lưu đã được hoàn tác.",
      );
      expect(
        mapErrorToMessage(ctx, {
          code: "ERR_UPSTREAM",
          message:
            "Không thể lưu cấu hình cục bộ (C:\\Users\\John Doe\\AppData\\Local\\state.json). Mọi thay đổi chưa lưu đã được hoàn tác.",
        }),
      ).toBe(
        "Không thể lưu cấu hình cục bộ ([REDACTED]). Mọi thay đổi chưa lưu đã được hoàn tác.",
      );
      expect(
        mapErrorToMessage(ctx, { code: "ERR_UPSTREAM", message: "   " }),
      ).toBe(LOCAL_CONFIG_SAVE_FALLBACK);
      expect(LOCAL_CONFIG_SAVE_FALLBACK).not.toContain("{detail}");
      expect(LOCAL_CONFIG_SAVE_FALLBACK).not.toContain("()");
    }

    expect(
      formatLocalConfigUpstreamError(
        "C:\\\\Users\\\\John Doe\\\\AppData\\\\Local\\\\state.json bearer TopSecret aisw_abc123",
      ),
    ).not.toMatch(/John Doe|TopSecret|abc123/);

    expect(
      redactSensitiveUiText(
        "Access denied moving \\\\?\\C:\\Users\\John Doe\\AppData\\Local\\state.json (os error 5) & c:/users/Alice/config.json",
      ),
    ).toBe("Access denied moving [REDACTED] (os error 5) & [REDACTED]");

    expect(
      redactSensitiveUiText(
        '{"error":"c:/users/Alice/AppData/Local/state.json and BeArEr eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig"}',
      ),
    ).toBe('{"error":"[REDACTED] and BeArEr [REDACTED]"}');

    // Synchronized path markers, adjacent Windows paths, escaped-whitespace boundaries & apostrophes
    for (const markerPath of [
      "C:\\Users\\John\\aisw_[REDACTED]\\AppData\\Local\\auth.json",
      "C:\\Users\\John\\[REDACTED_KEY]\\AppData\\Local\\state.json",
      "C:\\Users\\John\\[REDACTED_PEM]\\AppData\\Local\\state.json",
      "C:\\Users\\John\\temp\\auth.json",
    ]) {
      expect(redactSensitiveUiText(markerPath)).toBe("[REDACTED]");
    }
    expect(
      redactSensitiveUiText("C:\\Users\\Alice\\nD:\\Users\\Bob\\state.json"),
    ).toBe("[REDACTED]\\n[REDACTED]");
    const movedPathMsg = redactSensitiveUiText(
      "Moved C:\\Users\\Alice\\AppData to D:\\Users\\Bob\\state.json",
    );
    expect(movedPathMsg).not.toMatch(/Alice|Bob|state\.json/);
    expect(movedPathMsg).toBe("Moved [REDACTED] [REDACTED]");

    expect(
      redactSensitiveUiText("open\\nC:\\Users\\Alice\\AppData\\Local\\state.json"),
    ).toBe("open\\n[REDACTED]");
    expect(
      redactSensitiveUiText("open\\\\nC:\\Users\\Alice\\state.json"),
    ).toBe("open\\\\n[REDACTED]");
    expect(
      redactSensitiveUiText(
        '{"err":"line1\\neyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234',
      ),
    ).toBe('{"err":"line1\\n[REDACTED]');
    expect(
      redactSensitiveUiText("err\\nBearer sk-secret\\nBearer tok2"),
    ).toBe("err\\nBearer [REDACTED]\\nBearer [REDACTED]");
    expect(redactSensitiveUiText("err\\naisw_AbCdEf123456")).toBe(
      "err\\n[REDACTED_KEY]",
    );
    expect(
      redactSensitiveUiText("err\\nsk-proj-1234567890abcdef"),
    ).toBe("err\\n[REDACTED]");
    expect(redactSensitiveUiText("err\\nya29.abcdefgh1234")).toBe(
      "err\\n[REDACTED]",
    );
    expect(redactSensitiveUiText("err\\naccess_token=my_secret")).toBe(
      "err\\naccess_token=[REDACTED]",
    );

    const noEscPath = "openC:\\Users\\Alice\\state.json";
    expect(redactSensitiveUiText(noEscPath)).toBe("openC:\\[REDACTED]");
    const noEscJwt = "errneyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234";
    expect(redactSensitiveUiText(noEscJwt)).toBe(noEscJwt);
    expect(redactSensitiveUiText("\\\\non_secret=false")).toBe(
      "\\\\non_secret=false",
    );

    expect(
      redactSensitiveUiText("C:\\Users\\O'Connor\\AppData\\Local\\state.json"),
    ).toBe("[REDACTED]");
    expect(
      redactSensitiveUiText("C:\\Users\\John's PC\\proxy-keys.dpapi"),
    ).toBe("[REDACTED]");
    expect(
      redactSensitiveUiText("open 'C:\\Users\\O'Connor\\state.json': denied"),
    ).toBe("open '[REDACTED]': denied");
    expect(
      redactSensitiveUiText("'C:\\Users\\Alice'\\nPermission denied"),
    ).toBe("'[REDACTED]'\\nPermission denied");
    expect(
      redactSensitiveUiText("'C:\\Users\\Alice'\\nD:\\Users\\Bob\\state.json"),
    ).toBe("'[REDACTED]'\\n[REDACTED]");
    expect(redactSensitiveUiText("C:\\Users\\James'\\state.json")).toBe(
      "[REDACTED]",
    );

    // Escaped-tab auth/KV, bare-token trailing dots, and truncated JSON escaped cookie stops
    expect(redactSensitiveUiText("Bearer:\\tmy_opaque_secret")).toBe(
      "Bearer:\\t[REDACTED]",
    );
    expect(redactSensitiveUiText("Bearer: \\tmy_opaque_secret")).toBe(
      "Bearer: \\t[REDACTED]",
    );
    expect(redactSensitiveUiText("Bearer\\tmy_opaque_secret")).toBe(
      "Bearer\\t[REDACTED]",
    );
    expect(redactSensitiveUiText('token=\\t"secret_value"')).toBe(
      'token=\\t"[REDACTED]"',
    );
    expect(
      redactSensitiveUiText('{"error":"line1\ntoken=\\\\tsecret_value"}'),
    ).toBe('{"error":"line1\ntoken=[REDACTED]"}');
    expect(redactSensitiveUiText("err\\tBearer tok1\\tBearer tok2")).toBe(
      "err\\tBearer [REDACTED]\\tBearer [REDACTED]",
    );
    for (const [tabOrCookieIn, tabOrCookieExpected] of [
      ["Authorization: Bearer\\tmy_secret", "Authorization: [REDACTED]"],
      ["Authorization: Bearer:\\tmy_secret", "Authorization: [REDACTED]"],
      ["Authorization: Api-Key\\tmy_secret", "Authorization: [REDACTED]"],
      [
        "Authorization: Bearer\\\\\\tmy_secret",
        "Authorization: [REDACTED]",
      ],
      ["Bearer\\\\\\tmy_secret", "Bearer\\\\\\t[REDACTED]"],
      ['token=\\\\t"secret_value"', 'token=\\\\t"[REDACTED]"'],
      ["Authorization: \\\\tBearer my_secret", "Authorization: \\\\t[REDACTED]"],
      ["Cookie:\\t[REDACTED]", "Cookie:\\t[REDACTED]"],
      ["Cookie:\\t\n\n  safe text", "Cookie:\\t\n\n  safe text"],
      ["Cookie:\\t\n  sid=secret", "Cookie:\\t\n  [REDACTED]"],
      ["msg='Cookie: sid=abc', user='bob'", "msg='Cookie: [REDACTED]', user='bob'"],
      [
        "msg=`Cookie: sid=abc`, user='bob'",
        "msg=`Cookie: [REDACTED]`, user='bob'",
      ],
      [
        '{"outer":"{\\"err\\":\\"line1\\\\nCookie: sid=abc\\", \\"user\\": \\"bob\\"}"}',
        '{"outer":"{\\"err\\":\\"line1\\\\nCookie: [REDACTED]\\", \\"user\\": \\"bob\\"}"}',
      ],
      [
        '{"outer":"{\\"err\\":\\"line1\\nCookie: sid=abc\\", \\"user\\": \\"bob\\"',
        '{"outer":"{\\"err\\":\\"line1\\nCookie: [REDACTED]\\", \\"user\\": \\"bob\\"',
      ],
      [
        '{"error":"line1\nCookie: sid=\\"secret\\"; auth=xyz","user":"bob"}',
        '{"error":"line1\nCookie: [REDACTED]","user":"bob"}',
      ],
      [
        '{"error":"line1\\nCookie: sid=\\"secret\\"; auth=xyz","user":"bob"',
        '{"error":"line1\\nCookie: [REDACTED]","user":"bob"',
      ],
      ["Authorization: Bearer\\\\t my_secret", "Authorization: [REDACTED]"],
      ["Authorization: Bearer:\\\\t my_secret", "Authorization: [REDACTED]"],
      ["Authorization: Api-Key\\\\t my_secret", "Authorization: [REDACTED]"],
      ["Authorization: Basic\\\\t dXNlcjpwYXNz", "Authorization: [REDACTED]"],
      [
        "Check clients' Cookie: sid='top_secret_123'",
        "Check clients' Cookie: [REDACTED]",
      ],
      [
        "unexpected '\nCookie: sid=secret1 'secret2'",
        "unexpected '\nCookie: [REDACTED]",
      ],
      [
        "msg='unclosed\nCookie: sid='top_secret_123'",
        "msg='unclosed\nCookie: [REDACTED]",
      ],
      [
        "msg='\\\\\"token\\\\\":123, Cookie: sid=abc', user='bob'",
        "msg='\\\\\"token\\\\\":[REDACTED], Cookie: [REDACTED]', user='bob'",
      ],
      [
        '{"outer":"{\\"err\\":\\"Cookie: sid=abc\\\\\\\\\\", \\"user\\": \\"bob\\"',
        '{"outer":"{\\"err\\":\\"Cookie: [REDACTED]\\\\\\\\\\", \\"user\\": \\"bob\\"',
      ],
      ["Cookie:\\\\\\t\n\n  safe text", "Cookie:\\\\\\t\n\n  safe text"],
      [
        'Bearer "sk-1"api_key":"sk-2"',
        'Bearer "[REDACTED]"api_key":"[REDACTED]"',
      ],
      [
        'api_key="sk-1"access_token":"sk-2"',
        'api_key="[REDACTED]"access_token":"[REDACTED]"',
      ],
      [
        "token=abc\\\\tBearer my_secret",
        "token=[REDACTED]\\\\tBearer [REDACTED]",
      ],
      [
        'token=abc\\\\tapi_key="my secret"',
        'token=[REDACTED]\\\\tapi_key="[REDACTED]"',
      ],
      [
        'Authorization: Bearer\\\\t["my secret"]',
        "Authorization: [REDACTED]",
      ],
      ["Authorization: Bearer\\\\tmy_secret", "Authorization: [REDACTED]"],
      [
        '{"outer":"{\\"api_key\\": \\"abc\\\\\\\\\\", \\"user\\": \\"bob\\"',
        '{"outer":"{\\"api_key\\": \\"[REDACTED]\\", \\"user\\": \\"bob\\"',
      ],
      [
        'api_key=\\\\\\\\\\"abc\\\\\\"def\\\\\\\\\\"',
        'api_key=\\\\\\\\\\"[REDACTED]\\"',
      ],
      [
        '\\\\\\\\\\"api_key\\\\\\\\\\": \\\\\\\\\\"secret\\\\\\\\\\"',
        '\\\\\\\\\\"api_key\\\\\\\\\\": \\\\\\\\\\"[REDACTED]\\"',
      ],
      [
        '{"err":"Cookie:\n  \\"sid=secret", "safe":"ok"',
        '{"err":"Cookie:\n  \\"[REDACTED]", "safe":"ok"',
      ],
      [
        '{"err":"Cookie:\n  \'sid=secret", "safe":"ok"',
        '{"err":"Cookie:\n  \'[REDACTED]", "safe":"ok"',
      ],
      [
        '{"err":"Cookie:\n  [sid=secret", "safe":"ok"',
        '{"err":"Cookie:\n  [REDACTED]", "safe":"ok"',
      ],
      [
        "msg='api_key=\"sk-secret', safe='ok'",
        "msg='api_key=\"[REDACTED]', safe='ok'",
      ],
      ["Cookie: sid=abc\\", "Cookie: [REDACTED]"],
      [
        "\"'`\\\"\\\\\\\"Cookie: sid=secret\\\\\\\", safe=ok",
        "\"'`\\\"\\\\\\\"Cookie: [REDACTED]\\\\\\\", safe=ok",
      ],
      [
        `${"\"".repeat(17)}'api_key':"secret", 'safe':'ok'`,
        `${"\"".repeat(17)}'api_key':"[REDACTED]", 'safe':'ok'`,
      ],
      [
        'SyntaxError: unexpected \\" near api_key="\\"secret\\""',
        'SyntaxError: unexpected \\" near api_key="[REDACTED]"',
      ],
      [
        'Unexpected \\" near api_key="my\\"secret", safe=ok',
        'Unexpected \\" near api_key="[REDACTED]", safe=ok',
      ],
      [
        'msg="Cookie:\n  [sid=secret\\\\"foo "safe":"ok"',
        'msg="Cookie:\n  [REDACTED]',
      ],
      [
        'msg="Cookie: [sid=secret\\\\"foo "safe":"ok"',
        'msg="Cookie: [REDACTED]"foo "safe":"ok"',
      ],
      [
        'msg="api_key=[a\\\\"foo "safe":"ok"',
        'msg="api_key=[REDACTED]"foo "safe":"ok"',
      ],
      [
        '{"error": "bad \\" near api_key=[\\", live_secret_val\\", \\"other_secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\" \\", \\"sk-live-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"token=\\" \\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"sk-1"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        'msg="bad \\" near api_key=[\\"sk-1"',
        'msg="bad \\" near api_key=[REDACTED]"',
      ],
      [
        '{"error": "bad \\" near line1\\n api_key=[\\", live_secret_val\\", \\"other_secret\\"]"}',
        '{"error": "bad \\" near line1\\n api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=\\", sk-live-secret\\""}',
        '{"error": "bad \\" near api_key=\\"[REDACTED]\\""}',
      ],
      [
        'msg="api_key: [" + "user=bob"',
        'msg="api_key: [REDACTED]" + "user=bob"',
      ],
      [
        '{"outer":"{\\"err\\":\\"api_key=[a\\\\\\\\\\"","safe":"ok"}',
        '{"outer":"{\\"err\\":\\"api_key=[REDACTED]\\"","safe":"ok"}',
      ],
      ["token=\\\\new_secret", "token=[REDACTED]"],
      ["token=\\\\root_secret", "token=[REDACTED]"],
      ['msg="token=abc\\\\ndef"', 'msg="token=[REDACTED]"'],
      ['{"error":"token=abc\\\\ndef"}', '{"error":"token=[REDACTED]"}'],
      [
        '{"error":"{\\"msg\\":\\"token=abc\\\\\\\\ndef\\"}"}',
        '{"error":"{\\"msg\\":\\"token=[REDACTED]\\"}"}',
      ],
      [
        '{"error":"token=abc\\\\nBearer sk-secret"}',
        '{"error":"token=[REDACTED]\\\\nBearer [REDACTED]"}',
      ],
      [
        'api_key=[REDACTED]token="my_secret"',
        'api_key=[REDACTED]token="[REDACTED]"',
      ],
      [
        "api_key=[REDACTED]Bearer my_secret",
        "api_key=[REDACTED]Bearer [REDACTED]",
      ],
      ['api_key=foo["my_secret"]', "api_key=[REDACTED]"],
      ['api_key=[REDACTED]["sk-1"]secret_tail', "api_key=[REDACTED]"],
      [
        '{"headers.x-api-key": "my_secret", "oauth.access_token": "tok-dot"}',
        '{"headers.x-api-key": "[REDACTED]", "oauth.access_token": "[REDACTED]"}',
      ],
      [
        '{\\"auth.refresh_token\\":\\"rt-dot\\"}',
        '{\\"auth.refresh_token\\":\\"[REDACTED]\\"}',
      ],
      ['{"token:v1": "my_secret"}', '{"token:v1": "[REDACTED]"}'],
      [
        "access_key=ak-1 accessKey=ak-3 secretAccessKey=sk-5 customAPIKey=sk-1 my_SecretKey=sk-3 apisecret=sec-4 myTOKEN=t1 mySECRET=s1",
        "access_key=[REDACTED] accessKey=[REDACTED] secretAccessKey=[REDACTED] customAPIKey=[REDACTED] my_SecretKey=[REDACTED] apisecret=[REDACTED] myTOKEN=[REDACTED] mySECRET=[REDACTED]",
      ],
      [
        'maxToken=100 nonSecret=false publicKey="pk" promptCacheKey="k"',
        'maxToken=100 nonSecret=false publicKey="pk" promptCacheKey="k"',
      ],
      [
        '{"ok":"line1\\nmaxToken=100\\rnonSecret=false\\tsecretType=opaque"}',
        '{"ok":"line1\\nmaxToken=100\\rnonSecret=false\\tsecretType=opaque"}',
      ],
      ['api_key=["\n", user=bob', 'api_key=[REDACTED]\n", user=bob'],
      ["token=abc\x0Bsafe=1", "token=[REDACTED]\x0Bsafe=1"],
      ["token=abc\x0Csafe=1", "token=[REDACTED]\x0Csafe=1"],
      ["-----BEGIN A----------END A-------tail", "[REDACTED_PEM]tail"],
      [String.raw`D:\app\nonSecret=false`, String.raw`D:\app\nonSecret=false`],
      [String.raw`D:\app\non_secret=false`, String.raw`D:\app\non_secret=false`],
      [String.raw`C:\\\nonSecret=false`, String.raw`C:\\\nonSecret=false`],
      [
        '{"path":"\\"x\\" C:\\\\nonSecret=false"}',
        '{"path":"\\"x\\" C:\\\\nonSecret=false"}',
      ],
      [
        'api_key=[\n\napi_key=[\n\napi_key=["\\\\\\"abc", user=bob',
        "api_key=[REDACTED]\n\napi_key=[REDACTED]\n\napi_key=[REDACTED]",
      ],
      [
        'api_key=[\n\napi_key=[\n\napi_key=["\\\\\\"\n", user=bob',
        'api_key=[REDACTED]\n\napi_key=[REDACTED]\n\napi_key=[REDACTED]\n", user=bob',
      ],
      ['api_key="\\nonSecret=" "secret"', 'api_key="[REDACTED]" "secret"'],
      ['Bearer "\\nonSecret=" "secret"', 'Bearer "[REDACTED]" "secret"'],
      [
        'api_key="C:\\nonSecret=" "sk-secret"',
        'api_key="[REDACTED]" "sk-secret"',
      ],
      ['api_key="\\non_secret=" "secret"', 'api_key="[REDACTED]" "secret"'],
      ['api_key="\\\\nonSecret=" "secret"', 'api_key="[REDACTED]" "secret"'],
      [
        'api_key="prefix " "\\nmaxToken": 100',
        'api_key="[REDACTED]" "\\nmaxToken": 100',
      ],
      [String.raw`token=abc\\nonSecret=false`, "token=[REDACTED]"],
      [
        'api_key="D:\\app\\token="my_secret""',
        'api_key="[REDACTED]token="[REDACTED]""',
      ],
      [
        'api_key="err\\\\token="my_secret""',
        'api_key="[REDACTED]token="[REDACTED]""',
      ],
      [
        'api_key="D:\\app\\token=" "my_secret"',
        'api_key="[REDACTED]" "my_secret"',
      ],
      ['api_key="\\ntoken=" "my_secret"', 'api_key="[REDACTED]" "my_secret"'],
      ['Bearer "\\ntoken=" "my_secret"', 'Bearer "[REDACTED]" "my_secret"'],
      ['api_key="token=" "my_secret"', 'api_key="[REDACTED]" "my_secret"'],
      ['Bearer "token=" "my_secret"', 'Bearer "[REDACTED]" "my_secret"'],
      ['api_key="Bearer " "my_secret"', 'api_key="[REDACTED]" "my_secret"'],
      ['api_key="token="my_secret""', 'api_key="token="[REDACTED]""'],
      ['Bearer "token="my_secret""', 'Bearer "token="[REDACTED]""'],
      ['api_key="token=";\nuser=bob', 'api_key="[REDACTED]";\nuser=bob'],
      [
        'api_key="C:\\nmaxToken="my_secret""',
        'api_key="[REDACTED]"my_secret""',
      ],
      ['api_key="\\tnonSecret=" "secret"', 'api_key="[REDACTED]" "secret"'],
      ['api_key="\\rmaxToken=" "secret"', 'api_key="[REDACTED]" "secret"'],
      [String.raw`token=abc\\tnonSecret=false`, "token=[REDACTED]"],
      [String.raw`token=abc\\rnonSecret=false`, "token=[REDACTED]"],
      [String.raw`D:\app\rmaxToken=100`, String.raw`D:\app\rmaxToken=100`],
      [String.raw`D:\app\tmaxToken=100`, String.raw`D:\app\tmaxToken=100`],
      [
        '{"ok":"line1\\rmaxToken=100\\tmaxToken=100"}',
        '{"ok":"line1\\rmaxToken=100\\tmaxToken=100"}',
      ],
      ['api_key="token=", "sk-secret"]', 'api_key="token="[REDACTED]'],
      ['api_key="token=", "my_secret"', 'api_key="[REDACTED]", "my_secret"'],
      [
        'api_key="token=", "sk-secret"\n]',
        'api_key="[REDACTED]", "sk-secret"\n]',
      ],
      [
        'api_key="token=", "my_secret",\n "other"]',
        'api_key="[REDACTED]", "my_secret",\n "other"]',
      ],
      ['api_key="token=",\n "sk-secret"]', 'api_key="token="[REDACTED]'],
      [
        'api_key="D:\\app\\refresh_token="my_secret""',
        'api_key="[REDACTED]refresh_token="[REDACTED]""',
      ],
      [
        'api_key="SECRET \\tempToken="my_secret""',
        'api_key="[REDACTED]tempToken="[REDACTED]""',
      ],
      [
        'api_key="D:\\app\\token.secret="my_secret""',
        'api_key="[REDACTED]token.secret="[REDACTED]""',
      ],
      [
        'api_key="foo\\nauth.token="my_secret""',
        'api_key="[REDACTED]\\nauth.token="[REDACTED]""',
      ],
      [
        '{"error":"token=\\\\nBearer my_secret"}',
        '{"error":"token=\\\\nBearer [REDACTED]"}',
      ],
      [
        "api_key=[1]\\tBearer my_secret",
        "api_key=[REDACTED]\\tBearer [REDACTED]",
      ],
      [
        "api_key=[1]\\\\napi_key: my_secret",
        "api_key=[REDACTED]\\\\napi_key: [REDACTED]",
      ],
      [
        'Upstream error "token\\u003dmy_secret_123"',
        'Upstream error "token=[REDACTED]"',
      ],
      [
        '{"error": "rejected \\"api_key\\\\u003dmy_secret_123\\""}',
        '{"error": "rejected \\"api_key=[REDACTED]\\""}',
      ],
      [
        '{"error": "bad auth; \\"Authorization\\\\u003a DPoP my_secret\\""}',
        '{"error": "bad auth; \\"Authorization: [REDACTED]\\""}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"\\" \\"my_secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\" \\" \\"my_secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      ["clients'token': 'my_secret'", "clients'token': '[REDACTED]'"],
      ["user's'api_key':'my_secret'", "user's'api_key':'[REDACTED]'"],
      [
        '{"error": "Set-Cookie:\\r\\n  session=super_secret; HttpOnly"}',
        '{"error": "Set-Cookie:\\r\\n  [REDACTED]"}',
      ],
      [
        '{"error": "Cookie:\\n  sid=super_secret"}',
        '{"error": "Cookie:\\n  [REDACTED]"}',
      ],
      [
        '{"error": "Cookie: a=1;\\r\\n  sid=super_secret"}',
        '{"error": "Cookie: [REDACTED]"}',
      ],
      [
        '{"error": "token=\\n  \'my_secret\'"}',
        '{"error": "token=\\n  \'[REDACTED]\'"}',
      ],
      [
        '{"error": "key:\\n  \'my_secret\'"}',
        '{"error": "key:\\n  \'[REDACTED]\'"}',
      ],
      [
        'token=abc\\\\t\\\\\\\\\\\\\\\\"api_key\\\\\\\\\\\\\\\\": \\\\\\\\\\\\\\\\"secret\\\\\\\\\\\\\\\\"',
        'token=[REDACTED]\\\\t\\\\\\\\\\\\\\\\"api_key\\\\\\\\\\\\\\\\": \\\\\\\\\\\\\\\\"[REDACTED]"',
      ],
      [
        'msg="api_key: ["; token=" "sk-1"',
        'msg="api_key: [REDACTED]"; token="[REDACTED]"sk-1"',
      ],
      [
        'msg="api_key: ["; token="sk-1"',
        'msg="api_key: [REDACTED]"; token="[REDACTED]"',
      ],
      [
        'msg="api_key: [" " "user=bob"',
        'msg="api_key: [REDACTED]" " "user=bob"',
      ],
      [
        'msg="api_key=[\\"\\n\\", \\"sk-live-secret\\"]"',
        'msg="api_key=[REDACTED]"',
      ],
      [
        'msg="api_key=["\\n", "sk-live-secret"]"',
        'msg="api_key=[REDACTED]"',
      ],
      [
        '{"msg":"api_key=[\\"\\n\\", \\"sk-live-secret\\"]"}',
        '{"msg":"api_key=[REDACTED]"}',
      ],
      [
        'api_key=["\n", "sk-live-secret"]',
        "api_key=[REDACTED]",
      ],
      [
        'msg="api_key: [" "; user=bob',
        'msg="api_key: [REDACTED]" "; user=bob',
      ],
      [
        'msg="api_key: [" "\nuser=bob',
        'msg="api_key: [REDACTED]" "\nuser=bob',
      ],
      [
        'msg="api_key: ["\n", user=bob"',
        'msg="api_key: [REDACTED]"\n", user=bob"',
      ],
      ["token=abc\\\\t\\\\secret_val", "token=[REDACTED]"],
      ["token=abc\\\\n\\\\Bearer sk-secret", "token=[REDACTED]\\\\n\\\\Bearer [REDACTED]"],
      ["'token'\\t: 'secret'", "'token'\\t: '[REDACTED]'"],
      ["'token:v1'\\t: 'secret'", "'token:v1'\\t: '[REDACTED]'"],
      [
        '{"err":"\\"token\\"\\t: \\"secret\\"',
        '{"err":"\\"token\\"\\t: \\"[REDACTED]\\"',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"\\";\\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"}\\";\\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"arr": ["missing api_key=", "sk-secret"]}',
        '{"arr": ["missing api_key=", "sk-secret"]}',
      ],
      [
        'api_key="my_real_secret; token=", "sk-secret"]',
        'api_key="[REDACTED]; token="[REDACTED]',
      ],
      [
        '{"error": "api_key=\\"prefix {\\"k\\":\\"sk-secret\\"}\\"", "safe": "ok"}',
        '{"error": "api_key=\\"[REDACTED]\\"", "safe": "ok"}',
      ],
      [
        `token=${"[".repeat(40)}secret${"]".repeat(40)}`,
        "token=[REDACTED]",
      ],
      [
        "https://secret_token_only@token.local/v1",
        "https://[REDACTED]@token.local/v1",
      ],
      [
        "redis://bare_pass@cache.local:6379",
        "redis://[REDACTED]@cache.local:6379",
      ],
      [
        "https://user:p@ss@host/v1",
        "https://user:[REDACTED]@host/v1",
      ],
      [
        "https://host/path?email=user@example.com",
        "https://host/path?email=user@example.com",
      ],
      [
        "\\\" [ 'missing api_key=\\\\\\\'', 'hello' ] \\\"",
        "\\\" [ 'missing api_key=\\\\\\\'', 'hello' ] \\\"",
      ],
      [
        '{"arr": [{"msg": "missing api_key="}, "hello"]}',
        '{"arr": [{"msg": "missing api_key="}, "hello"]}',
      ],
      [
        '{"arr": [["missing api_key="], "hello"]}',
        '{"arr": [["missing api_key="], "hello"]}',
      ],
      [
        '{"arr": [{"msg": "missing api_key="}, {"k": "v"}]}',
        '{"arr": [{"msg": "missing api_key="}, {"k": "v"}]}',
      ],
      [
        '{"arr": [{"msg": "missing api_key="}, {"k": "v"}, "hello"]}',
        '{"arr": [{"msg": "missing api_key="}, {"k": "v"}, "hello"]}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"\\"\\\\t, \\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        "Bearer -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----",
        "Bearer [REDACTED_PEM]",
      ],
      [
        'token=[""\\t, sk-live-secret123456]',
        "token=[REDACTED]",
      ],
      [
        'token=[\\"\\"\\t, sk-live-secret123456]',
        "token=[REDACTED]",
      ],
      [
        'token=[\\\\\\"\\\\\\"\\\\\\t, sk-live-secret123456]',
        "token=[REDACTED]",
      ],
    ] as const) {
      const out = redactSensitiveUiText(tabOrCookieIn);
      expect(out).toBe(tabOrCookieExpected);
      expect(redactSensitiveUiText(out)).toBe(out);
    }

    const uriParityCases = [
      ["https://http://user:pass@host", "https://http://user:[REDACTED]@host"],
      ["http://a://:secret@host", "http://a://:[REDACTED]@host"],
      [
        "a.upstream.service.connector.https://:my_secret@host/v1",
        "a.upstream.service.connector.https://:[REDACTED]@host/v1",
      ],
      [
        "https://token:my_secret@proxy.local/v1",
        "https://token:[REDACTED]@proxy.local/v1",
      ],
      [
        "https://api_key:my_secret@proxy.local/v1",
        "https://api_key:[REDACTED]@proxy.local/v1",
      ],
      [
        "req_1-https://user:secret@host/v1",
        "req_1-https://user:[REDACTED]@host/v1",
      ],
      ["1.https://:secret@host", "1.https://:[REDACTED]@host"],
      [
        "http://123.https://user:secret@host",
        "http://123.https://user:[REDACTED]@host",
      ],
      ["1foo://user:secret@host", "1foo://user:secret@host"],
      [
        "`https://proxy.local`:alice@example.com",
        "`https://proxy.local`:alice@example.com",
      ],
      [
        "<https://proxy.local>,alice@example.com",
        "<https://proxy.local>,alice@example.com",
      ],
    ] as const;

    const multilineAndContainerCases = [
      [
        '{\n  "access_token":\n  "ya29.super-secret-value",\n  "user":"ok"\n}',
        '{\n  "access_token":\n  "[REDACTED]",\n  "user":"ok"\n}',
      ],
      [
        '{\n  "access_token"\n  :\n  "sec-val"\n}',
        '{\n  "access_token"\n  :\n  "[REDACTED]"\n}',
      ],
      [
        '{\n  "access_token":\n  {"value": "raw-secret [keep-depth]"}\n}',
        '{\n  "access_token":\n  [REDACTED]\n}',
      ],
      [
        '{\n  "access_token": [\n    "raw-secret-1"\n  ]\n}',
        '{\n  "access_token": [REDACTED]\n}',
      ],
      [
        '{\n  "api_key": {\n    "value": "raw-secret-1"\n  }\n}',
        '{\n  "api_key": [REDACTED]\n}',
      ],
      [
        '{\n  "access_token": [\n    "raw-secret-1",\n    "raw-secret-2',
        '{\n  "access_token": [REDACTED]\n    "raw-secret-1",\n    "raw-secret-2',
      ],
      ['api_key: [\n  "raw-secret-1"\n]', "api_key: [REDACTED]"],
      ["api_key: [\nuser=bob", "api_key: [REDACTED]\nuser=bob"],
      ['msg="api_key: ["\nuser=bob', 'msg="api_key: [REDACTED]"\nuser=bob'],
      ['x "token=\n  ""', 'x "token=\n  "[REDACTED]"'],
      ['x "token=\n  "sk-secret""', 'x "token=\n  "[REDACTED]""'],
      [
        '{"error": "bad \\" near api_key=[\\"token=\\"\\n, \\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"\\"\\n, \\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=\\"my_real_secret; token=\\",\\n \\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=\\"[REDACTED]; token=\\"[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=\\"my_real_secret; token=\\",\\r \\"sk-secret\\"]"}',
        '{"error": "bad \\" near api_key=\\"[REDACTED]; token=\\"[REDACTED]"}',
      ],
      [
        '{"error": "\\"missing api_key=\\" {\\n\\"k\\": \\"v\\"}"}',
        '{"error": "\\"missing api_key=\\" {\\n\\"k\\": \\"v\\"}"}',
      ],
      [
        '{"error": "api_key=\\" {\\n\\"k\\": \\"sk-secret\\"}"}',
        '{"error": "api_key=\\"[REDACTED]"}',
      ],
      [
        '{"error": "api_key=[\\"a\\nb\\", \\"my_secret_value\\"]"}',
        '{"error": "api_key=[REDACTED]"}',
      ],
      [
        '{"error": "bad \\" near api_key=[\\"a\\nb\\", \\"my_secret_value\\"]"}',
        '{"error": "bad \\" near api_key=[REDACTED]"}',
      ],
    ] as const;

    const jsonIsolationAndPathCases = [
      [
        '{"err": "Failed \\"C:\\Users\\Alice\\state.json\\"", "token": "sk-secret"}',
        '{"err": "Failed \\"[REDACTED]\\"", "token": "[REDACTED]"}',
      ],
      [
        '{"err": "C:\\\\Users\\\\Alice\\\\file.json\\nPermission denied"}',
        '{"err": "[REDACTED]\\nPermission denied"}',
      ],
      [
        "C:\\Users\\Alice\\file.json\\nPermission denied",
        "[REDACTED]\\nPermission denied",
      ],
      [
        "C:\\\\Users\\\\Alice\\\\new_folder\\\\state.json",
        "[REDACTED]",
      ],
      [
        '{"err": "C:\\\\Users\\\\Alice\\\\file.json\\npermission denied"}',
        '{"err": "[REDACTED]\\npermission denied"}',
      ],
      ['{"error":"token\\u003dmy_secret"}', '{"error":"token=[REDACTED]"}'],
      [
        '{"error":"{\\"msg\\":\\"token=abc\\\\nLỗi kết nối\\"}"}',
        '{"error":"{\\"msg\\":\\"token=[REDACTED]\\\\nLỗi kết nối\\"}"}',
      ],
      [
        '{"outer":"{\\"err\\":\\"Cookie: sid=abc\\\\\\\\\\", \\"user\\": \\"bob\\"}"}',
        '{"outer":"{\\"err\\":\\"Cookie: [REDACTED]\\", \\"user\\": \\"bob\\"}"}',
      ],
      [
        '{"error":"{\\"msg\\":\\"api_key=prefix\\\\tsecret_suffix\\"}"}',
        '{"error":"{\\"msg\\":\\"api_key=[REDACTED]\\\\tsecret_suffix\\"}"}',
      ],
      [
        '{"error":"{\\"msg\\":\\"api_key=prefix\\\\t\\\\\\"sk-secret\\\\\\"\\"}"}',
        '{"error":"{\\"msg\\":\\"api_key=[REDACTED]\\\\t\\\\\\"sk-secret\\\\\\"\\"}"}',
      ],
      [
        '{"error": "{\\"msg\\":\\"api_key=foo\\\\t\\\\\\"bar; token=\\\\\\"sk-2\\\\\\"\\"}"}',
        '{"error": "{\\"msg\\":\\"api_key=[REDACTED]\\\\t\\\\\\"bar; token=\\\\\\"[REDACTED]\\\\\\"\\"}"}',
      ],
      [
        '{"error": "{\\"msg\\":\\"api_key=foo\\\\t\\\\\\"bar; Bearer \\\\\\"sk-2\\\\\\"\\"}"}',
        '{"error": "{\\"msg\\":\\"api_key=[REDACTED]\\\\t\\\\\\"bar; Bearer \\\\\\"[REDACTED]\\\\\\"\\"}"}',
      ],
      [
        '{"error":"token=abc\\\\ndef\\"access_token\\":\\"sk-1\\""}',
        '{"error":"token=[REDACTED]\\\\ndef\\"access_token\\":\\"[REDACTED]\\""}',
      ],
      [
        '{"error":"token=abc\\\\nLỗi kết nối"}',
        '{"error":"token=[REDACTED] kết nối"}',
      ],
      [
        'bad " near Bearer \\u0043:\\\\Users\\\\John Doe\\\\state.json " ok',
        'bad " near Bearer [REDACTED] " ok',
      ],
      [
        'bad " near Bearer C:\\/Users\\/John Doe\\/state.json " ok',
        'bad " near Bearer [REDACTED] " ok',
      ],
      [
        'bad " near Bearer \\u0043:\\\\Users\\\\John Doe\\\\state.json \\n api_key=[\\n  live_secret_val\\n  "',
        'bad " near Bearer [REDACTED] \\n api_key=[REDACTED]"',
      ],
      [
        '{"err":"C:\\\\Users\\\\Alice\\\\key -----BEGIN PRIVATE KEY-----\\nMIIEsecret\\n-----END PRIVATE KEY-----"}',
        '{"err":"[REDACTED]"}',
      ],
      [
        'bad " near C:\\\\Users\\\\Alice\\\\key -----BEGIN PRIVATE KEY-----\\nMIIEsecret\\n-----END PRIVATE KEY----- " ok',
        'bad " near [REDACTED]" ok',
      ],
      [
        'bad " near aisw_\\u002d----BEGIN A-----\\nsecret\\n-----END A----- " ok',
        'bad " near [REDACTED_KEY] " ok',
      ],
    ] as const;

    const escapeAndAuthParityCases = [
      ["token=abc\\\\nsk-proj-1234567890abcdef", "token=[REDACTED]\\\\n[REDACTED]"],
      ["token=abc\\\\n\\\\tBearer my_secret", "token=[REDACTED]\\\\n\\\\tBearer [REDACTED]"],
      ['token=abc\\\\n\\"token\\":\\"secret\\"', 'token=[REDACTED]\\\\n\\"token\\":\\"[REDACTED]\\"'],
      ['basic "dXNlcjpwYXNz"', 'basic "[REDACTED]"'],
      ["token=abc\\\\nmsg=Bearer sk-secret", "token=[REDACTED]\\\\nmsg=Bearer [REDACTED]"],
      ["token=abc\\\\n—Bearer sk-1", "token=[REDACTED]\\\\n—Bearer [REDACTED]"],
      [
        'token=abc\\\\ndef\\"access_token\\":\\"sk-1\\"',
        'token=[REDACTED]\\"access_token\\":\\"[REDACTED]\\"',
      ],
      ["token=`abc\\` safe=ok", "token=`[REDACTED]` safe=ok"],
      ["token=abc\\\\ntoken\\\\t: secret", "token=[REDACTED]\\\\ntoken\\\\t: secret"],
      [
        '\\"token=abc\\\\ntoken\\\\t: secret\\"',
        '\\"token=[REDACTED]\\\\ntoken\\\\t: [REDACTED]\\"',
      ],
      [
        'token=abc\\\\n"token"         : "secret"',
        'token=[REDACTED]\\\\n"token"         : "[REDACTED]"',
      ],
      [
        "token=abc\\\\nBearer         sk-secret",
        "token=[REDACTED]\\\\nBearer         [REDACTED]",
      ],
      [
        "token=abc\\\\nBearer         \nhello",
        "token=[REDACTED]         \nhello",
      ],
      ['\\"api_key\\": \\\\tmy_secret', '\\"api_key\\": \\\\t[REDACTED]'],
      [
        '{"outer":"{\\"err\\":\\"token=\\\\\\\\tmy_secret',
        '{"outer":"{\\"err\\":\\"token=\\\\\\\\t[REDACTED]',
      ],
      ["api_key=prefix\\\\tsecret_suffix", "api_key=[REDACTED]"],
      ['api_key=prefix\\\\t\\"sk-secret\\"', "api_key=[REDACTED]"],
      [
        'api_key=foo\\\\\\\\\\"bar; token=\\"sk-2\\"',
        'api_key=[REDACTED]; token=\\"[REDACTED]\\"',
      ],
      [
        'api_key=foo\\\\\\\\\\"bar; Bearer \\"sk-2\\"',
        'api_key=[REDACTED]; Bearer \\"[REDACTED]\\"',
      ],
      [
        'api_key=foo\\\\\\\\\\"bar}token=\\"sk-2\\"',
        'api_key=[REDACTED]token=\\"[REDACTED]\\"',
      ],
      [
        'api_key=foo\\\\\\\\\\"bar!headers.x-api-key=\\"sk-2\\"',
        'api_key=[REDACTED]headers.x-api-key=\\"[REDACTED]\\"',
      ],
      [
        'api_key=foo\\\\\\\\\\"bar!token=\\"sk-2\\"',
        'api_key=[REDACTED]token=\\"[REDACTED]\\"',
      ],
      ["err\\token=my_secret", "err\\token=[REDACTED]"],
      ["D:\\app\\token=my_secret", "D:\\app\\token=[REDACTED]"],
      ["err\\\\\\token=my_secret", "err\\\\\\token=[REDACTED]"],
      ["aisw_[REDACTED]", "aisw_[REDACTED]"],
      ["aisw_[REDACTED]secret", "aisw_[REDACTED]"],
      ['aisw_[REDACTED]token="sk-2"', 'aisw_[REDACTED]token="[REDACTED]"'],
      [
        'aisw_[REDACTED]headers.x-api-key="sk-2"',
        'aisw_[REDACTED]headers.x-api-key="[REDACTED]"',
      ],
      [
        "api_key=[REDACTED]sk-1234567890abcdef",
        "api_key=[REDACTED][REDACTED]",
      ],
      [
        'api_key=[REDACTED]{token="sk-1"}',
        'api_key=[REDACTED]{token="[REDACTED]"}',
      ],
      [
        'bad " near \\n api_key=[", live_secret_val", "other_secret"]',
        'bad " near \\n api_key=[REDACTED]',
      ],
      ['bad " near \\n Bearer " my_secret"', 'bad " near \\n Bearer "[REDACTED]"'],
      [
        'bad " near x_token=1 \\n api_key=[", live_secret_val", "other_secret"]',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n Bearer " my_secret"',
        'bad " near x_token=[REDACTED] \\n Bearer "[REDACTED]"',
      ],
      [
        'bad " near \\n Authorization: DPoP " my_secret"',
        'bad " near \\n Authorization: [REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n token="/secret_val"',
        'bad " near x_token=[REDACTED] \\n token="[REDACTED]"',
      ],
      [
        'bad " near \\" x_token=1 \\n api_key=[", live_secret_val", "other_secret"]',
        'bad " near \\" x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\\\n Bearer\\\\t" my_secret"',
        'bad " near x_token=[REDACTED] \\\\n Bearer\\\\t"[REDACTED]"',
      ],
      [
        'Upstream error "token\\u003dmy_secret_123 " ok',
        'Upstream error "token=[REDACTED] " ok',
      ],
      [
        'Upstream error "missing [ token\\u003dmy_secret_123 " ok',
        'Upstream error "missing [ token=[REDACTED] " ok',
      ],
      [
        'bad " near x_token=1 \\n Bearer \\\\" my_secret"',
        'bad " near x_token=[REDACTED] \\n Bearer \\\\"[REDACTED]"',
      ],
      [
        'bad " near x_token=1 \\n token=\\\\" my_secret"',
        'bad " near x_token=[REDACTED] \\n token=\\\\"[REDACTED]"',
      ],
      [
        'Upstream error "token\\u003dmy_secret_123 token=\\\\\\\\n\\\\\\\\t" ok',
        'Upstream error "token=[REDACTED] token=[REDACTED]" ok',
      ],
      [
        'Upstream error "token\\u003dmy_secret_123 Bearer \\\\n\\\\t" ok',
        'Upstream error "token=[REDACTED] Bearer \\\\n\\\\t" ok',
      ],
      [
        'Upstream error "token\\u003dmy_secret_123 path=C:\\\\\\\\dir\\\\\\\\" ok',
        'Upstream error "token=[REDACTED] path=C:\\\\\\\\dir\\\\\\\\" ok',
      ],
      [
        'bad " near x_token=1 \\n Bearer\\\\t" my_secret"',
        'bad " near x_token=[REDACTED] \\n Bearer\\\\t"[REDACTED]"',
      ],
      [
        'bad " near x_token=1 \\n api_key=[\\n  ", live_secret_val"\\n]',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near \\" x_token=1 \\n api_key=[\\n  ", live_secret_val"\\n]',
        'bad " near \\" x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n api_key=[\\"a]b\\"\\n  ", live_secret_val"\\n]',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n api_key=[\\n  \\"hello\\n  ", live_secret_val"\\n]',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n api_key=[\\n  "hello\\n  ", "live_secret_val"\\n]',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        '{"error": "bad \\" near x_token=1 \\n a\\\\\\"b \\n api_key=[\\n  \\\\\\"a]b\\\\\\"\\n  \\", live_secret_val\\"\\n]"}',
        '{"error": "bad \\" near x_token=[REDACTED] \\n a\\\\\\"b \\n api_key=[REDACTED]"}',
      ],
      [
        'bad " near x_token=1 \\n "hello \\n api_key=[\\n  \\"hello\\n  ", live_secret_val"\\n]',
        'bad " near x_token=[REDACTED] \\n "hello \\n api_key=[REDACTED]',
      ],
      [
        "bad \" near x_token=1 \\n api_key=['a]b'\\n  \", live_secret_val\"\\n]",
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n foo=\\"a\\" api_key=[\\"b]c\\"\\n  ", live_secret_val"\\n]',
        'bad " near x_token=[REDACTED] \\n foo=\\"a\\" api_key=[REDACTED]',
      ],
      [
        'bad " near x_token=1 \\n Bearer\\\\\\t" my_secret"',
        'bad " near x_token=[REDACTED] \\n Bearer\\\\\\t"[REDACTED]"',
      ],
      [
        'bad " near x_token=1 \\n token=\\\\\\t" my_secret"',
        'bad " near x_token=[REDACTED] \\n token=\\\\\\t"[REDACTED]"',
      ],
      [
        'bad " near x_token=1 \\n Authorization: Bearer\\\\\\t" my_secret"',
        'bad " near x_token=[REDACTED] \\n Authorization: [REDACTED]',
      ],
      [
        'Upstream error "Set-Cookie:\\r\\n  session=super_secret; HttpOnly " ok',
        'Upstream error "Set-Cookie:\\r\\n  [REDACTED] " ok',
      ],
      [
        'bad " near x_token=1 \\n api_key=[\\n  live_secret_val\\n  " msg="ok"',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]" msg="ok"',
      ],
      [
        'bad " near x_token=1 \\n api_key=[\\n  live_secret_val\\n  "',
        'bad " near x_token=[REDACTED] \\n api_key=[REDACTED]"',
      ],
      [
        'bad " near x_token=1 \\n api_key=\'secret1\\nsecret2\' " msg="ok"',
        'bad " near x_token=[REDACTED] \\n api_key=\'[REDACTED]\' " msg="ok"',
      ],
      [
        'bad " near token\\u003dhidden_secret \\n api_key=[\\n  live_secret_val\\n  " msg="ok"',
        'bad " near token=[REDACTED] \\n api_key=[REDACTED]" msg="ok"',
      ],
      [
        'bad " near token\\u003dhidden_secret \\n api_key=[\\n  live_secret_val\\n  "',
        'bad " near token=[REDACTED] \\n api_key=[REDACTED]"',
      ],
      [
        'bad " near token\\u003dhidden_secret \\n api_key=\'secret1\\nsecret2\' " msg="ok"',
        'bad " near token=[REDACTED] \\n api_key=\'[REDACTED]\' " msg="ok"',
      ],
      [
        'bad " near api_key=sec1\\u0020sec2 " ok',
        'bad " near api_key=[REDACTED] " ok',
      ],
      [
        'bad " near api_key=\\u0022my secret\\u0022 " ok',
        'bad " near api_key=\\"[REDACTED]\\" " ok',
      ],
      [
        'bad " near Authorization: Bearer \\u0022my secret\\u0022 " ok',
        'bad " near Authorization: [REDACTED] " ok',
      ],
      [
        'bad " near api_key=\\u0027my secret\\u0027 " ok',
        'bad " near api_key=\'[REDACTED]\' " ok',
      ],
      [
        'bad " near \\n Authorization: Bearer\\f\\"my secret\\" " ok',
        'bad " near \\n Authorization: [REDACTED] " ok',
      ],
      [
        'bad " near \\n Authorization:\\f\\"my secret\\" " ok',
        'bad " near \\n Authorization:[REDACTED]\\"[REDACTED]\\" " ok',
      ],
      [
        'bad " near \\n Bearer\\f\\"my secret\\" " ok',
        'bad " near \\n Bearer\\f\\"[REDACTED]\\" " ok',
      ],
      [
        'bad " near token=\\u005b\\n  live_secret_val\\n\\u005d " ok',
        'bad " near token=[REDACTED] " ok',
      ],
      [
        'bad " near token=\\u002d----BEGIN PRIVATE KEY-----\\nMIIEsecret\\n-----END PRIVATE KEY----- " ok',
        'bad " near token=[REDACTED_PEM] " ok',
      ],
      [
        'bad " near x_token=1 https:\\/\\/user:secret@proxy.local\\/v1 " ok',
        'bad " near x_token=[REDACTED] https://user:[REDACTED]@proxy.local/v1 " ok',
      ],
      [
        'bad " near api_key=\\u0022my secret\\u0022 \\n token=[\\n  very_long_live_secret_val\\n  " msg="ok"',
        'bad " near api_key=\\"[REDACTED]\\" \\n token=[REDACTED]" msg="ok"',
      ],
      [
        'bad " near token=\\u002d----BEGIN PRIVATE KEY-----\\nMIIEsecret\\n-----END PRIVATE KEY----- \\n api_key=\'secret1\\nsecret2\' " ok',
        'bad " near token=[REDACTED_PEM] \\n api_key=\'[REDACTED]\' " ok',
      ],
      [
        'bad " near token=\\u005b\\n  secretA\\n\\u005d api_key=[\\n  secretB\\n  " msg="ok"',
        'bad " near token=[REDACTED] api_key=[REDACTED]" msg="ok"',
      ],
      [
        'bad " near {\\"a\\":\\"token\\\\u003dmy_secret\\"} api_key=[\\n  live_secret_val\\n  " msg="ok"',
        'bad " near {\\"a\\":\\"token=[REDACTED]\\"} api_key=[REDACTED]" msg="ok"',
      ],
      [
        'bad " near token=\\u002d----BEGIN A-----\\nsecret\\n-----END A-----more " ok',
        'bad " near token=[REDACTED] " ok',
      ],
      [
        'bad " near https://user:\\u002d----BEGIN A-----\\nsecret\\n-----END A-----@host/v1 " ok',
        'bad " near https://user:[REDACTED]@host/v1 " ok',
      ],
      [
        'bad " near Bearer \\u002d----BEGIN A-----\\nsecret\\n-----END A-----more " ok',
        'bad " near Bearer [REDACTED] " ok',
      ],
      [
        'bad " near token=\\u005bREDACTED " ok',
        'bad " near token=[REDACTED]" ok',
      ],
      [
        'bad " near \\uD83D\\uDE00 é token\\u003dhidden \\n api_key=[\\n  live_secret_val\\n  " msg="ok"',
        'bad " near 😀 é token=[REDACTED] \\n api_key=[REDACTED]" msg="ok"',
      ],
      [
        'bad " near \\n Authorization: Bearer\\u000b\\"my secret\\" " ok',
        'bad " near \\n Authorization: [REDACTED] " ok',
      ],
      [
        'bad " near \\n Bearer\\u000b\\"my secret\\" " ok',
        'bad " near \\n Bearer\\u000b\\"[REDACTED]\\" " ok',
      ],
      [
        'bad " near token=x\\u0020api_key=\\u0022my secret\\u0022 " ok',
        'bad " near token=[REDACTED] " ok',
      ],
      [
        "C:\\Users\\Alice\\app api_key: sk_live_secret",
        "[REDACTED]: [REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\app Set-Cookie: session=sid_secret; HttpOnly",
        "[REDACTED]: [REDACTED]",
      ],
      [
        'C:\\Users\\Alice\\app token="my secret"',
        '[REDACTED]"[REDACTED]"',
      ],
      [
        "C:\\Users\\Alice\\file.json\\napi_key: secret_val",
        "[REDACTED]: [REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\app Authorization: CustomScheme tok_secret",
        "[REDACTED]: [REDACTED]",
      ],
      [
        "token=C:\\Users\\John Doe\\AppData\\Local\\state.json",
        "token=[REDACTED]",
      ],
      [
        "Bearer C:\\Users\\John Doe\\state.json",
        "Bearer [REDACTED]",
      ],
      [
        'bad " near "C:\\/Users\\/John Doe\\/state.json api_key=", "sk-2"',
        'bad " near "[REDACTED] api_key="[REDACTED]"sk-2"',
      ],
      [
        'bad " near "\\u0043:\\\\Users\\\\John Doe\\\\app api_key=", "sk-2"',
        'bad " near "[REDACTED]"[REDACTED]"sk-2"',
      ],
      [
        'SyntaxError: unexpected " before {"error": "\\u0043:\\\\Users\\\\Alice\\\\state.json"}',
        'SyntaxError: unexpected " before {"error": "[REDACTED]"}',
      ],
      [
        'bad " near "token\\u003dSECRET_123 Bearer ".foo',
        'bad " near "token=[REDACTED] Bearer "[REDACTED]',
      ],
      [
        'bad " near "token\\u003dSECRET_123 api_key=", "sk-2"',
        'bad " near "token=[REDACTED] api_key="[REDACTED]"sk-2"',
      ],
      [
        'bad " near "\\u002d----BEGIN PRIVATE KEY-----\\nMIIE_SECRET\\n-----END PRIVATE KEY----- api_key=[1".", "2"]',
        'bad " near "[REDACTED_PEM] api_key=[REDACTED]',
      ],
      [
        'bad " near "https:\\/\\/user:my_secret@host\\/v1 api_key=", "sk-2"',
        'bad " near "https://user:[REDACTED]@host/v1 api_key="[REDACTED]"sk-2"',
      ],
      [
        'bad " near "token\\u003dSECRET_api_key=[1".", "2"]',
        'bad " near "token=[REDACTED]"[REDACTED]',
      ],
      [
        'SyntaxError: unexpected " before {"error": "token\\u003dSECRET_123"}',
        'SyntaxError: unexpected " before {"error": "token=[REDACTED]"}',
      ],
      [
        'SyntaxError: unexpected " near "token\\u003dSECRET_123"',
        'SyntaxError: unexpected " near "token=[REDACTED]"',
      ],
      [
        'unexpected " before {"error": "\\u002d----BEGIN PRIVATE KEY-----\\nMIIE_SECRET\\n-----END PRIVATE KEY-----"}',
        'unexpected " before {"error": "[REDACTED_PEM]"}',
      ],
      [
        '{"x\\u002dapi\\u002dkey": "SECRET"}',
        '{"x\\u002dapi\\u002dkey": "[REDACTED]"}',
      ],
      [
        '{"x\\u002dapi\\u002dkey": secret_unquoted}',
        '{"x\\u002dapi\\u002dkey": [REDACTED]}',
      ],
      [
        '{"x\\u002dapi\\u002dkey": 123456}',
        '{"x\\u002dapi\\u002dkey": [REDACTED]}',
      ],
      [
        '{"x\\u002dauthorization": CustomScheme tok_secret}',
        '{"x\\u002dauthorization": [REDACTED]}',
      ],
      [
        '{"set\\u002dcookie": "sid=SECRET"}',
        '{"set\\u002dcookie": "[REDACTED]"}',
      ],
      [
        '{"to\\u006ben": "SECRET"}',
        '{"to\\u006ben": "[REDACTED]"}',
      ],
      [
        '{"public\\u005fkey": "ssh-ed25519 AAAA"}',
        '{"public\\u005fkey": "ssh-ed25519 AAAA"}',
      ],
      [
        'bad " near api_key="sk-1"access_token":"sk-2" "token\\u003dSECRET"',
        'bad " near api_key="[REDACTED]"access_token":"[REDACTED]" "token=[REDACTED]"',
      ],
      [
        'bad " near api_key="sk-1"access_token":"sk-2" api_key=[1" "2]',
        'bad " near api_key="[REDACTED]"access_token":"[REDACTED]" api_key=[REDACTED]',
      ],
      [
        'api_key={"k":1}\\"tail\\"',
        'api_key=[REDACTED]\\"tail\\"',
      ],
      [
        'api_key=[REDACTED]\\"tail\\"',
        'api_key=[REDACTED]\\"tail\\"',
      ],
      [
        'api_key={"k":1}\\\\\\\\\\"my_secret\\\\\\"',
        "api_key=[REDACTED]",
      ],
      [
        'api_key=[REDACTED]\\\\\\\\\\"my_secret\\\\\\"',
        "api_key=[REDACTED]",
      ],
      [
        '\\"api_key=[REDACTED]\\"',
        '\\"api_key=[REDACTED]\\"',
      ],
      [
        '{"token\\u003dSECRET_123": "ok"}',
        '{"token=[REDACTED]": "ok"}',
      ],
      [
        '{"\\u002d----BEGIN PRIVATE KEY-----\\nMIIE_SECRET\\n-----END PRIVATE KEY-----": "ok"}',
        '{"[REDACTED_PEM]": "ok"}',
      ],
      [
        '"https:\\/\\/user:my_secret@host\\/v1": 500',
        '"https://user:[REDACTED]@host/v1": 500',
      ],
      [
        'Failed "https:\\/\\/user:my_secret@host\\/v1": 500',
        'Failed "https://user:[REDACTED]@host/v1": 500',
      ],
      [
        '{"a":1,"foo\\u002dbar": "api_key=SECRET"}',
        '{"a":1,"foo\\u002dbar": "api_key=[REDACTED]"}',
      ],
      [
        '{"\\"foo": "api_key=SECRET"}',
        '{"\\"foo": "api_key=[REDACTED]"}',
      ],
      [
        '{"C:\\/Users\\/Alice\\/state.json": "ok"}',
        '{"[REDACTED]": "ok"}',
      ],
      [
        '{"C:\\/Users\\/token\\/state.json": "ok"}',
        '{"[REDACTED]": "ok"}',
      ],
      [
        '{"headers.x\\u002dapi\\u002dkey": "SECRET"}',
        '{"headers.x\\u002dapi\\u002dkey": "[REDACTED]"}',
      ],
      [
        '{"oauth.access\\u005ftoken": "SECRET"}',
        '{"oauth.access\\u005ftoken": "[REDACTED]"}',
      ],
      [
        '{"headers\\u002fauthorization": "CustomScheme SECRET"}',
        '{"headers\\u002fauthorization": "[REDACTED]"}',
      ],
      [
        '{"token\\u003av1": "SECRET"}',
        '{"token\\u003av1": "[REDACTED]"}',
      ],
      [
        '{"auth.token\\u003av1": "SECRET"}',
        '{"auth.token\\u003av1": "[REDACTED]"}',
      ],
      [
        '{"err":"x\\u002dapi\\u002dkey"\\t: "secret"',
        '{"err":"x\\u002dapi\\u002dkey"\\t: "[REDACTED]"',
      ],
      [
        'bad " near "token\\u003dSECRET\\token=[1".", "2"]',
        'bad " near "token=[REDACTED]\\token=[REDACTED]"[REDACTED]',
      ],
      [
        'bad " near "token\\u003dSECRET\\refresh_token=[1".", "2"]',
        'bad " near "token=[REDACTED]\\refresh_token=[REDACTED]"[REDACTED]',
      ],
      [
        'bad " near "token\\u003dSECRET_1 \\u0041_api_key=[1".", "2"]',
        'bad " near "token=[REDACTED] A_api_key=[REDACTED]"[REDACTED]',
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1", "my_secret_value"]',
        'bad " near "x-api-key=[REDACTED]"[REDACTED]',
      ],
      [
        '{"x\\u002dapi\\u002dkey=[1", "my_secret_value"]}',
        '{"x-api-key=[REDACTED]"[REDACTED]}',
      ],
      [
        'bad " near "api_key\\u003d[1", "my_secret_value"]',
        'bad " near "api_key=[REDACTED]"[REDACTED]',
      ],
      [
        'bad " near "\\u0074oken=[1", "my_secret_value"]',
        'bad " near "token=[REDACTED]"[REDACTED]',
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1", "my_secret_value"',
        'bad " near "x-api-key=[REDACTED]"[REDACTED]',
      ],
      [
        'bad " near "Authorization\\u003a DPoP "my_secret_value"',
        'bad " near "Authorization: [REDACTED] "[REDACTED]"',
      ],
      [
        'bad " near "Authorization\\u003a DPoP " my_secret_value"',
        'bad " near "Authorization: [REDACTED] "[REDACTED]"',
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey="my_secret_value"',
        'bad " near "x-api-key="[REDACTED]"',
      ],
      [
        'bad " near "api_key\\u003d", live_secret_value"',
        'bad " near "api_key="[REDACTED]"',
      ],
      [
        'bad " near "Bearer\\u0020"my_secret_value"',
        'bad " near "Bearer "[REDACTED]"',
      ],
      [
        '{"x\\u002dapi\\u002dkey=[1": "ok"}',
        '{"x-api-key=[REDACTED]": "ok"}',
      ],
      [
        'bad " near "token\\u003d123" normal_text',
        'bad " near "token=[REDACTED]" normal_text',
      ],
    ] as const;

    for (const [input, expected] of [
      ...uriParityCases,
      ...multilineAndContainerCases,
      ...jsonIsolationAndPathCases,
      ...escapeAndAuthParityCases,
    ]) {
      const out = redactSensitiveUiText(input);
      expect(out).toBe(expected);
      expect(redactSensitiveUiText(out)).toBe(out);
    }

    for (const safeInput of [
      '{"foo\\u002dbar": "ok"}',
      '{"a":1,"foo\\u002dbar": "ok"}',
    ]) {
      expect(redactSensitiveUiText(safeInput)).toBe(safeInput);
    }

    const multilineUnclosedStart = performance.now();
    const multilineUnclosedStress = "api_key=[\n".repeat(10_000);
    expect(redactSensitiveUiText(multilineUnclosedStress)).toBe(
      "api_key=[REDACTED]\n".repeat(10_000),
    );
    expect(performance.now() - multilineUnclosedStart).toBeLessThan(STRESS_BUDGET_MS);

    const multilineQuoteStart = performance.now();
    const multilineQuoteStress = 'api_key=["a\n'.repeat(10_000);
    expect(redactSensitiveUiText(multilineQuoteStress)).toBe(
      "api_key=[REDACTED]\n".repeat(10_000),
    );
    expect(performance.now() - multilineQuoteStart).toBeLessThan(STRESS_BUDGET_MS);

    const nsChainStart = performance.now();
    const nsChain = `{"error":"{\\"msg\\":\\"token=abc\\\\n${"a.".repeat(10_000)}Bearer sk-tail\\"}"}`;
    const nsChainOut = redactSensitiveUiText(nsChain);
    expect(nsChainOut).not.toContain("sk-tail");
    expect(nsChainOut).toContain("Bearer [REDACTED]");
    expect(redactSensitiveUiText(nsChainOut)).toBe(nsChainOut);
    expect(performance.now() - nsChainStart).toBeLessThan(STRESS_BUDGET_MS);

    const evenTabStressA = `token=a${"\\\\t".repeat(15_000)}x`;
    const evenTabStartA = performance.now();
    expect(redactSensitiveUiText(evenTabStressA)).toBe("token=[REDACTED]");
    expect(performance.now() - evenTabStartA).toBeLessThan(STRESS_BUDGET_MS);
    const evenTabStressB = `token=${"1\\\\t".repeat(15_000)}`;
    const evenTabStartB = performance.now();
    expect(redactSensitiveUiText(evenTabStressB)).toBe("token=[REDACTED]");
    expect(performance.now() - evenTabStartB).toBeLessThan(STRESS_BUDGET_MS);

    const skDotStress = `sk-${".".repeat(20_000)}`;
    const skDotStart = performance.now();
    expect(redactSensitiveUiText(skDotStress)).toBe(skDotStress);
    expect(performance.now() - skDotStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(redactSensitiveUiText("sk-12345678901.")).toBe("sk-12345678901.");
    expect(redactSensitiveUiText("ya29.1234567.")).toBe("ya29.1234567.");
    expect(redactSensitiveUiText("sk-proj-1234567890ab.")).toBe(
      "[REDACTED].",
    );
    expect(redactSensitiveUiText("sk-1234567890_token=secret")).toBe(
      "sk-1234567890_token=[REDACTED]",
    );
    expect(
      redactSensitiveUiText('{"error":"line1\\nCookie: sid=abc\\nSafe info'),
    ).toBe('{"error":"line1\\nCookie: [REDACTED]\\nSafe info');

    const containerStress = `token=[${"\\".repeat(50_000)}]`;
    const containerStressStart = performance.now();
    expect(redactSensitiveUiText(containerStress)).toBe("token=[REDACTED]");
    expect(performance.now() - containerStressStart).toBeLessThan(STRESS_BUDGET_MS);
    const containerQuoteStress = `token=[${"\\".repeat(50_000)}"]`;
    const containerQuoteStart = performance.now();
    expect(redactSensitiveUiText(containerQuoteStress)).toBe("token=[REDACTED]");
    expect(performance.now() - containerQuoteStart).toBeLessThan(STRESS_BUDGET_MS);
    const budgetCutoffStress = `${"api_key=[\n\n".repeat(4)}api_key=["\\"${"a".repeat(20_000)}`;
    const budgetCutoffStart = performance.now();
    const budgetCutoffOut = redactSensitiveUiText(budgetCutoffStress);
    expect(budgetCutoffOut).toBe(
      `${"api_key=[REDACTED]\n\n".repeat(4)}api_key=[REDACTED]`,
    );
    expect(redactSensitiveUiText(budgetCutoffOut)).toBe(budgetCutoffOut);
    expect(performance.now() - budgetCutoffStart).toBeLessThan(STRESS_BUDGET_MS);

    const repeatedContainerStress = `token="${'["a"] '.repeat(40_000)}"a"]`;
    const repeatedContainerStart = performance.now();
    const repeatedContainerOut = redactSensitiveUiText(repeatedContainerStress);
    expect(repeatedContainerOut).toBe('token="[REDACTED]"a"]');
    expect(redactSensitiveUiText(repeatedContainerOut)).toBe(
      repeatedContainerOut,
    );
    expect(performance.now() - repeatedContainerStart).toBeLessThan(STRESS_BUDGET_MS);

    const tailWsInput = `bad " near api_key=["" "a"${" ".repeat(20_000)}"b" "c"]`;
    const tailWsStart = performance.now();
    const tailWsOut = redactSensitiveUiText(tailWsInput);
    expect(tailWsOut).toBe(
      `bad " near api_key=[REDACTED]"" "a"${" ".repeat(20_000)}"b" "c"]`,
    );
    expect(redactSensitiveUiText(tailWsOut)).toBe(tailWsOut);
    expect(performance.now() - tailWsStart).toBeLessThan(STRESS_BUDGET_MS);

    const longAuthWs = `bad " near x_token=1 \\n Authorization:${" ".repeat(260)}DPoP " my_secret"`;
    const longAuthOut = redactSensitiveUiText(longAuthWs);
    expect(longAuthOut).toBe(
      `bad " near x_token=[REDACTED] \\n Authorization:${" ".repeat(260)}[REDACTED]`,
    );
    expect(longAuthOut).not.toContain("my_secret");
    expect(redactSensitiveUiText(longAuthOut)).toBe(longAuthOut);

    const repeatedDangling =
      'bad " near x_token=1 \\n Bearer " my_secret" '.repeat(2_000);
    const danglingStart = performance.now();
    const repeatedDanglingOut = redactSensitiveUiText(repeatedDangling);
    expect(repeatedDanglingOut).not.toContain("my_secret");
    expect(redactSensitiveUiText(repeatedDanglingOut)).toBe(
      repeatedDanglingOut,
    );
    expect(performance.now() - danglingStart).toBeLessThan(STRESS_BUDGET_MS);

    const assertNonStrictStress = (
      unit: string,
      expectedUnit: string,
      repeats: number,
    ) => {
      const input = `${unit.repeat(repeats)}ok`;
      const expected = `${expectedUnit.repeat(repeats)}ok`;
      const started = performance.now();
      const out = redactSensitiveUiText(input);
      expect(out).toBe(expected);
      expect(redactSensitiveUiText(out)).toBe(out);
      expect(performance.now() - started).toBeLessThan(STRESS_BUDGET_MS);
    };
    assertNonStrictStress(
      "bad \", near token\\u003d1 api_key=[ \"\na\"\n",
      "bad \", near token=[REDACTED] api_key=[REDACTED]\"\na\"\n",
      2_000,
    );
    assertNonStrictStress(
      "bad \" near x_token=1 \\n api_key=[\\n  \\\"hello\\n  \", live_secret_val\"\\n] ",
      "bad \" near x_token=[REDACTED] \\n api_key=[REDACTED] ",
      1_000,
    );
    assertNonStrictStress(
      "bad \", near token=1\\u0020api_key=[ \"\na\"\n",
      "bad \", near token=[REDACTED]\"\na\"\n",
      2_000,
    );

    const decodedRegressionCases: ReadonlyArray<
      readonly [input: string, expected: string, forbidden: readonly string[]]
    > = [
      [
        'bad " near "x\\u002dapi\\u002dkey="my_secret_value" api_key=[1", "LIVE_SECRET"]',
        'bad " near "x-api-key="[REDACTED]" api_key=[REDACTED]',
        ["my_secret_value", "LIVE_SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=" my_secret" api_key=[1", "LIVE_SECRET"]',
        'bad " near "x-api-key="[REDACTED]" api_key=[REDACTED]',
        ["my_secret", "LIVE_SECRET"],
      ],
      [
        'bad " near "token\\u003dSECRET_api_key=[1".", "2"] api_key=[1", "LIVE_SECRET"]',
        'bad " near "token=[REDACTED]"[REDACTED] api_key=[REDACTED]',
        ["SECRET", "LIVE_SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1", "2"] api_key=[1", "LIVE_SECRET"]',
        'bad " near "x-api-key=[REDACTED]"[REDACTED] api_key=[REDACTED]',
        ["LIVE_SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1",\n"2"] api_key=[1", "LIVE_SECRET"]',
        'bad " near "x-api-key=[REDACTED]"[REDACTED] api_key=[REDACTED]',
        ["LIVE_SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[\\n  live_secret_val\\n  ", "other_secret"]',
        'bad " near "x-api-key=[REDACTED]"[REDACTED]',
        ["live_secret_val", "other_secret"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[\\n  token=INNER_SECRET\\n  live_secret_val\\n  ", "other_secret"]',
        'bad " near "x-api-key=[REDACTED]"[REDACTED]',
        ["INNER_SECRET", "live_secret_val", "other_secret"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[\\n} safe=1"',
        'bad " near "x-api-key=[REDACTED]\\n} safe=1"',
        [],
      ],
      [
        'bad \\" near "x\\u002dapi\\u002dkey"\\\\t: "SECRET"',
        'bad \\" near "x\\u002dapi\\u002dkey"\\\\t: "[REDACTED]"',
        ["SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1", "2"]secret_tail',
        'bad " near "x-api-key=[REDACTED]"[REDACTED]',
        ["secret_tail"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1", "2"]["sk-secret"]',
        'bad " near "x-api-key=[REDACTED]"[REDACTED]',
        ["sk-secret"],
      ],
      [
        'msg=\'bad " near "x\\u002dapi\\u002dkey="my_secret\', safe=\'ok\'',
        'msg=\'bad " near "x-api-key="[REDACTED]\', safe=\'ok\'',
        ["my_secret"],
      ],
      [
        'msg=\'bad " near "x\\u002dapi\\u002dkey=[1", "my_secret\', safe=\'ok\'',
        'msg=\'bad " near "x-api-key=[REDACTED]"[REDACTED]\', safe=\'ok\'',
        ["my_secret"],
      ],
      [
        'bad " near "token\\u003d"\\n" safe=1',
        'bad " near "token\\u003d"\\n" safe=1',
        [],
      ],
      [
        'token=abc\\\\n\\"\n\\"next=1',
        'token=[REDACTED]\\"\n\\"next=1',
        ["abc"],
      ],
      [
        'token=abc\\\\n\\"\\n\\"next=1',
        'token=[REDACTED]\\"\\n\\"next=1',
        ["abc"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"]"',
        'err="x-api-key=[REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"]" api_key=[1", "OTHER_SECRET"]',
        'err="x-api-key=[REDACTED]" api_key=[REDACTED]',
        ["LIVE_SECRET", "OTHER_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey={"a": "LIVE_SECRET"}"',
        'err="x-api-key=[REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1, "LIVE_SECRET"]"',
        'err="x-api-key=[REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"]secret_tail',
        'err="x-api-key=[REDACTED]',
        ["LIVE_SECRET", "secret_tail"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"',
        'err="x-api-key=[REDACTED]',
        ["LIVE_SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"] api_key=[1", "OTHER_SECRET"]',
        'bad " near "x-api-key=[REDACTED] api_key=[REDACTED]',
        ["LIVE_SECRET", "OTHER_SECRET"],
      ],
      [
        'err="Authorization\\u003a Bearer [1", "LIVE_SECRET"]"',
        'err="Authorization: [REDACTED]"[REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="Authorization\\u003a Bearer ["1", "LIVE_SECRET"]"',
        'err="Authorization: [REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="Authorization\\u003a Bearer [\\n  live_inner\\n  ", "LIVE_SECRET"]"',
        'err="Authorization: [REDACTED]"[REDACTED]"',
        ["live_inner", "LIVE_SECRET"],
      ],
      [
        'bad " near "token\\u003d\\"[\\"", "ok"',
        'bad " near "token=\\"[REDACTED]\\"", "ok"',
        [],
      ],
      [
        'Bearer "\\nmy_token="LIVE""',
        'Bearer "\\nmy_token="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'Bearer "\\tmy_token="LIVE""',
        'Bearer "\\tmy_token="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'Bearer "\\rmy_token="LIVE""',
        'Bearer "\\rmy_token="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'Bearer "\\nmy_token.api_key="LIVE""',
        'Bearer "\\nmy_token.api_key="[REDACTED]""',
        ["LIVE"],
      ],
      [
        '["x\\u002dapi\\u002dkey=[inner_secret", "safe_second_element"]',
        '["x-api-key=[REDACTED]", "safe_second_element"]',
        ["inner_secret"],
      ],
      [
        '{"a": "x\\u002dapi\\u002dkey={inner_secret", "public": "ok"}',
        '{"a": "x-api-key=[REDACTED]", "public": "ok"}',
        ["inner_secret"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1", safe="ok"',
        'err="x-api-key=[REDACTED]", safe="ok"',
        [],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1" status=200 msg=done]',
        'err="x-api-key=[REDACTED]" status=200 msg=done]',
        [],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=[1" status=ok]',
        'bad " near "x-api-key=[REDACTED]" status=ok]',
        [],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1"\n  , "LIVE_SECRET"\n]',
        'err="x-api-key=[REDACTED]"[REDACTED]',
        ["LIVE_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1", "LIVE_SECRET"]" api_key=[1", "OTHER_SECRET"]',
        'err="x-api-key=[REDACTED]"[REDACTED]" api_key=[REDACTED]',
        ["LIVE_SECRET", "OTHER_SECRET"],
      ],
      [
        'bad " near "x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"]" api_key=[1", "OTHER_SECRET"]',
        'bad " near "x-api-key=[REDACTED]" api_key=[REDACTED]',
        ["LIVE_SECRET", "OTHER_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=["1", "LIVE_SECRET"]"token="OTHER_SECRET"',
        'err="x-api-key=[REDACTED]"token="[REDACTED]"',
        ["LIVE_SECRET", "OTHER_SECRET"],
      ],
      [
        '[\n  "x\\u002dapi\\u002dkey=[1",\n  "public_metadata"\n]',
        '[\n  "x-api-key=[REDACTED]",\n  "public_metadata"\n]',
        [],
      ],
      [
        '[\n  "first",\n  "x\\u002dapi\\u002dkey=[1",\n  "public_metadata"\n]',
        '[\n  "first",\n  "x-api-key=[REDACTED]",\n  "public_metadata"\n]',
        [],
      ],
      [
        '{\n  "err":\n  "x\\u002dapi\\u002dkey={1",\n  "public": "ok"\n}',
        '{\n  "err":\n  "x-api-key=[REDACTED]",\n  "public": "ok"\n}',
        [],
      ],
      [
        'Bearer "foo \\nmy_token="LIVE""',
        'Bearer "[REDACTED] \\nmy_token="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'Bearer "foo \\tmy_token="LIVE""',
        'Bearer "[REDACTED] \\tmy_token="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'Bearer "foo \\rmy_token="LIVE""',
        'Bearer "[REDACTED] \\rmy_token="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'api_key="foo\\nmy_token.api_key="LIVE""',
        'api_key="[REDACTED]\\nmy_token.api_key="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'api_key="foo\\tmy_token.api_key="LIVE""',
        'api_key="[REDACTED]\\tmy_token.api_key="[REDACTED]""',
        ["LIVE"],
      ],
      [
        'err="token\\u003dSECRET_1"hello"',
        'err="token=[REDACTED]"hello"',
        ["SECRET_1"],
      ],
      [
        'err="Authorization\\u003a Bearer\\u0020SECRET_1"foo"',
        'err="Authorization: [REDACTED]"foo"',
        ["SECRET_1"],
      ],
      [
        'bad " near "token\\u003dSECRET_1"hello"',
        'bad " near "token=[REDACTED]"hello"',
        ["SECRET_1"],
      ],
      [
        'err="safe\\u002dkey=ok"hello"',
        'err="safe\\u002dkey=ok"hello"',
        [],
      ],
      [
        '{"error": "x\\u002dapi\\u002dkey=\\"my_real_secret; token=\\""my_secret_value"}',
        '{"error": "x-api-key=\\"[REDACTED]; token=\\""[REDACTED]"}',
        ["my_real_secret", "my_secret_value"],
      ],
      [
        '{"error": "x\\u002dapi\\u002dkey=\\"token=\\""my_secret_value"}',
        '{"error": "x\\u002dapi\\u002dkey=\\"token=\\""[REDACTED]"}',
        ["my_secret_value"],
      ],
      [
        '{"error": "Authorization\\u003a Bearer \\"my_real_secret; token=\\""my_secret_value"}',
        '{"error": "Authorization: [REDACTED]; token=\\""[REDACTED]"}',
        ["my_real_secret", "my_secret_value"],
      ],
      [
        '{"error": "Authorization: Bearer \\"my_real_secret; token=\\""my_secret_value"}',
        '{"error": "Authorization: [REDACTED]; token=\\""[REDACTED]"}',
        ["my_real_secret", "my_secret_value"],
      ],
      [
        '{"cookie": Bearer my_secret_value}',
        '{"cookie": [REDACTED]}',
        ["my_secret_value"],
      ],
      [
        '{"set-cookie": Basic dXNlcjpwYXNz}',
        '{"set-cookie": [REDACTED]}',
        ["dXNlcjpwYXNz"],
      ],
      [
        '{"cookie": CustomAuth public_tail}',
        '{"cookie": [REDACTED] public_tail}',
        ["CustomAuth"],
      ],
      [
        'err="-----BEGIN PRIVATE KEY-----\\nMIIE_secret_body\\n-----END PRIVATE KEY-----\\ntoken\\u003dSECRET_1"hello"',
        'err="[REDACTED_PEM]\\ntoken=[REDACTED]"hello"',
        ["MIIE_secret_body", "SECRET_1"],
      ],
      ['\\`token`=secret', '\\`token`=secret', []],
      ['\\`token`="secret"', '\\`token`="secret"', []],
      ["`token`=secret", "`token`=[REDACTED]", ["secret"]],
      [
        `${"\\".repeat(15)}"token${"\\".repeat(15)}"=secret`,
        `${"\\".repeat(15)}"token${"\\".repeat(15)}"=secret`,
        [],
      ],
      [
        `${"\\".repeat(7)}"token${"\\".repeat(7)}"=secret`,
        `${"\\".repeat(7)}"token${"\\".repeat(7)}"=[REDACTED]`,
        ["secret"],
      ],
      ['"foo":token"=secret', '"foo":token"=secret', []],
      ['"foo".token"=secret', '"foo".token"=secret', []],
      ['"foo"/token"=secret', '"foo"/token"=secret', []],
      ["foo':token'=secret", "foo':token'=secret", []],
      ['\\"foo\\":token\\"=secret', '\\"foo\\":token\\"=secret', []],
      ['"a"token"=secret', '"a"token"=[REDACTED]', ["secret"]],
      [
        'prefix " cookie:\n  "my_secret"',
        'prefix " cookie:\n  "[REDACTED]"',
        ["my_secret"],
      ],
      [
        'prefix " cookie:\n  sid="my_secret"',
        'prefix " cookie:\n  [REDACTED]',
        ["my_secret"],
      ],
      [
        'prefix " cookie: sid=abc\n  "my_secret"',
        'prefix " cookie: [REDACTED]',
        ["sid=abc", "my_secret"],
      ],
      [
        'prefix " cookie:\n\n"my_secret"',
        'prefix " cookie:\n\n"[REDACTED]"',
        ["my_secret"],
      ],
      [
        'prefix " set-cookie:\n  "my_secret"\n  "extra_secret"',
        'prefix " set-cookie:\n  [REDACTED]',
        ["my_secret", "extra_secret"],
      ],
      [
        'prefix " cookie: sid=abc\n  session=def\n  "my_secret"',
        'prefix " cookie: [REDACTED]',
        ["sid=abc", "session=def", "my_secret"],
      ],
      [
        'prefix " token:\n  "secret1" cookie: "secret2"',
        'prefix " token:\n  "[REDACTED]" cookie: [REDACTED]',
        ["secret1", "secret2"],
      ],
      [
        '{"err":"Cookie:\n  "my_secret", "safe":"ok"',
        '{"err":"Cookie:\n  [REDACTED]',
        ["my_secret"],
      ],
      [
        'msg="api_key: [\n  \\"s1\\"\n]" cookie: "s2"',
        'msg="api_key: [REDACTED]" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'msg="api_key: [\n  "s1"\n]" cookie: "s2"',
        'msg="api_key: [REDACTED]" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'msg="token:\n  "s1"" cookie: "s2"',
        'msg="token:\n  "[REDACTED]"" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'msg="api_key: [\n  "s1"\n]" set-cookie: "s2"',
        'msg="api_key: [REDACTED]" set-cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'msg="api_key: [\n  "s1"\n]" safe="ok" cookie: "s2"',
        'msg="api_key: [REDACTED]" safe="ok" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " token: {"a": "s1"\n  "b": "s2"}" cookie: "s3"',
        'prefix " token: [REDACTED]" cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'prefix " cookie: {"a": "s1"\n  "b": "s2"}" cookie: "s3"',
        'prefix " cookie: [REDACTED]" cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        "msg='api_key: [\n  's1'\n]' cookie: 's2'",
        "msg='api_key: [REDACTED]' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "msg=`api_key: [\n  `s1`\n]` cookie: `s2`",
        "msg=`api_key: [REDACTED]` cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'prefix \\" token: {\\"a\\": \\"s1\\"\n  \\"b\\": \\"s2\\"}\\" cookie: \\"s3\\"',
        'prefix \\" token: [REDACTED]\\" cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'prefix " api_key: "s1\ns2" cookie: "s3"',
        'prefix " api_key: "[REDACTED]\ns2" cookie: [REDACTED]',
        ["s1", "s3"],
      ],
      [
        'prefix " cookie: "s2"',
        'prefix " cookie: [REDACTED]',
        ["s2"],
      ],
      [
        'prefix \\" cookie: \\"s2\\"',
        'prefix \\" cookie: [REDACTED]',
        ["s2"],
      ],
      [
        'prefix " cookie: {\n  "a": "s1"\n} cookie: "s2"',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: [\n  "s1"\n] cookie: "s2"',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'set-cookie: [\n  "session=s1"\n]\n  extra=s2',
        'set-cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie:\r\n  "my_secret"',
        'prefix " cookie:\r\n  "[REDACTED]"',
        ["my_secret"],
      ],
      [
        'prefix " cookie: sid=abc\r\n  "my_secret"',
        'prefix " cookie: [REDACTED]',
        ["sid=abc", "my_secret"],
      ],
      [
        'prefix " cookie:\r  "my_secret"',
        'prefix " cookie:\r  "[REDACTED]"',
        ["my_secret"],
      ],
      [
        'prefix " cookie: sid=abc\r  "my_secret"',
        'prefix " cookie: [REDACTED]',
        ["sid=abc", "my_secret"],
      ],
      [
        'prefix " token:\n  "secret1" cookie: sid=abc "secret2"',
        'prefix " token:\n  "[REDACTED]" cookie: [REDACTED]',
        ["secret1", "secret2"],
      ],
      [
        'prefix " token: {"a": "s1"\n  "b": "s2"} cookie: sid=abc "s3"',
        'prefix " token: [REDACTED] cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'prefix " token:\n  "secret1" cookie: " secret2"',
        'prefix " token:\n  "[REDACTED]" cookie: [REDACTED]',
        ["secret1", "secret2"],
      ],
      [
        'prefix " token:\n  "secret1" cookie: "\tsecret2"',
        'prefix " token:\n  "[REDACTED]" cookie: [REDACTED]',
        ["secret1", "secret2"],
      ],
      [
        'prefix " token:\n  "secret1" cookie: "secret2',
        'prefix " token:\n  "[REDACTED]" cookie: [REDACTED]',
        ["secret1", "secret2"],
      ],
      [
        'prefix " api_key: [\n  "s1"\n] cookie: " s2"',
        'prefix " api_key: [REDACTED] cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " api_key: [\n  "s1"\n] "x": "s2" cookie: " s3"',
        'prefix " api_key: [REDACTED] "x": "s2" cookie: [REDACTED]',
        ["s1", "s3"],
      ],
      [
        'prefix " cookie: ["s1"] token: "s2"',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: {"a": "s1"} cookie: "s2"',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "prefix ' cookie: ['s1'] token: 's2'",
        "prefix ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'prefix \\" cookie: [\\"s1\\"] token: \\"s2\\"',
        'prefix \\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " set-cookie: ["s1"] token: "s2"',
        'prefix " set-cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'msg="cookie: ["s1"]" token: "s2"',
        'msg="cookie: [REDACTED]" token: "[REDACTED]"',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: " secret"',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "\tsecret"',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "\x0bsecret"',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "secret',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " set-cookie: " s1"',
        'prefix " set-cookie: [REDACTED]',
        ["s1"],
      ],
      [
        '{"error": "missing cookie: ", "safe": "ok"}',
        '{"error": "missing cookie: ", "safe": "ok"}',
        [],
      ],
      [
        '{"err": "missing cookie: ","safe":"ok"}',
        '{"err": "missing cookie: ","safe":"ok"}',
        [],
      ],
      [
        '{"arr": ["missing cookie: ", "hello"]}',
        '{"arr": ["missing cookie: ", "hello"]}',
        [],
      ],
      [
        'prefix " cookie: " secret',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "\tsecret',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "\x0bsecret',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " set-cookie: " sid=abc',
        'prefix " set-cookie: [REDACTED]',
        ["sid=abc"],
      ],
      [
        'prefix " cookie: ["s1"] "x": "s2" cookie: " s3',
        'prefix " cookie: [REDACTED] "x": "s2" cookie: [REDACTED]',
        ["s1", "s3"],
      ],
      [
        'prefix " cookie: ["s1"]\\n  cookie: " s2',
        'prefix " cookie: [REDACTED]\\n  cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: "!secret"',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "?secret"',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'prefix " cookie: "<secret>"',
        'prefix " cookie: [REDACTED]',
        ["secret"],
      ],
      [
        'outer=\'msg="api_key: [\n  "s1"\n]"\' cookie: \' s2',
        'outer=\'msg="api_key: [REDACTED]"\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'outer=\'msg="token:\n  "s1""\' cookie: \' s2',
        'outer=\'msg="token:\n  "[REDACTED]""\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'outer=\'msg="api_key: [\n  "s1"\n]"\' cookie: \'s2\'',
        'outer=\'msg="api_key: [REDACTED]"\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " api_key: [\n  "s1"\n]"note: cookie: " s2',
        'prefix " api_key: [REDACTED]"note: cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'cookie: sid=1\n  token:\n"secret2"',
        'cookie: [REDACTED]\n  token:\n"[REDACTED]"',
        ["sid=1", "secret2"],
      ],
      [
        'cookie: sid=1\n  api_key:\n"secret2"',
        'cookie: [REDACTED]\n  api_key:\n"[REDACTED]"',
        ["sid=1", "secret2"],
      ],
      [
        'cookie: sid=1\n  token:  \n"secret2"',
        'cookie: [REDACTED]\n  token:  \n"[REDACTED]"',
        ["sid=1", "secret2"],
      ],
      [
        'cookie: sid=1\n  token:\n',
        'cookie: [REDACTED]\n  token:\n',
        ["sid=1"],
      ],
      [
        'cookie: sid=1\n  token:',
        'cookie: [REDACTED]\n  token:',
        ["sid=1"],
      ],
      [
        'msg="cookie: ["s1"] ok" safe="ok"',
        'msg="cookie: [REDACTED]" safe="ok"',
        ["s1"],
      ],
      [
        'msg="cookie: {"a": "s1"} ok" safe="ok"',
        'msg="cookie: [REDACTED]" safe="ok"',
        ["s1"],
      ],
      [
        'msg="cookie: ["s1"] ok" token="s2"',
        'msg="cookie: [REDACTED]" token="[REDACTED]"',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] Bearer "s2"',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"]\\n  token: "s2"',
        'prefix " cookie: [REDACTED]\\n  token: "[REDACTED]"',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"]\\r  token: "s2"',
        'prefix " cookie: [REDACTED]\\r  token: "[REDACTED]"',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: {"a": "s1"}\\n  token: "s2"',
        'prefix " cookie: [REDACTED]\\n  token: "[REDACTED]"',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: [\\n  "s1"\\n]\\n  token: "s2"',
        'prefix " cookie: [REDACTED]\\n  token: "[REDACTED]"',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: "s2" safe=ok',
        'prefix " cookie: "[REDACTED]" safe=ok',
        ["s2"],
      ],
      [
        'prefix " cookie: ["s1"] cookie:\x0b" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] cookie:\x0c" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] cookie: \x0b" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] token:\x0b" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] api_key=\x0b" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] authorization: Bearer\x0b" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] authorization: Bearer\x0c" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] authorization:\x0bBearer\x0b" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'cookie: sid=1\n  token:\x0b\n"s2"',
        'cookie: [REDACTED]\n  token:\x0b\n"[REDACTED]"',
        ["sid=1", "s2"],
      ],
      [
        'cookie: sid=1\n  token:\x0c\n"s2"',
        'cookie: [REDACTED]\n  token:\x0c\n"[REDACTED]"',
        ["sid=1", "s2"],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]"}\' cookie: \' s2',
        'a=\'{"k": "api_key: [REDACTED]"}\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]"}\' cookie: \'s2\' safe=ok',
        'a=\'{"k": "api_key: [REDACTED]"}\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'outer=\'[api_key: [\n  "s1"\n] "foo"\' cookie: \' s2',
        'outer=\'[api_key: [REDACTED] "foo"\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'msg="missing cookie: ", token="s2"',
        'msg="missing cookie: ", token="[REDACTED]"',
        ["s2"],
      ],
      [
        'prefix " cookie: "s2"\v',
        'prefix " cookie: [REDACTED]\v',
        ["s2"],
      ],
      [
        'prefix " cookie: "s2"\f',
        'prefix " cookie: [REDACTED]\f',
        ["s2"],
      ],
      [
        'prefix " cookie: "s2"\v\nnext',
        'prefix " cookie: [REDACTED]\v\nnext',
        ["s2"],
      ],
      [
        'prefix " cookie: "s2"  \f  \nnext',
        'prefix " cookie: [REDACTED]  \f  \nnext',
        ["s2"],
      ],
      [
        'prefix " cookie: ["s1"]\v" s2',
        'prefix " cookie: [REDACTED]\v" s2',
        ["s1"],
      ],
      [
        'prefix " cookie: "s2"\n  safe=ok',
        'prefix " cookie: "[REDACTED]"\n  safe=ok',
        ["s2"],
      ],
      [
        'prefix " cookie: "s2"\n  token: "s3"',
        'prefix " cookie: "[REDACTED]"\n  token: "[REDACTED]"',
        ["s2", "s3"],
      ],
      [
        'prefix " cookie: "s2"\r\n  cookie: "s3"',
        'prefix " cookie: "[REDACTED]"\r\n  cookie: [REDACTED]',
        ["s2", "s3"],
      ],
      [
        'prefix " cookie: "s2\n  indented',
        'prefix " cookie: "[REDACTED]\n  indented',
        ["s2"],
      ],
      [
        'prefix " cookie: "[REDACTED_KEY]"',
        'prefix " cookie: [REDACTED_KEY]',
        [],
      ],
      [
        'prefix " cookie: "[REDACTED_PEM]"',
        'prefix " cookie: [REDACTED_PEM]',
        [],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]", "m": "v"}\' cookie: \'s2\' safe=ok',
        'a=\'{"k": "api_key: [REDACTED]", "m": "v"}\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]" }\' cookie: \'s2\' safe=ok',
        'a=\'{"k": "api_key: [REDACTED]" }\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]"} \' cookie: \' s2',
        'a=\'{"k": "api_key: [REDACTED]"} \' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'["api_key: [\n  \\"s1\\"\n]"]\' cookie: \'s2\' safe=ok',
        'a=\'["api_key: [REDACTED]"]\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'("api_key: [\n  \\"s1\\"\n]")\' cookie: \'s2\' safe=ok',
        'a=\'("api_key: [REDACTED]")\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] ok\n  token: "s2"',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] token: [\v{\f" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'prefix " cookie: ["s1"] token: [\\t{\v" s2',
        'prefix " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'cookie: sid=1\n  token:\v',
        'cookie: [REDACTED]\n  token:\v',
        ["sid=1"],
      ],
      [
        'cookie: sid=1\v',
        'cookie: [REDACTED]\v',
        ["sid=1"],
      ],
      [
        'cookie: sid=1\f\nnext',
        'cookie: [REDACTED]\f\nnext',
        ["sid=1"],
      ],
      [
        'prefix " cookie: "[REDACTED_KEY]',
        'prefix " cookie: [REDACTED_KEY]',
        [],
      ],
      [
        'a=\'["api_key: [\n  \\"s1\\"\n]", "m"]\' cookie: \'s2\' safe=ok',
        'a=\'["api_key: [REDACTED]", "m"]\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'("api_key: [\n  \\"s1\\"\n]" )\' cookie: \'s2\' s3',
        'a=\'("api_key: [REDACTED]" )\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'(["api_key: [\n  \\"s1\\"\n]", "v"])\' cookie: \'s2\' s3',
        'a=\'(["api_key: [REDACTED]", "v"])\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'({"k": "api_key: [\n  \\"s1\\"\n]", "m": "v"})\' cookie: \'s2\' s3',
        'a=\'({"k": "api_key: [REDACTED]", "m": "v"})\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'({"k": "api_key: [\n  \\"s1\\"\n]", "m": "v"} ) \' cookie: \'s2\' s3',
        'a=\'({"k": "api_key: [REDACTED]", "m": "v"} ) \' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'("api_key: [\n  \\"s1\\"\n]", "v")\' cookie: \'s2\' s3',
        'a=\'("api_key: [REDACTED]", "v")\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'(["api_key: [\n  \\"s1\\"\n]", "v"], "w")\' cookie: \'s2\' s3',
        'a=\'(["api_key: [REDACTED]", "v"], "w")\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]", "m": "api_key: [\n  \\"s2\\"\n]"}\' cookie: \'s3\' s4',
        'a=\'{"k": "api_key: [REDACTED]", "m": "api_key: [REDACTED]"}\' cookie: [REDACTED]',
        ["s1", "s2", "s3", "s4"],
      ],
      [
        'a=\'{"k": "api_key: [\n  \\"s1\\"\n]", "m": "x} api_key: [\n  \\"s2\\"\n]"}\' cookie: \'s3\' s4',
        'a=\'{"k": "api_key: [REDACTED]", "m": "x} api_key: [REDACTED]"}\' cookie: [REDACTED]',
        ["s1", "s2", "s3", "s4"],
      ],
      [
        'a=\'err :( {"k": "api_key: [\n  \\"s1\\"\n]", "m": "v"}\' cookie: \'s2\' s3',
        'a=\'err :( {"k": "api_key: [REDACTED]", "m": "v"}\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        '((((((((((((((((["missing cookie: ", "hello"]',
        '((((((((((((((((["missing cookie: ", "hello"]',
        [],
      ],
      [
        '[(unclosed, "missing cookie: ", "hello"]',
        '[(unclosed, "missing cookie: ", "hello"]',
        [],
      ],
      [
        'a=\'({"k1": "api_key: [\n  \\"s1\\"\n]"}, {"k2": "api_key: [\n  \\"s2\\"\n]"})\' cookie: \'s3\' s4',
        'a=\'({"k1": "api_key: [REDACTED]"}, {"k2": "api_key: [REDACTED]"})\' cookie: [REDACTED]',
        ["s1", "s2", "s3", "s4"],
      ],
      [
        'a=\'(["api_key: [\n  \\"s1\\"\n]", "api_key: [\n  \\"s2\\"\n]", "api_key: [\n  \\"s3\\"\n]", "api_key: [\n  \\"s4\\"\n]"], "t")\' cookie: \'s5\' s6',
        'a=\'(["api_key: [REDACTED]", "api_key: [REDACTED]", "api_key: [REDACTED]", "api_key: [REDACTED]"], "t")\' cookie: [REDACTED]',
        ["s1", "s2", "s3", "s4", "s5", "s6"],
      ],
      [
        'a=\'({"k0": "api_key: [\n  \\"s0\\"\n]", "p0": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"k1": "api_key: [\n  \\"s1\\"\n]", "p1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"k2": "api_key: [\n  \\"s2\\"\n]", "p2": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})\' api_key=[\n  "SECRET_TAIL"\n]',
        'a=\'({"k0": "api_key: [REDACTED]", "p0": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"k1": "api_key: [REDACTED]", "p1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"k2": "api_key: [REDACTED]", "p2": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})\' api_key=[REDACTED]',
        ["s0", "s1", "s2", "SECRET_TAIL"],
      ],
      [
        'a=\'"api_key: [\n  \\"s1\\"\n]"   \' cookie: \'s2\' s3',
        'a=\'"api_key: [REDACTED]"   \' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'prefix \' cookie: \'s1\'\v\n  safe=ok',
        'prefix \' cookie: \'[REDACTED]\'\v\n  safe=ok',
        ["s1"],
      ],
      [
        'prefix \' cookie: \'s1\'\f\n  token: \'s2\'',
        'prefix \' cookie: \'[REDACTED]\'\f\n  token: \'[REDACTED]\'',
        ["s1", "s2"],
      ],
      [
        'prefix \' api_key: [\n  \'s1\'\n] \'x\': \'s2\' cookie: \' s3\'',
        'prefix \' api_key: [REDACTED] \'x\': \'s2\' cookie: [REDACTED]',
        ["s1", "s3"],
      ],
      [
        'a=\'"api_key: [\n  \\"s1\\"\n]"   \'\vcookie: \'s2\' s3',
        'a=\'"api_key: [REDACTED]"   \'\vcookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'"api_key: [\n  \\"s1\\"\n]"   \'\fcookie: \'s2\' s3',
        'a=\'"api_key: [REDACTED]"   \'\fcookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'"api_key: [\n  \\"s1\\"\n]"\v\f\' cookie: \'s2\' s3',
        'a=\'"api_key: [REDACTED]"\v\f\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a=\'{"k1": "api_key: [\n  \\"s1\\"\n]", "m": "x\n  b=\'api_key: [\n  \\"s2\\"\n] cookie: \'s3\' s4", "n": "v"}\'',
        'a=\'{"k1": "api_key: [REDACTED]", "m": "x\n  b=\'api_key: [REDACTED] cookie: [REDACTED]", "n": "v"}\'',
        ["s1", "s2", "s3", "s4"],
      ],
      [
        'a=\'(["api_key: [\n  \\"s1\\"\n]", ""], "w")\' cookie: \'s2\' s3',
        'a=\'(["api_key: [REDACTED]", ""], "w")\' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'a="([api_key: [\n  1\n], "", 2])" cookie: "s2" s3',
        'a="([api_key: [REDACTED], "", 2])" cookie: [REDACTED]',
        ["s2", "s3"],
      ],
      [
        'a="({k: api_key: [\n  1\n], cookie: "s2", m: ""\n, n: 2})"',
        'a="({k: api_key: [REDACTED], cookie: "[REDACTED]", m: ""\n, n: 2})"',
        ["s2"],
      ],
      [
        'a=`{"k": "api_key: [\n  \\"s1\\"\n]", "m": z" ` b=`api_key: [\n  \\"s2\\"\n] cookie: `s3` s4", "n": "v"}`',
        'a=`{"k": "api_key: [REDACTED]", "m": z" ` b=`api_key: [REDACTED] cookie: [REDACTED]',
        ["s1", "s2", "s3", "s4"],
      ],
      [
        'a="([api_key: [\n  1\n], ""\v\f, 2])" cookie: "s2" s3',
        'a="([api_key: [REDACTED], ""\v\f, 2])" cookie: [REDACTED]',
        ["s2", "s3"],
      ],
      [
        'a="([api_key: [\n  1\n], "x"\v\f, 2])" cookie: "s2" s3',
        'a="([api_key: [REDACTED], "x"\v\f, 2])" cookie: [REDACTED]',
        ["s2", "s3"],
      ],
      [
        'a="({k: api_key: [\n  1\n], cookie: "s2", m: ""\n, n: 2})" cookie: "s3" s4',
        'a="({k: api_key: [REDACTED], cookie: "[REDACTED]", m: ""\n, n: 2})" cookie: [REDACTED]',
        ["s2", "s3", "s4"],
      ],
      [
        'a="([api_key: [\n  1\n], ""\n, 2])" cookie: "s2" s3',
        'a="([api_key: [REDACTED], ""\n, 2])" cookie: [REDACTED]',
        ["s2", "s3"],
      ],
      [
        'a="({k: 1, m: ""\n, n: 2})" cookie: "s3" s4',
        'a="({k: 1, m: ""\n, n: 2})" cookie: [REDACTED]',
        ["s3", "s4"],
      ],
      [
        "a='({k: 1, m: ''\n, n: 2})' cookie: 's3' s4",
        "a='({k: 1, m: ''\n, n: 2})' cookie: [REDACTED]",
        ["s3", "s4"],
      ],
      [
        'msg="line1 ""\nline2" cookie: "s3" s4',
        'msg="line1 ""\nline2" cookie: [REDACTED]',
        ["s3", "s4"],
      ],
      [
        'a=\'(["api_key: [\n  \\"s1\\"\n]", "',
        'a=\'(["api_key: [REDACTED]", "',
        ["s1"],
      ],
      [
        'a=\'{"k": "v"}" safe text " cookie: "s1" s2\'',
        'a=\'{"k": "v"}" safe text " cookie: [REDACTED]\'',
        ["s1", "s2"],
      ],
      [
        'a="{\\"k\\":\\"v\\"}\\" bar \\" cookie: \\"s1\\" s2"',
        'a="{\\"k\\":\\"v\\"}\\" bar \\" cookie: [REDACTED]"',
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'s1\' s2',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a="line1\n{"k": "v"}" safe text " cookie: "s1" s2',
        'a="line1\n{"k": "v"}" safe text " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{'k': 'v'}' safe text ' cookie: 's1' s2",
        "a='line1\n{'k': 'v'}' safe text ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\nline2\n{}' safe text ' cookie: 's1' s2",
        "a='line1\nline2\n{}' safe text ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="({k: 1, m: ""\r\n, n: 2})" cookie: "s3" s4',
        'a="({k: 1, m: ""\r\n, n: 2})" cookie: [REDACTED]',
        ["s3", "s4"],
      ],
      [
        'a="line1\nbar\\\\" cookie: "s1" s2',
        'a="line1\nbar\\\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\nbar\\\\' cookie: 's1' s2",
        "a='line1\nbar\\\\' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a=`line1\nbar\\\\` cookie: `s1` s2",
        "a=`line1\nbar\\\\` cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="line1\n{"k": "v"}" cookie: "s1" s2',
        'a="line1\n{"k": "v"}" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{'k': 'v'}' cookie: 's1' s2",
        "a='line1\n{'k': 'v'}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="line1\nfoo="bar" baz" cookie: "s1" s2',
        'a="line1\nfoo="bar" baz" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a="line1\r\n{"k":"v"}" cookie: "s1" s2',
        'a="line1\r\n{"k":"v"}" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a="line1\napi_key=[\n  1\n]\n{"k":"v"}" cookie: "s1" s2',
        'a="line1\napi_key=[REDACTED]\n{"k":"v"}" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a="line1\n"a"}" cookie: "s1" s2',
        'a="line1\n"a"}" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a="line1\nfoo" bar" cookie: "s1" s2',
        'a="line1\nfoo" bar" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\nline2\n{}' cookie: 's1' s2",
        "a='line1\nline2\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="line1\nfoo\n{"k":"v"}" cookie: "s1" s2',
        'a="line1\nfoo\n{"k":"v"}" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a=`line1\nfoo=x\nbar` cookie: `s1` s2",
        "a=`line1\nfoo=x\nbar` cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="line1\nfoo" cookie: "s1" s2; a="x\nbar" cookie: "s3" s4',
        'a="line1\nfoo" cookie: [REDACTED]\nbar" cookie: [REDACTED]',
        ["s1", "s2", "s3", "s4"],
      ],
      [
        'a="({k: api_key: [\n  1\n], cookie: "s2", m: ""\v\f, n: 2})"',
        'a="({k: api_key: [REDACTED], cookie: "[REDACTED]", m: ""\v\f, n: 2})"',
        ["s2"],
      ],
      [
        'a="({k: api_key: [\n  1\n], cookie: "s2", m: "x"\v\f, n: 2})"',
        'a="({k: api_key: [REDACTED], cookie: "[REDACTED]", m: "x"\v\f, n: 2})"',
        ["s2"],
      ],
      [
        '{\\"k\\":\\"v\\"}\\" bar \\" cookie: \\"s1\\" s2',
        '{\\"k\\":\\"v\\"}\\" bar \\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\\"line1\nbar\\" cookie: \\"s1\\" s2',
        'a=\\"line1\nbar\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\\"line1\nbar\\\\\\\\\\" cookie: \\"s1\\" s2',
        'a=\\"line1\nbar\\\\\\\\\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\'line1\ndon\'t say "hi"\' cookie: \'s1\' s2',
        'a=\'line1\ndon\'t say "hi"\' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 's1' s2 don't",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n' cookie: 's1' s2",
        "a='line1\n' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a=`line1\n` cookie: `s1` s2",
        "a=`line1\n` cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="line1\n"a": "b"" cookie: "s1" s2',
        'a="line1\n"a": "b"" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' {'k': 'v'}' safe text ' cookie: 's1' s2",
        "a='line1\n{}' {'k': 'v'}' safe text ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a=`line1\nfoo` {`k`: `v`}` safe text ` cookie: `s1` s2",
        "a=`line1\nfoo` {`k`: `v`}` safe text ` cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'line0\nprefix " cookie: "s2" safe=ok',
        'line0\nprefix " cookie: "[REDACTED]" safe=ok',
        ["s2"],
      ],
      [
        "a='line1\n{}' cookie: 's1' s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 's1' s2 workers' rights",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'s1\' s2 users\'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a="line1"\n" cookie: "s1" safe=ok',
        'a="line1"\n" cookie: "[REDACTED]" safe=ok',
        ["s1"],
      ],
      [
        'line0\n""" cookie: "s1" safe=ok',
        'line0\n""" cookie: "[REDACTED]" safe=ok',
        ["s1"],
      ],
      [
        'a="line1\n"a": "b"" \n" cookie: "s1" safe=ok',
        'a="line1\n"a": "b"" \n" cookie: "[REDACTED]" safe=ok',
        ["s1"],
      ],
      [
        "a='line1\nline2\n' cookie: 's1' s2",
        "a='line1\nline2\n' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a=\\\\\\"line1\nbar\\\\\\" cookie: \\\\\\"s1\\\\\\" s2',
        'a=\\\\\\"line1\nbar\\\\\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\\\\\\\\\\\\\\"line1\nbar\\\\\\\\\\\\\\" cookie: \\\\\\\\\\\\\\"s1\\\\\\\\\\\\\\" s2',
        'a=\\\\\\\\\\\\\\"line1\nbar\\\\\\\\\\\\\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a=\\'line1\nbar\\' cookie: \\'s1\\' s2",
        "a=\\'line1\nbar\\' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a=\\\\\\'line1\nbar\\\\\\' cookie: \\\\\\'s1\\\\\\' s2",
        "a=\\\\\\'line1\nbar\\\\\\' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a=\\\\\\\\\\\\\\'line1\nbar\\\\\\\\\\\\\\' cookie: \\\\\\\\\\\\\\'s1\\\\\\\\\\\\\\' s2",
        "a=\\\\\\\\\\\\\\'line1\nbar\\\\\\\\\\\\\\' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a="line1\nfoo" bar\\" baz\\\\" {"k": "v"}" safe text " cookie: "s1" s2',
        'a="line1\nfoo" bar\\" baz\\\\" {"k": "v"}" safe text " cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'x;"a\\" token=s1"; cookie: \\"s2\\" s3',
        'x;"a\\" token=[REDACTED]"; cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'x;"a\\" b\\" c\\" token=s1"; cookie: \\"s2\\" s3',
        'x;"a\\" b\\" c\\" token=[REDACTED]"; cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'x;"{}\' token=s1"; cookie: \'s2\' s3',
        'x;"{}\' token=[REDACTED]"; cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        'x;"{}\' foo\' token=s1"; cookie: \'s2\' s3',
        'x;"{}\' foo\' token=[REDACTED]"; cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        "a='api_key=[\n  1\n]\n' cookie: 's1' s2",
        "a='api_key=[REDACTED]\n' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'x;"api_key=[\n  1\n]\n" cookie: "s1" s2',
        'x;"api_key=[REDACTED]\n" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='cookie: s1\n s2\n' cookie: 's3' s4",
        "a='cookie: [REDACTED]\n' cookie: [REDACTED]",
        ["s1", "s2", "s3", "s4"],
      ],
      [
        "a='line1\n{}' cookie: 'tok=' s2 don't",
        "a='line1\n{}' cookie: [REDACTED]",
        ["tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 'tok=' s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["tok=", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'tok=\' s2 users\'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: '=tok=' s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["=tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ':tok:' s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        [":tok:", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' s1 ' s2 don't",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        'a=\\"line1\n\\" cookie: \\"s1\\" s2',
        'a=\\"line1\n\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\\"line1\n" cookie: "s1" safe=ok',
        'a=\\"line1\n" cookie: "[REDACTED]" safe=ok',
        ["s1"],
      ],
      [
        'a=\'line1\n" cookie: "s1" safe=ok',
        'a=\'line1\n" cookie: "[REDACTED]" safe=ok',
        ["s1"],
      ],
      [
        'a=\\\\\\"line1\n\\\\\\" cookie: \\\\\\"s1\\\\\\" s2',
        'a=\\\\\\"line1\n\\\\\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        'a=\\\\\\\\\\\\\\"line1\n\\\\\\\\\\\\\\" cookie: \\\\\\\\\\\\\\"s1\\\\\\\\\\\\\\" s2',
        'a=\\\\\\\\\\\\\\"line1\n\\\\\\\\\\\\\\" cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: s1 don't s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 'tok='s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 'tok='=s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 'tok='&s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' s1 ' s2 users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: tok='secretA'secretB' tail",
        "a='line1\n{}' cookie: [REDACTED]",
        ["secretA", "secretB", "tail"],
      ],
      [
        "a='line1\n{}' cookie: x='don't' s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["don't", "s2"],
      ],
      [
        "a='line1\n{}' cookie: x='=s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["=s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: x='&s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["&s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: x=':s1's2'",
        "a='line1\n{}' cookie: [REDACTED]",
        [":s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: tok='a 's2' s3",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s2", "s3"],
      ],
      [
        "a='line1\n{}' {'k': 'v'} cookie: 's1' s2 users'",
        "a='line1\n{}' {'k': 'v'} cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' {\'a\': \'b\'} cookie: \'s1\' s2 users\'',
        '{"k": "v"}\' safe text \' {\'a\': \'b\'} cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \' s1 \' s2',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' sid'='secret_val'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid", "secret_val"],
      ],
      [
        "a='line1\n{}' cookie: ' s1'=s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' s1'&s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' s1': 's2'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' 's1 's2'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' ''s1' s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'tok=\'s2 users\'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["tok=", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'tok=\'=s2 users\'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["tok=", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'tok=\'&s2 users\'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["tok=", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'tok=\'s2\' s3',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["tok=", "s2", "s3"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: s1 \'tok=\' s2 users\'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1", "tok=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' sid_'=secret",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' cookie: ' auth-token-'=secret",
        "a='line1\n{}' cookie: [REDACTED]",
        ["auth-token-", "secret"],
      ],
      [
        "a='line1\n{}' cookie: ' sid_'&secret",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' cookie: ' sid_':secret",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' cookie: ' s1é'=s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1é", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ',s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: k=' 's1 's2'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \' s1\'=s2 \' s3',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        '{"k": "v"}\' safe text, \' cookie: \'s1\' s2',
        '{"k": "v"}\' safe text, \' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: s1 \' s2 \'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: s1 ' s2 ' users'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' ''='s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' cookie: ' 's1' 's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' s1\\\\'=s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 'sid=YWJj=' session=top_secret '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid=YWJj=", "top_secret"],
      ],
      [
        "a='line1\n{}' cookie: 'sid=YWJj==' session=top_secret '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid=YWJj==", "top_secret"],
      ],
      [
        "a='line1\n{}' cookie: 's1:' s2 '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1:", "s2"],
      ],
      [
        "a='line1\n{}' cookie: a='b=' s2 '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["b=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 's1=' s2 ' 's3'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1=", "s2", "s3"],
      ],
      [
        "a='line1\n{}' cookie: 's1=' s2; s3 '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1=", "s2", "s3"],
      ],
      [
        "a='line1\n{}' cookie: 's1= ' s2 '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: 's1: ' s2 '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1:", "s2"],
      ],
      [
        "a='line1\n{}' foo:' cookie: 's1' s2",
        "a='line1\n{}' foo:' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' foo=' cookie: 's1' s2",
        "a='line1\n{}' foo=' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' foo:t ' cookie: 's1' s2",
        "a='line1\n{}' foo:t ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie: \'s1=\' s2 \'',
        '{"k": "v"}\' safe text \' cookie: [REDACTED]',
        ["s1=", "s2"],
      ],
      [
        "a='line1\n{}' cookie:\v' ''='s2",
        "a='line1\n{}' cookie:\v[REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' cookie:\v' 's1' 's2",
        "a='line1\n{}' cookie:\v[REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie:\f' sid_'=secret",
        "a='line1\n{}' cookie:\f[REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' cookie: k=\v' s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: k=\f' s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        '{"k": "v"}\' safe text \' cookie:\v\' s1\'=s2 \' s3',
        '{"k": "v"}\' safe text \' cookie:\v[REDACTED]',
        ["s1", "s2", "s3"],
      ],
      [
        "a='line1\n{}' cookie:\\t ' ''='s2",
        "a='line1\n{}' cookie:\\t [REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' cookie:\\\\t ' sid_'=secret",
        "a='line1\n{}' cookie:\\\\t [REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' cookie: k=\\t ' s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie:' 's1 's2'",
        "a='line1\n{}' cookie:[REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie:' 's1' 's2",
        "a='line1\n{}' cookie:[REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie:' 's1' s2",
        "a='line1\n{}' cookie:[REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie:' 's1'",
        "a='line1\n{}' cookie:[REDACTED]",
        ["s1"],
      ],
      [
        "a='line1\n{}' cookie=' 's1' 's2",
        "a='line1\n{}' cookie=[REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: k=' 's1' 's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: k=' 's1' s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: k=' s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' 'sid=YWJj='",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid=YWJj="],
      ],
      [
        "a='line1\n{}' cookie: ' 'sid=YWJj=='",
        "a='line1\n{}' cookie: [REDACTED]",
        ["sid=YWJj=="],
      ],
      [
        "a='line1\n{}' cookie: ' 's1:'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1:"],
      ],
      [
        "a='line1\n{}' cookie: ' 's1=' 's2'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' 's1=' s2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: ' 's1_'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1_"],
      ],
      [
        "a='line1\n{}' cookie: k=' 's1=' 's2'",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1=", "s2"],
      ],
      [
        "a='line1\n{}' cookie: s1 'a=' s2 '",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' foo:\\t ' cookie: 's1' s2",
        "a='line1\n{}' foo:\\t ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' foo: ' cookie: 's1' s2",
        "a='line1\n{}' foo: ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' foo= ' cookie: 's1' s2",
        "a='line1\n{}' foo= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' max_token:' cookie: 's1' s2",
        "a='line1\n{}' max_token:' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \\ncookie: ' sid_'=secret",
        "a='line1\n{}' \\ncookie: [REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' cookie : ' sid_'=secret",
        "a='line1\n{}' cookie : [REDACTED]",
        ["sid_", "secret"],
      ],
      [
        "a='line1\n{}' \"token\": ' 's1 's2'",
        "a='line1\n{}' \"token\": '[REDACTED]'s1 's2'",
        ['"token": \' \''],
      ],
      [
        "a='line1\n{}' token\\\\t: ' cookie: 's1' s2",
        "a='line1\n{}' token\\\\t: ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie\\\\t: a= ' cookie: 's1' s2",
        "a='line1\n{}' cookie\\\\t: a= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' key=\"cookie:x=1\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' key=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' password=cookie:x=1 foo= ' cookie: 's1' s2",
        "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' password=[\"a\", \"cookie: x=1\"] foo= ' cookie: 's1' s2",
        "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
        ["cookie: x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' Bearer cookie: foo= ' cookie: 's1' s2",
        "a='line1\n{}' Bearer [REDACTED] foo= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' authorization: Bearer cookie: foo= ' cookie: 's1' s2",
        "a='line1\n{}' authorization: [REDACTED] foo= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"token:ns\": ' 's1 's2'",
        "a='line1\n{}' \"token:ns\": '[REDACTED]'s1 's2'",
        ['"token:ns": \' \''],
      ],
      [
        "a='line1\n{}' \"a.b.token\": ' 's1 's2'",
        "a='line1\n{}' \"a.b.token\": '[REDACTED]'s1 's2'",
        ['"a.b.token": \' \''],
      ],
      [
        "a='line1\n{}' \\\"token\\\": ' 's1 's2'",
        "a='line1\n{}' \\\"token\\\": '[REDACTED]'s1 's2'",
        ['\\"token\\": \' \''],
      ],
      [
        "a='line1\n{}' \"cookie\": \"x\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' \"cookie\": \"[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \\non_secret: ' cookie: 's1' s2",
        "a='line1\n{}' \\non_secret: ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"\" \\\"token\": \" \\\" ' cookie: 's1' s2",
        "a='line1\n{}' \"\" \\\"token\": \" \\\" ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"\" \"token\\\": \" ' cookie: 's1' s2",
        "a='line1\n{}' \"\" \"token\\\": \" ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' `` `token\\`: ` ' cookie: 's1' s2",
        "a='line1\n{}' `` `token\\`: ` ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' password={\"a\":1}cookie: x= ' s0 cookie: s1 's2",
        "a='line1\n{}' password=[REDACTED] x= ' s0 cookie: [REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' password=[\"a\"]cookie: x= ' s0 cookie: s1 's2",
        "a='line1\n{}' password=[REDACTED] x= ' s0 cookie: [REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' Bearer {\"a\":1}cookie: x= ' s0 cookie: s1 's2",
        "a='line1\n{}' Bearer [REDACTED] x= ' s0 cookie: [REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' password=Bearer {\"a\":1}cookie: x= ' s0 cookie: s1 's2",
        "a='line1\n{}' password=[REDACTED] x= ' s0 cookie: [REDACTED]",
        ["s2"],
      ],
      [
        "a='line1\n{}' password=[a]cookie:x=1 foo= ' cookie: 's1' s2",
        "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"x_token:bearer:\": ' a \"x\" ' cookie: 's1' s2",
        "a='line1\n{}' \"x_token:bearer:\": '[REDACTED]' cookie: [REDACTED]",
        ['a "x"', "s1", "s2"],
      ],
      [
        "a='line1\n{}' \"x_token:bearer:\": ' 's1 's2'",
        "a='line1\n{}' \"x_token:bearer:\": '[REDACTED]'s1 's2'",
        ['"x_token:bearer:": \' \''],
      ],
      [
        "a='line1\n{}' Bearer ' cookie: 's1' s2",
        "a='line1\n{}' Bearer ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' Basic ' cookie: 's1' s2",
        "a='line1\n{}' Basic ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' Bearer: ' cookie: 's1' s2",
        "a='line1\n{}' Bearer: ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' authorization =foo ' cookie: 's1' s2",
        "a='line1\n{}' authorization =[REDACTED] ' cookie: [REDACTED]",
        ["foo", "s1", "s2"],
      ],
      [
        "a='line1\n{}' authorization: Bearer ' cookie: 's1' s2",
        "a='line1\n{}' authorization: [REDACTED] ' cookie: [REDACTED]",
        ["Bearer", "s1", "s2"],
      ],
      [
        "a='line1\n{}' token= ' cookie: 's1' s2",
        "a='line1\n{}' token= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' password=\\cookie:x=1 foo= ' cookie: 's1' s2",
        "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' Bearer \\cookie:x=1 foo= ' cookie: 's1' s2",
        "a='line1\n{}' Bearer [REDACTED] foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' token=\\a token=\\b token=\\c password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' token=[REDACTED] token=[REDACTED] token=[REDACTED] password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' key=\\a key=\\b key=\\c password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' key=\\a key=\\b key=\\c password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' token: 'cookie: x=1 ' foo= ' cookie: 's1' s2",
        "a='line1\n{}' token: '[REDACTED]' foo= ' cookie: [REDACTED]",
        ["cookie: x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' password='x cookie: y=1 ' foo= ' cookie: 's1' s2",
        "a='line1\n{}' password='[REDACTED]' foo= ' cookie: [REDACTED]",
        ["cookie: y=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' key='cookie: x=1 ' foo= ' cookie: 's1' s2",
        "a='line1\n{}' key='[REDACTED]' foo= ' cookie: [REDACTED]",
        ["cookie: x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' Bearer 'cookie: x=1 ' foo= ' cookie: 's1' s2",
        "a='line1\n{}' Bearer '[REDACTED]' foo= ' cookie: [REDACTED]",
        ["cookie: x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' https://u:cookie:p@example.com foo= ' cookie: 's1' s2",
        "a='line1\n{}' https://u:[REDACTED]@example.com foo= ' cookie: [REDACTED]",
        ["cookie:p", "s1", "s2"],
      ],
      [
        "a='line1\n{}' password=\\x\"cookie:x=1\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' password=[REDACTED]\"cookie:[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' token=\" cookie: \" token=\" cookie: \" token=\" cookie: \" password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
        "a='line1\n{}' token=\" cookie: \" token=\" cookie: \" token=\" cookie: \" password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
        ["cookie:x=1", "s1", "s2"],
      ],
      [
        "a='line1\n{}' password=\"x\"token: ' 's1 's2'",
        "a='line1\n{}' password=\"[REDACTED]\"token: '[REDACTED]'s1 's2'",
        ["token: ' '"],
      ],
      [
        "a='line1\n{}' password=\"x\"token\": ' 's1 's2'",
        "a='line1\n{}' password=\"[REDACTED]\"token\": '[REDACTED]'s1 's2'",
        ['token": \' \''],
      ],
      [
        "a='line1\n{}' \"cookie: \"a ' b\" cookie: x= 's1's2",
        "a='line1\n{}' \"cookie: \"[REDACTED]\" cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"set-cookie: \"a ' b\" cookie: x= ' s1's2",
        "a='line1\n{}' \"set-cookie: \"[REDACTED]\" cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"cookie: {\"a\":\" ' b\"}\" cookie: x= ' s1's2",
        "a='line1\n{}' \"cookie: [REDACTED]\" cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"cookie: {\"a\":\" ' b\"} cookie: x= ' s1's2",
        "a='line1\n{}' \"cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' \"cookie: [\" ' b\"]\" cookie: x= ' s1's2",
        "a='line1\n{}' \"cookie: [REDACTED]\" cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' cookie: { a= ' s1's2",
        "a='line1\n{}' cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='\"line1\n{}' x\" cookie: a=1 \" b= ' s1's2\"",
        "a='\"line1\n{}' x\" cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='`line1\n{}' x` cookie: a=1 ` b= ' s1's2`",
        "a='`line1\n{}' x` cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='\\\"line1\n{}' x\\\" cookie: a=1 \\\" b= ' s1's2\\\"",
        "a='\\\"line1\n{}' x\\\" cookie: [REDACTED]",
        ["s1", "s2"],
      ],
      [
        "a='line1\n{}' aisw_1234567890abcdef1234567890abcdef'x cookie: a= ' s1's2",
        "a='line1\n{}' [REDACTED_KEY]'x cookie: [REDACTED]",
        ["1234567890abcdef1234567890abcdef", "s1", "s2"],
      ],
      [
        "a='line1\n{}' eyJhbGciOiJ.eyJzdWIiOiJ.sig123'x cookie: a= ' s1's2",
        "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
        ["sig123", "s1", "s2"],
      ],
      [
        "a='line1\n{}' sk-proj1234567890abcdef1234'x cookie: a= ' s1's2",
        "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
        ["proj1234567890abcdef1234", "s1", "s2"],
      ],
      [
        "a='line1\n{}' ghp_1234567890abcdef1234567890'x cookie: a= ' s1's2",
        "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
        ["1234567890abcdef1234567890", "s1", "s2"],
      ],
      [
        "a='line1\n{}' ya29.a0AfH6SMBx1234567890'x cookie: a= ' s1's2",
        "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
        ["a0AfH6SMBx1234567890", "s1", "s2"],
      ],
      [
        "a='line1\n{}' Cookie: x=\" ' \" ; sid=TOPSECRET123",
        "a='line1\n{}' Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a='line1\n{}' Cookie: a=1 ' b=2; sid=TOPSECRET123",
        "a='line1\n{}' Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a='line1\n{}' Cookie: {\"a\":\"1\"} ' b; sid=TOPSECRET123",
        "a='line1\n{}' Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a='line1\n{}' cookie: x=\" ' \"\n  sid=TOPSECRET123",
        "a='line1\n{}' cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a='line1\n{}' cookie: \"a ' TOPSECRET123",
        "a='line1\n{}' cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a='line1\n{}' Set-Cookie: s=1; attr=\"foo ' bar\"; sid=TOPSECRET123",
        "a='line1\n{}' Set-Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a=`line1\n{}` Cookie: x=' ` '; sid=TOPSECRET123",
        "a=`line1\n{}` Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a=`line1\n{}` Cookie: a=` TOPSECRET123",
        "a=`line1\n{}` Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a=\\\"line1\n{}\\\" Cookie: x=' \\\" '; sid=TOPSECRET123",
        "a=\\\"line1\n{}\\\" Cookie: [REDACTED]",
        ["TOPSECRET123"],
      ],
      [
        "a=\"line1\n{}\" \"Cookie: a=1; b=2\" safe=\"ok\"",
        "a=\"line1\n{}\" \"Cookie: [REDACTED]\" safe=\"ok\"",
        ["a=1"],
      ],
    ];
    for (const [input, expected, forbidden] of decodedRegressionCases) {
      const out = redactSensitiveUiText(input);
      expect(out).toBe(expected);
      expect(redactSensitiveUiText(out)).toBe(out);
      for (const secret of forbidden) {
        expect(out).not.toContain(secret);
      }
    }

    const pad200 = "x".repeat(200);
    const starve3 = `a='({"k0": "api_key: [\n  \\"s0\\"\n]", "p0": "${pad200}"}, {"k1": "api_key: [\n  \\"s1\\"\n]", "p1": "${pad200}"}, {"k2": "api_key: [\n  \\"s2\\"\n]", "p2": "${pad200}"})' api_key=[\n  "SECRET_TAIL"\n]`;
    const expectedStarve3 = `a='({"k0": "api_key: [REDACTED]", "p0": "${pad200}"}, {"k1": "api_key: [REDACTED]", "p1": "${pad200}"}, {"k2": "api_key: [REDACTED]", "p2": "${pad200}"})' api_key=[REDACTED]`;
    const pureArray6 = `a='([${Array.from({ length: 6 }, (_, idx) => `"api_key: [\n  \\"s${idx}\\"\n]"`).join(", ")}], "t")' cookie: 's9' s8`;
    const expectedPureArray6 = `a='([${Array.from({ length: 6 }, () => '"api_key: [REDACTED]"').join(", ")}], "t")' cookie: [REDACTED]`;
    const pad300 = "p".repeat(300);
    const singleLinePad = `a='(["api_key: [\n  \\"s1\\"\n]", "v${pad300}"], "w")' cookie: 's2' s3 api_key=[\n  "SECRET_TAIL"\n]`;
    const expectedSingleLinePad = `a='(["api_key: [REDACTED]", "v${pad300}"], "w")' cookie: [REDACTED]\n]`;
    const altStrayPrefix = 'a" a\\" '.repeat(200);
    const altStray = `${altStrayPrefix}cookie: \\"s1\\" s2`;
    const expectedAltStray = `${altStrayPrefix}cookie: [REDACTED]`;
    const crossLineD1Prefix = `${'a\\" '.repeat(6)}${"p".repeat(400)}`;
    const crossLineD1 = `${crossLineD1Prefix}\na=\\"line1\nbar\\" cookie: \\"s1\\" s2`;
    const expectedCrossLineD1 = `${crossLineD1Prefix}\na=\\"line1\nbar\\" cookie: [REDACTED]`;
    const nonStrictTail = "a".repeat(45_000);
    const nonStrictD0Sq = `${'x;"{}\' \\u0074oken=s1";'.repeat(600)}${nonStrictTail}`;
    const expectedNonStrictD0Sq = `${'x;"{}\' token=[REDACTED]";'.repeat(600)}${nonStrictTail}`;
    const nonStrictD3Dq = `${'x;"a\\\\\\" \\u0074oken=s1";'.repeat(600)}${nonStrictTail}`;
    const expectedNonStrictD3Dq = `${'x;"a\\\\\\" token=[REDACTED]";'.repeat(600)}${nonStrictTail}`;
    for (const [input, expected, forbidden] of [
      [starve3, expectedStarve3, ["s0", "s1", "s2", "SECRET_TAIL"]],
      [
        pureArray6,
        expectedPureArray6,
        ["s0", "s1", "s2", "s3", "s4", "s5", "s9", "s8"],
      ],
      [
        singleLinePad,
        expectedSingleLinePad,
        ["s1", "s2", "s3", "SECRET_TAIL"],
      ],
      [altStray, expectedAltStray, ["s1", "s2"]],
      [crossLineD1, expectedCrossLineD1, ["s1", "s2"]],
      [nonStrictD0Sq, expectedNonStrictD0Sq, ["s1"]],
      [nonStrictD3Dq, expectedNonStrictD3Dq, ["s1"]],
    ] as const) {
      const started = performance.now();
      const out = redactSensitiveUiText(input);
      expect(performance.now() - started).toBeLessThan(STRESS_BUDGET_MS);
      expect(out).toBe(expected);
      expect(redactSensitiveUiText(out)).toBe(out);
      for (const secret of forbidden) {
        expect(out).not.toContain(secret);
      }
    }

    const exhaustedPrefix = `${"api_key=[\n".repeat(3)}${"pad ".repeat(200)}`;
    for (const [tail, expTail, forbidden] of [
      [
        'err="x\\u002dapi\\u002dkey=[1"]LIVE_SECRET"',
        '[REDACTED]"[REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey={a:1"}LIVE_SECRET"',
        '[REDACTED]"[REDACTED]"',
        ["LIVE_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1"]LIVE_SECRET" api_key=[1", "OTHER_SECRET"]',
        "api_key=[REDACTED]",
        ["LIVE_SECRET", "OTHER_SECRET"],
      ],
      [
        'err="x\\u002dapi\\u002dkey=[1" status=200 msg=done]',
        '" status=200 msg=done]',
        [],
      ],
    ] as const) {
      const input = `${exhaustedPrefix}\n${tail}`;
      const out = redactSensitiveUiText(input);
      for (const secret of forbidden) {
        expect(out).not.toContain(secret);
      }
      expect(out.endsWith(expTail)).toBe(true);
      expect(redactSensitiveUiText(out)).toBe(out);
    }

    let nestedContainers = 'err="x\\u002dapi\\u002dkey=[{deep_container_secret}]"';
    for (let d = 0; d < 10; d += 1) {
      nestedContainers = `err=${JSON.stringify(`wrap[${nestedContainers}]`)}`;
    }
    const nestedContainersStart = performance.now();
    const nestedContainersOut = redactSensitiveUiText(nestedContainers);
    expect(performance.now() - nestedContainersStart).toBeLessThan(
      STRESS_BUDGET_MS,
    );
    expect(nestedContainersOut).not.toContain("deep_container_secret");
    expect(nestedContainersOut).toContain("[REDACTED]");
    expect(redactSensitiveUiText(nestedContainersOut)).toBe(
      nestedContainersOut,
    );

    const decodedMismatchStart = performance.now();
    const repeatedMismatchedDecoded = `bad " near "${"tok\\u0065n=[\\n}".repeat(5_000)}"`;
    const decodedMismatchOut = redactSensitiveUiText(repeatedMismatchedDecoded);
    expect(decodedMismatchOut).toBe(
      `bad " near "${"token=[REDACTED]\\n}".repeat(5_000)}"`,
    );
    expect(redactSensitiveUiText(decodedMismatchOut)).toBe(
      decodedMismatchOut,
    );
    expect(performance.now() - decodedMismatchStart).toBeLessThan(
      STRESS_BUDGET_MS,
    );

    const singleLineDecodedStart = performance.now();
    const singleLineDecodedStress = 'x="token=[a\\n",'.repeat(8_000);
    const singleLineDecodedOut = redactSensitiveUiText(singleLineDecodedStress);
    expect(performance.now() - singleLineDecodedStart).toBeLessThan(
      STRESS_BUDGET_MS,
    );
    expect(singleLineDecodedOut).toBe('x="token=[REDACTED]\\n",'.repeat(8_000));
    expect(redactSensitiveUiText(singleLineDecodedOut)).toBe(
      singleLineDecodedOut,
    );

    let indentedCookieStress = "";
    for (let k = 0; k < 400; k += 1) {
      indentedCookieStress += `${" ".repeat(k)}cookie:\n${" ".repeat(k)}x:\n`;
    }
    const indentedCookieStart = performance.now();
    const indentedCookieOut = redactSensitiveUiText(indentedCookieStress);
    expect(performance.now() - indentedCookieStart).toBeLessThan(
      STRESS_BUDGET_MS,
    );
    expect(indentedCookieOut).toBe(indentedCookieStress);
    expect(redactSensitiveUiText(indentedCookieOut)).toBe(indentedCookieOut);

    const singleLineCookieStress = `"${'cookie: a""'.repeat(20_000)}`;
    const singleCookieStart = performance.now();
    const singleCookieOut = redactSensitiveUiText(singleLineCookieStress);
    expect(performance.now() - singleCookieStart).toBeLessThan(
      STRESS_BUDGET_MS,
    );
    expect(singleCookieOut).toBe(`"${'cookie: [REDACTED]""'.repeat(20_000)}`);
    expect(redactSensitiveUiText(singleCookieOut)).toBe(singleCookieOut);

    const singleEmptyCookieStress = `"${'cookie: "" '.repeat(20_000)}`;
    const singleEmptyCookieStart = performance.now();
    const singleEmptyCookieOut = redactSensitiveUiText(singleEmptyCookieStress);
    expect(performance.now() - singleEmptyCookieStart).toBeLessThan(
      STRESS_BUDGET_MS,
    );
    expect(singleEmptyCookieOut).toBe(singleEmptyCookieStress);
    expect(redactSensitiveUiText(singleEmptyCookieOut)).toBe(
      singleEmptyCookieOut,
    );

    for (const [pat, expectedOut] of [
      ["cookie: x ", "a='line1\n{}' cookie: [REDACTED] "],
      ["cookie: { ", "a='line1\n{}' cookie: [REDACTED]"],
    ] as const) {
      const sqCookieStress = `a='line1\n{}' ${pat.repeat(4_000)}`;
      const sqCookieStart = performance.now();
      const sqCookieOut = redactSensitiveUiText(sqCookieStress);
      expect(performance.now() - sqCookieStart).toBeLessThan(STRESS_BUDGET_MS);
      expect(sqCookieOut).toBe(expectedOut);
      expect(redactSensitiveUiText(sqCookieOut)).toBe(sqCookieOut);
    }

    const btCookieStress = `a=\`line1\n{}\` ${"Cookie: a=` x ".repeat(4_000)}`;
    const btCookieStart = performance.now();
    const btCookieOut = redactSensitiveUiText(btCookieStress);
    expect(performance.now() - btCookieStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(btCookieOut).toBe("a=`line1\n{}` Cookie: [REDACTED] ");
    expect(redactSensitiveUiText(btCookieOut)).toBe(btCookieOut);

    for (const [raw, expected] of [
      [
        "a=`line1\n{}` p1` Cookie: a=`1; sid=TOPSECRET123",
        "a=`line1\n{}` p1` Cookie: [REDACTED]",
      ],
      [
        'a="line1\n{}" x" y" Cookie: z=a"b; sid=TOPSECRET123',
        'a="line1\n{}" x" y" Cookie: [REDACTED]',
      ],
      [
        'a=\\"line1\n{}\\" x\\" Cookie: y=a\\"b; sid=TOPSECRET123',
        'a=\\"line1\n{}\\" x\\" Cookie: [REDACTED]',
      ],
      [
        "a=\\'line1\n{}\\' x\\' Cookie: y=a\\'b; sid=TOPSECRET123",
        "a=\\'line1\n{}\\' x\\' Cookie: [REDACTED]",
      ],
      [
        'x" }\' Cookie: a=1 \' ; z="1; sid=TOPSECRET123',
        'x" }\' Cookie: [REDACTED]',
      ],
      [
        "a='line1\n{}' y\" Cookie: a=1; b=\"2 ' sid=TOPSECRET123 token='\"' token='\"'",
        "a='line1\n{}' y\" Cookie: [REDACTED]",
      ],
      [
        'a="line1\n{}" x" "foo Cookie: b="1; sid=TOPSECRET123',
        'a="line1\n{}" x" "foo Cookie: [REDACTED]',
      ],
      [
        "a=`line1\n{}` x` `foo Cookie: b=`1; sid=TOPSECRET123",
        "a=`line1\n{}` x` `foo Cookie: [REDACTED]",
      ],
      [
        'a=\\"line1\n{}\\" x\\" \\"foo Cookie: b=\\"1; sid=TOPSECRET123',
        'a=\\"line1\n{}\\" x\\" \\"foo Cookie: [REDACTED]',
      ],
    ] as const) {
      const out = redactSensitiveUiText(raw);
      expect(out, raw).toBe(expected);
      expect(out, raw).not.toContain("TOPSECRET123");
      expect(redactSensitiveUiText(out), out).toBe(out);
    }

    const crossQuoteStress = `x\` ${'y" Cookie: a=" x` \\n d" '.repeat(4_001)}`;
    const crossQuoteStart = performance.now();
    const crossQuoteOut = redactSensitiveUiText(crossQuoteStress);
    expect(performance.now() - crossQuoteStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(crossQuoteOut).toBe(
      `x\` ${'y" Cookie: [REDACTED] \\n d" '.repeat(4_001)}`,
    );
    expect(redactSensitiveUiText(crossQuoteOut)).toBe(crossQuoteOut);

    for (const [rawPath, expectedPath] of [
      ["Users\\Alice\\AppData\\state.json", "[REDACTED]"],
      ["Users/Alice/AppData/state.json", "[REDACTED]"],
      ["\\Users\\Alice\\AppData\\state.json", "[REDACTED]"],
      ["\\\\Users\\Alice\\state.json", "[REDACTED]"],
      [".\\Users\\Alice\\AppData\\state.json", "[REDACTED]"],
      ["..\\Users\\Alice\\AppData\\state.json", "[REDACTED]"],
      ["./Users/Alice/AppData/state.json", "[REDACTED]"],
      ["../Users/Alice/AppData/state.json", "[REDACTED]"],
      ["C:\\foo\\Users\\Alice\\AppData\\state.json", "[REDACTED]"],
      ["\\\\?\\C:\\foo\\Users\\Alice\\AppData\\state.json", "[REDACTED]"],
      ["\\\\?\\C:/foo/Users/Alice/AppData/state.json", "[REDACTED]"],
      [
        '{"p":"\\\\\\\\?\\\\UNC\\\\fileserver\\\\Users\\\\Alice\\\\a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      ["\\\\fileserver\\Users\\Alice\\state.json", "[REDACTED]"],
      ["\\\\fileserver\\Program Files\\Users\\Alice\\state.json", "[REDACTED]"],
      ["\\\\fileserver\\share (1)\\Users\\Alice\\state.json", "[REDACTED]"],
      [
        "\\\\?\\UNC\\fileserver\\share\\Users\\Alice\\state.json",
        "[REDACTED]",
      ],
      [
        "\\\\?\\Volume{12345678-1234-1234-1234-1234567890ab}\\Users\\Alice\\state.json",
        "[REDACTED]",
      ],
      ["\\\\?\\UNC\\Users\\Alice\\state.json", "[REDACTED]"],
      ["foo\\\\server\\Users\\Alice\\state.json", "foo[REDACTED]"],
      ["openC:\\Users\\Alice\\state.json", "openC:\\[REDACTED]"],
      ["error:\\\\fileserver\\Users\\Alice\\state.json", "error:[REDACTED]"],
      ["key:\\\\fileserver\\Users\\Alice\\state.json", "key:[REDACTED]"],
      ["path:\\\\fileserver\\Users\\Alice\\a.json", "path:[REDACTED]"],
      ["file:\\\\\\\\server\\\\share\\\\Users\\\\Alice\\\\a.json", "file:[REDACTED]"],
      ['{"p":"path:\\\\\\\\fileserver\\\\Users\\\\Alice\\\\a.json"}', '{"p":"path:[REDACTED]"}'],
      ["path:\\Users\\Alice\\state.json", "path:\\[REDACTED]"],
      ["error:\\Users\\Alice\\state.json", "error:\\[REDACTED]"],
      ['foo"path:\\Users\\Alice\\a.json"', 'foo"path:\\[REDACTED]"'],
      ['("path:\\\\fileserver\\Users\\Alice\\a.json")', '("path:[REDACTED]")'],
      ["\\\\host\\path:\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\fileserver\\myusers\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\fileserver\\old_users\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\myusers\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\old_users\\Users\\Alice\\a.json", "[REDACTED]"],
      ["C:\\foo\\myusers\\Users\\Alice\\a.json", "[REDACTED]"],
      ["https://api.example.com/users\\Alice", "https://api.example.com/[REDACTED]"],
      ["a://host/Users\\Alice", "a://host/[REDACTED]"],
      ["a://host/users/123", "a://host/users/123"],
      ["foo\n./Users/Alice/a.json", "foo\n[REDACTED]"],
      ["foo\t./Users/Alice/a.json", "foo\t[REDACTED]"],
      ["foo\r../Users/Alice/a.json", "foo\r[REDACTED]"],
      ['{"p":"line1\\\\t./Users/Alice/a.json"}', '{"p":"line1\\\\t[REDACTED]"}'],
      ["foo:./Users/Alice/a.json", "foo:[REDACTED]"],
      ["[./Users/Alice/a.json]", "[[REDACTED]]"],
      ["{./Users/Alice/a.json}", "{[REDACTED]}"],
      ["dir/./Users/Alice/a.json", "dir/./Users/Alice/a.json"],
      ["foo\\\\n\\\\\\\\fileserver\\\\Users\\\\Alice\\\\a.json", "foo\\\\n[REDACTED]"],
      ['{"p":"\\\\\\\\?\\\\C:\\\\Users\\\\Alice\\\\a.json"}', '{"p":"[REDACTED]"}'],
      ['{"p":"\\\\\\\\.\\\\C:\\\\Users\\\\Alice\\\\a.json"}', '{"p":"[REDACTED]"}'],
      ["C:\\old_users\\Alice\\state.json", "[REDACTED]"],
      ["D:\\backup_users\\John Doe\\AppData\\Local\\state.json", "[REDACTED]"],
      ["\\\\corp-nas\\old_users\\Bob\\proxy-keys.dpapi", "[REDACTED]"],
      ["\\\\fileserver\\old_users\\Alice\\state.json", "[REDACTED]"],
      ["\\\\?\\C:\\old_users\\Alice\\state.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\old_users\\Alice\\state.json", "[REDACTED]"],
      ["old_users\\Alice\\state.json", "old_[REDACTED]"],
      ["app_users/Bob/secret.json", "app_[REDACTED]"],
      ["foo\n_users\\Alice\\a.json", "foo\n_[REDACTED]"],
      [
        "https://example.com/app_users/Bob",
        "https://example.com/app_users/Bob",
      ],
      [
        '{"p":"\\\\\\\\host\\\\\\\\share\\\\\\\\dir[\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      [
        '{"p":"\\\\\\\\host\\\\\\\\share\\\\\\\\dir{\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      [
        '{"p":"\\\\\\\\\\\\\\\\?\\\\\\\\C:\\\\\\\\dir[\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      [
        '{"p":"\\\\\\\\\\\\\\\\?\\\\\\\\UNC\\\\\\\\host\\\\\\\\dir[\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      [
        '{"p":"\\\\\\\\host\\\\\\\\path:\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      ["\\\\host\\dir[./Users/Alice/a.json", "[REDACTED]"],
      ["\\\\host\\dir{./Users/Alice/a.json", "[REDACTED]"],
      ["\\\\host\\dir:./Users/Alice/a.json", "[REDACTED]"],
      ["\\\\host\\dir\\foo[.\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\host\\dir\\foo[../Users/Alice/a.json", "[REDACTED]"],
      ['{"p":"err)\\\\\\\\fileserver\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}', '{"p":"err)[REDACTED]"}'],
      ['{"p":"foo\\\\\\\\n.\\\\\\\\Users\\\\\\\\Alice\\\\\\\\a.json"}', '{"p":"foo\\\\\\\\n[REDACTED]"}'],
      ["openC:/Users/Alice/state.json", "openC:/[REDACTED]"],
      ["openC:\\Users/Alice/state.json", "openC:\\[REDACTED]"],
      ["path:\\Users/Alice/state.json", "path:\\[REDACTED]"],
      ["\\\\fileserver\\a://b\\Users\\Alice\\state.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\a://b\\Users\\Alice\\state.json", "[REDACTED]"],
      [
        "\\\\fileserver\\share https://api.example.com/users/123",
        "\\\\fileserver\\share https://api.example.com/users/123",
      ],
      ["\\\\srv\\share\\t/Users/Alice/a.json", "[REDACTED]"],
      ["\\\\srv\\share\\n/foo/Users/Alice/a.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\t/Users/Alice/a.json", "[REDACTED]"],
      ["\\\\?\\C:\\t/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\t/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\n/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\r/Users/Alice/a.json", "[REDACTED]"],
      ['{"p":"C:\\\\\\\\dir\\\\\\\\foo\\\\\\\\n/Users/Alice/a.json"}', '{"p":"[REDACTED]"}'],
      ['{"p":"foo\\\\\\\\n/Users/Alice/a.json"}', '{"p":"foo\\\\\\\\n[REDACTED]"}'],
      ["\\\\srv\\share\\n\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\srv\\share\\r\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\srv\\share\\t\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\srv\\share\\t\\sub\\Users\\Alice\\a.json", "[REDACTED]"],
      ["C:\\t\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\n\\Users\\Alice\\a.json", "[REDACTED]"],
      [
        "https://example.com/dir:..\\Users/Alice/state.json",
        "https://example.com/dir:[REDACTED]",
      ],
      [
        "https://example.com/dir[../Users/Alice/state.json",
        "https://example.com/dir[[REDACTED]",
      ],
      [
        "https://example.com/dir{./Users/Alice/state.json",
        "https://example.com/dir{[REDACTED]",
      ],
      ["https://h/dir[Users/Alice/a.json", "https://h/dir[[REDACTED]"],
      [
        "https://example.com/openC:/Users/Alice/state.json",
        "https://example.com/openC:/[REDACTED]",
      ],
      [
        '{"p":"line1\\\\\\\\nhttps://api.example.com/users/123"}',
        '{"p":"line1\\\\\\\\nhttps://api.example.com/users/123"}',
      ],
      [
        '{"p":"line1\\\\\\\\thttps://api.example.com/users/123"}',
        '{"p":"line1\\\\\\\\thttps://api.example.com/users/123"}',
      ],
      [
        "err\\\\nhttps://api.example.com/users/123",
        "err\\\\nhttps://api.example.com/users/123",
      ],
      [
        "\\\\srv\\share\\foo\\\\nhttps://api.example.com/users/123",
        "[REDACTED]",
      ],
      ["C:\\Users\\Alice\\file.json\nC://Users/Bob/state.json", "[REDACTED]\n[REDACTED]"],
      ["C://Users/Alice/state.json", "[REDACTED]"],
      ['{"p":"foo\\\\\\\\nC://Users/Alice/state.json"}', '{"p":"foo\\\\\\\\n[REDACTED]"}'],
      ["C:\\dir\\foo\\n://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\n123://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\n+http://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\n-http://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\n.http://x/Users/Alice/a.json", "[REDACTED]"],
      ["\\\\srv\\share\\foo\\n://Users/Alice/state.json", "[REDACTED]"],
      ["\\\\srv\\share\\foo\\n123://Users/Alice/state.json", "[REDACTED]"],
      ["\\\\srv\\share\\foo\\n.a://Users/Alice/state.json", "[REDACTED]"],
      ["C:\\dir\\foo\\nhttps://example.com/Users/Alice/state.json", "[REDACTED]"],
      ["C:\\dir\\foo\\r\\nhttps://example.com/Users/Alice/state.json", "[REDACTED]"],
      ["C:\\nhttps://example.com/Users/Alice/state.json", "[REDACTED]"],
      ["\\\\srv\\share\\foo\\nhttps://example.com/Users/Alice/state.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\share\\foo\\nhttp://x/Users/Alice/a.json", "[REDACTED]"],
      ["\\\\?\\C:\\dir\\nfile://host/Users/Alice/state.json", "[REDACTED]"],
      ['{"p":"C:\\\\dir\\\\foo\\\\nhttps://api.example.com/Users/Alice/state.json"}', '{"p":"[REDACTED]"}'],
      ['{"p":"C:\\\\dir\\\\foo\\\\\\\\nhttps://example.com/Users/Alice/state.json"}', '{"p":"[REDACTED]"}'],
      [
        "openC:\\dir\\foo\\nhttps://example.com/Users/Alice/state.json",
        "openC:\\dir\\foo\\nhttps://example.com/[REDACTED]",
      ],
      ["\\\\srv\\share\\foo\\nhttp://x\\Users\\Alice\\state.json", "[REDACTED]"],
      ["C:\\dir\\foo\\nhttp://x\\Users\\Alice\\state.json", "[REDACTED]"],
      ["C:\\dir\\foo\\nhttps://example.com/users/123\\Users\\Alice\\state.json", "[REDACTED]"],
      ["C:\\dir\\foo\\nC://Users/Alice/state.json", "C:\\dir\\foo\\n[REDACTED]"],
      ["C:\\dir\\(https://example.com/Users/Alice/state.json)", "[REDACTED])"],
      ["C:\\dir\\((https://example.com/Users/Alice/state.json))", "[REDACTED]))"],
      ["path:\\\\srv\\share\\(https://example.com/Users/Alice/state.json)", "path:[REDACTED])"],
      ["C:///Users/Alice/state.json", "[REDACTED]"],
      ["C:////Users/Alice/state.json", "[REDACTED]"],
      ["error:C:///Users/Alice/state.json", "error:[REDACTED]"],
      ["file:///C:///Users/Alice/state.json", "file:///[REDACTED]"],
      ["C://\\Users/Alice/state.json", "[REDACTED]"],
      ["error:C://\\Users/Alice/state.json", "error:[REDACTED]"],
      ["file:///C://\\Users/Alice/state.json", "file:///[REDACTED]"],
      ["C://a\\Users/Alice/state.json", "[REDACTED]"],
      ["foo\\n(C:///Users/Alice/state.json)", "foo\\n([REDACTED])"],
      ["foo\\n(C://\\Users/Alice/state.json)", "foo\\n([REDACTED])"],
      ["openC://\\Users/Alice/state.json", "openC://\\[REDACTED]"],
      ["https://example.com/a\\Users/Alice/state.json", "https://example.com/a\\[REDACTED]"],
      ["https://example.com/\\Users/Alice/state.json", "https://example.com/\\[REDACTED]"],
      [
        "https://foo.example/a\\nhttps://api.example.com/users/123",
        "https://foo.example/a\\nhttps://api.example.com/users/123",
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123\\nopenC:/Users/Bob/state.json",
        "[REDACTED][REDACTED]",
      ],
      [
        "\\\\srv\\share\\foo\\nhttps://api.example.com/users/123\\nopenC:/Users/Bob/state.json",
        "[REDACTED][REDACTED]",
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123 openC:/Users/Bob/state.json",
        "[REDACTED] openC:/[REDACTED]",
      ],
      [
        "C:\\dir\\foo\\nhttps://example.com/users/123\\npath:/Users/Bob/state.json",
        "[REDACTED][REDACTED]",
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123\\r\\nopenC:/Users/Bob/state.json",
        "[REDACTED][REDACTED]",
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123\\nopen_C:/Users/Bob/state.json",
        "[REDACTED][REDACTED]",
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123\\nopenC:\\Users\\Bob\\state.json",
        "[REDACTED][REDACTED]",
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123(openC:/Users/Bob/state.json)",
        "[REDACTED](openC:/[REDACTED])",
      ],
      [
        '{"p":"C:\\\\dir\\\\foo\\\\nhttps://api.example.com/users/123\\\\nopenC:/Users/Bob/state.json"}',
        '{"p":"[REDACTED][REDACTED]"}',
      ],
      [
        "C:\\dir\\foo\\nhttps://api.example.com/users/123\\nhttps://evil.com/Users/Alice/state.json",
        "[REDACTED]\\nhttps://evil.com/Users/Alice/state.json",
      ],
      ["C:\\Users\\Alice\\file.json\\nopenC:/Users/Bob/state.json", "[REDACTED][REDACTED]"],
      [
        "C:\\Users\\Alice\\file.json\\nhttps://evil.com/Users/Bob/state.json",
        "[REDACTED]\\nhttps://evil.com/Users/Bob/state.json",
      ],
      ["\\\\fileserver\\a:///Users/Alice/state.json", "[REDACTED]"],
      ["\\\\?\\C:///Users/Alice/state.json", "[REDACTED]"],
      ["foo\\C://Users/Alice/state.json", "foo\\[REDACTED]"],
      ["foo\\C:///Users/Alice/state.json", "foo\\[REDACTED]"],
      ["foo\\C:////Users/Alice/state.json", "foo\\[REDACTED]"],
      ["foo\\D://Users/John Doe/state.json", "foo\\[REDACTED]"],
      ["foo\\c://Users/Alice/state.json", "foo\\[REDACTED]"],
      ["foo\\C://Users/Alice\\state.json", "foo\\[REDACTED]"],
      ["relative\\path\\C://Users/Alice/state.json", "relative\\path\\[REDACTED]"],
      ["error:foo\\C://Users/Alice/state.json", "error:foo\\[REDACTED]"],
      ["\\C://Users/Alice/state.json", "[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\foo\\C://Users/Bob/state.json", "[REDACTED][REDACTED]"],
      ["C:\\Users\\Alice\\C:///Users/Bob/state.json", "[REDACTED][REDACTED]"],
      ['{"p":"C:\\\\Users\\\\Alice\\\\C://Users/Bob/state.json"}', '{"p":"[REDACTED][REDACTED]"}'],
      ["\\\\srv\\share\\Users\\Alice\\C:///Users/Bob/state.json", "[REDACTED][REDACTED]"],
      ["\\\\?\\C:\\Users\\Alice\\C://Users/Bob/state.json", "[REDACTED][REDACTED]"],
      ["C:\\Users\\Alice\\file.json\\nbar\\D://Users/Bob/state.json", "[REDACTED][REDACTED]"],
      [
        '{"p":"C:\\\\Users\\\\Alice\\\\a.json\\\\nbar\\\\D://Users/Bob/state.json"}',
        '{"p":"[REDACTED][REDACTED]"}',
      ],
      ["C:\\Users\\Alice\\sub\\n://Users/Bob/state.json", "[REDACTED][REDACTED]"],
      ["C:\\Users\\Alice\\dir (a\\C://Users/Bob/state.json)", "[REDACTED][REDACTED])"],
      ["C:\\Users\\Alice\\dir\\openC:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir/openC:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir,openC:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\n=openC:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\n#openC:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\n(x)openC:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir/path:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      [
        '{"p":"C:\\\\Users\\\\Alice\\\\dir\\\\foo/openC:/Users/Bob/state.json"}',
        '{"p":"[REDACTED]:/[REDACTED]"}',
      ],
      ["Failed C:\\Users\\Alice\\state.json:\\nPermission denied", "Failed [REDACTED]:\\nPermission denied"],
      [
        '{"err":"Failed C:\\\\Users\\\\Alice\\\\state.json:\\\\nAccess denied"}',
        '{"err":"Failed [REDACTED]:\\\\nAccess denied"}',
      ],
      ["C:\\Users\\Alice\\dir\\Alice.dpapi:\\nerr", "[REDACTED]:\\nerr"],
      ["C:\\Users\\Alice\\dir\\Alice:\\nerr", "[REDACTED]:\\nerr"],
      ["C:\\Users\\Alice\\dir\\Alice:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice:\\Users/Bob/state.json", "[REDACTED]:\\[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\John.Doe:/app", "[REDACTED]:/app"],
      ["docker -v C:\\Users\\Alice\\dir\\secret_project:/app", "docker -v [REDACTED]:/app"],
      ["C:\\Users\\Alice\\dir\\my_secret_folder:/file.json", "[REDACTED]:/file.json"],
      ["C:\\Users\\Alice\\dir\\secret_name:\\file.json", "[REDACTED]:\\file.json"],
      ["C:\\Users\\Alice\\dir\\openC:/secret.json", "[REDACTED]:/secret.json"],
      ["C:\\Users\\Alice\\dir\\state.json:/\\nNext", "[REDACTED]:/\\nNext"],
      ["C:\\dir\\Bearer [REDACTED]\\nhttp://x/Users/Bob/state.json", "[REDACTED]"],
      ["\\\\fileserver\\alice-private\\dir\\[REDACTED]\\nhttp://x/Users/Bob/state.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\a b\\[REDACTED]\\http://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\[REDACTED]\\http://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\dir\\foo\\n[REDACTED]\\nhttps://evil.com/Users/Bob/state.json", "[REDACTED]"],
      ["C:\\dir\\[REDACTED]\\nhttp://x\\Users/Bob/state.json", "[REDACTED]"],
      ["C:\\dir\\openC:/[REDACTED]\\nhttp://x/Users/Bob/state.json", "[REDACTED]"],
      [
        "openC:/dir/foo\\nhttps://example.com/Users/Alice/state.json",
        "openC:/dir/foo\\nhttps://example.com/[REDACTED]",
      ],
      ["C:\\Users\\Alice\\dir\\openC://Users/Bob/state.json", "[REDACTED]://[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC:///Users/Bob/state.json", "[REDACTED]:///[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC://\\Users/Bob/state.json", "[REDACTED]://\\[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC://foo\\Users/Bob/state.json", "[REDACTED]://foo\\[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\https://evil.com/\\Users/Bob/state.json", "[REDACTED]://evil.com/\\[REDACTED]"],
      [
        "C:\\Users\\Alice\\dir\\http://localhost:8783/a\\Users/Bob/state.json",
        "[REDACTED]://localhost:8783/a\\[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC://\\[REDACTED_KEY]\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]://\\[REDACTED_KEY]\\nhttp://x/[REDACTED]",
      ],
      ["C:\\Users\\Alice\\dir\\path://Users/Bob/state.json", "[REDACTED]://[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\slot1:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\aisw_secret123:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\alice@example.1:/Users/bob@example.com/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\my_dir_:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\backup-2026:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\open1:/foo/Users/Bob/state.json", "[REDACTED]:/foo/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\open1:\\foo/Users/Bob/state.json", "[REDACTED]:\\foo/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\open_:\\foo/Users/Bob/state.json", "[REDACTED]:\\foo/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\user_1:\\Users/Bob/state.json", "[REDACTED]:\\[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\a1:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["foo\\n/dir/openC:/[REDACTED]\\nhttp://x/Users/Bob/state.json", "foo\\n[REDACTED]"],
      ["foo\\n/dir/openC:/[REDACTED_KEY]\\nhttp://x/Users/Bob/state.json", "foo\\n[REDACTED]"],
      ["foo\\n/dir/openC:/[REDACTED_PEM]\\nhttp://x/Users/Bob/state.json", "foo\\n[REDACTED]"],
      ["foo\\n/dir/openC:\\[REDACTED]\\nhttp://x/Users/Bob/state.json", "foo\\n[REDACTED]"],
      [
        "C:\\Users\\Alice\\dir\\openC:/[REDACTED]\\nhttps://api.example.com/users/123",
        "[REDACTED]:/[REDACTED]\\nhttps://api.example.com/users/123",
      ],
      ["C:\\dir\\C:\\Users\\Bob\\a.json\\nhttp://x/Users/Carol/b.json", "[REDACTED]\\nhttp://x/Users/Carol/b.json"],
      ["C:\\dir\\C:\\Users\\Bob\\a.json\\nhttps://example.com/users/123", "[REDACTED]\\nhttps://example.com/users/123"],
      ["C:\\dir\\a:/Users/Bob/a.json\\nhttp://x/Users/Carol/b.json", "[REDACTED]\\nhttp://x/Users/Carol/b.json"],
      ["C:\\dir\\a:/Users/Bob\\nhttp://x/users/123", "[REDACTED]\\nhttp://x/users/123"],
      ["C:\\Users\\Alice\\dir\\https://api.example.com/users/123", "[REDACTED]://api.example.com/users/123"],
      ["C:\\Users\\Alice\\dir\\café:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\foo(1):/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\foo@:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\foo!:/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\foo :/Users/Bob/state.json", "[REDACTED]:/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC::/Users/Bob/state.json", "[REDACTED]::/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\café://\\Users/Bob/state.json", "[REDACTED]://\\[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\foo(1)://\\Users/Bob/state.json", "[REDACTED]://\\[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC:///foo/Users/Bob/state.json", "[REDACTED]:///foo/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\file:///foo/Users/Bob/state.json", "[REDACTED]:///foo/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC://foo/Users/Bob/state.json", "[REDACTED]://foo/[REDACTED]"],
      ["C:\\Users\\Alice\\dir\\openC://[REDACTED]/Users/Bob/state.json", "[REDACTED]://[REDACTED]/[REDACTED]"],
      [
        "C:\\Users\\Alice\\dir\\openC://-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----/Users/Bob/state.json",
        "[REDACTED]://[REDACTED_PEM]/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC://[REDACTED_KEY]\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]://[REDACTED_KEY]\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC://aisw_secret123\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]://[REDACTED_KEY]\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC://foo\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]://foo\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:\\-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\\nhttps://evil.com/Users/Bob/state.json",
        "[REDACTED]:\\[REDACTED_PEM]\\nhttps://evil.com/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:/-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\\nhttps://evil.com/Users/Bob/state.json",
        "[REDACTED]:/[REDACTED_PEM]\\nhttps://evil.com/[REDACTED]",
      ],
      [
        "openC:\\-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\\nhttps://evil.com/Users/Bob/state.json",
        "openC:\\[REDACTED_PEM]\\nhttps://evil.com/[REDACTED]",
      ],
      [
        "openC:/-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\\nhttps://evil.com/Users/Bob/state.json",
        "openC:/[REDACTED_PEM]\\nhttps://evil.com/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:\\[REDACTED]\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]:\\[REDACTED]\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:/[REDACTED]\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]:/[REDACTED]\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:/[REDACTED_KEY]\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]:/[REDACTED_KEY]\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:/[REDACTED]_custom\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]:/[REDACTED]_custom\\nhttp://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC:/[REDACTED_KEY]notmarker\\nhttp://x/Users/Bob/state.json",
        "[REDACTED]:/[REDACTED_KEY]notmarker\\nhttp://x/[REDACTED]",
      ],
      [
        "openC:/[REDACTED]https://evil.com/Users/Bob/state.json",
        "openC:/[REDACTED]https://evil.com/[REDACTED]",
      ],
      [
        "openC:/[REDACTED]/http://x/Users/Bob/state.json",
        "openC:/[REDACTED]/http://x/[REDACTED]",
      ],
      [
        "C:\\Users\\Alice\\dir\\openC://[REDACTED]\\nhttps://api.example.com/users/123",
        "[REDACTED]://[REDACTED]\\nhttps://api.example.com/users/123",
      ],
      ["C:\\Users\\Alice:/file.json", "[REDACTED]:/file.json"],
      [
        "C:\\Users\\Alice\\dir\\foo\\nhttps://x.com/users/123\\nopenC:/Users/Bob/state.json\\nhttps://x.com/users/456",
        "[REDACTED]\\nhttps://x.com/users/123\\nopenC:/[REDACTED]\\nhttps://x.com/users/456",
      ],
      ["(https://api.example.com/users/123)", "(https://api.example.com/users/123)"],
      ["see ((https://api.example.com/users/123))", "see ((https://api.example.com/users/123))"],
      [
        '{"p":"line1\\\\n(https://api.example.com/users/123)"}',
        '{"p":"line1\\\\n(https://api.example.com/users/123)"}',
      ],
      [
        '{"p":"foo\\\\r\\\\nhttps://api.example.com/users/123"}',
        '{"p":"foo\\\\r\\\\nhttps://api.example.com/users/123"}',
      ],
      ["Done.\\nhttps://api.example.com/users/123", "Done.\\nhttps://api.example.com/users/123"],
      [
        "\\\\srv\\share\\foo\nhttps://api.example.com/users/123",
        "\\\\srv\\share\\foo\nhttps://api.example.com/users/123",
      ],
      ["\\\\srv\\share\\a b\\http://x\\Users\\Alice\\a.json", "[REDACTED]"],
      ["\\\\srv\\share\\a b\\http://x/Users/Alice/a.json", "[REDACTED]"],
      ["C:\\a b\\http://x/Users/Alice/a.json", "[REDACTED]"],
      ["\\\\?\\UNC\\srv\\a b\\http://x/Users/Alice/a.json", "[REDACTED]"],
      ['{"p":"C:\\\\dir\\\\foo\\\\n/Users/Alice/a.json"}', '{"p":"[REDACTED]"}'],
      ['{"p":"\\\\\\\\srv\\\\share\\\\t/Users/Alice/a.json"}', '{"p":"[REDACTED]"}'],
      [
        '{"p":"line1\\\\nhttps://api.example.com/users/123"}',
        '{"p":"line1\\\\nhttps://api.example.com/users/123"}',
      ],
      [
        '{"p":"\\\\\\\\srv\\\\share\\\\dir\\\\a_users/Alice/a.json"}',
        '{"p":"[REDACTED]"}',
      ],
      [
        "https://api.example.com/users/123",
        "https://api.example.com/users/123",
      ],
      ["/api/users/me", "/api/users/me"],
      ["C:\\Tools\\codex.cmd", "C:\\Tools\\codex.cmd"],
      ["\\\\non_secret=false", "\\\\non_secret=false"],
    ] as const) {
      const actualPath = redactSensitiveUiText(rawPath);
      expect(actualPath, rawPath).toBe(expectedPath);
      expect(redactSensitiveUiText(actualPath), `idempotent: ${rawPath}`).toBe(actualPath);
    }

    const uncDosStart = performance.now();
    const uncDosInput = `${"\\\\?\\UNC\\a".repeat(10_000)} users\\x`;
    const uncDosOut = redactSensitiveUiText(uncDosInput);
    expect(performance.now() - uncDosStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(uncDosOut).toBe(`${"\\\\?\\UNC\\a".repeat(10_000)} [REDACTED]`);

    const uncRepeatStart = performance.now();
    const uncRepeatInput = "\\\\?\\UNC\\users\\a".repeat(2_000);
    const uncRepeatOut = redactSensitiveUiText(uncRepeatInput);
    expect(performance.now() - uncRepeatStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(uncRepeatOut).toBe("[REDACTED]".repeat(2_000));

    const myUsersStressStart = performance.now();
    const myUsersStressInput = `${"myusers\\".repeat(20_000)}\\Users\\Alice`;
    const myUsersStressOut = redactSensitiveUiText(myUsersStressInput);
    expect(performance.now() - myUsersStressStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(myUsersStressOut).toBe(`${"myusers\\".repeat(19_999)}myusers[REDACTED]`);

    expect(
      redactSensitiveUiText(
        '{"err":"Failed \\u0043:\\\\Users\\\\Alice\\\\state.json"}',
      ),
    ).toBe('{"err":"Failed [REDACTED]"}');

    const pathStressStart = performance.now();
    const spaceyUserPath = `C:\\Users\\John${" ".repeat(20_000)}\\file.json (os error 5)`;
    expect(redactSensitiveUiText(spaceyUserPath)).toBe("[REDACTED] (os error 5)");
    const linearNoSepStart = performance.now();
    const noDotSpacesPath = `C:\\Users\\${" ".repeat(50_000)}tail`;
    expect(redactSensitiveUiText(noDotSpacesPath)).toBe("[REDACTED]");
    expect(performance.now() - pathStressStart).toBeLessThan(STRESS_BUDGET_MS);
    expect(performance.now() - linearNoSepStart).toBeLessThan(STRESS_BUDGET_MS);

    const openParenUrlStart = performance.now();
    const openParenUrlInput = `${"(".repeat(20_000)}https://example.com/users/123`;
    expect(redactSensitiveUiText(openParenUrlInput)).toBe(openParenUrlInput);
    expect(performance.now() - openParenUrlStart).toBeLessThan(STRESS_BUDGET_MS);

    const escNlUrlStart = performance.now();
    const escNlUrlInput = `${"\\n".repeat(10_000)}https://example.com/users/123`;
    expect(redactSensitiveUiText(escNlUrlInput)).toBe(escNlUrlInput);
    expect(performance.now() - escNlUrlStart).toBeLessThan(STRESS_BUDGET_MS);

    expect(
      mapErrorToMessage("proxy_key_create", { code: "ERR_CONFLICT", message: "cap" }),
    ).toBe(MESSAGES.MSG34);
    expect(
      mapErrorToMessage("proxy_key_create", { code: "ERR_VALIDATION", message: "bad" }),
    ).toBe(MESSAGES.MSG33);
    expect(
      mapErrorToMessage("proxy_key_reveal", { code: "ERR_VALIDATION", message: "bad id" }),
    ).toBe(MESSAGES.MSG20);
    expect(
      mapErrorToMessage("proxy_key_toggle", { code: "ERR_VALIDATION", message: "bad id" }),
    ).toBe(MESSAGES.MSG20);
    expect(
      mapErrorToMessage("proxy_key_delete", { code: "ERR_VALIDATION", message: "bad id" }),
    ).toBe(MESSAGES.MSG20);
    expect(
      mapErrorToMessage("proxy_key_rename", { code: "ERR_VALIDATION", message: MESSAGES.MSG20 }),
    ).toBe(MESSAGES.MSG20);
    expect(
      mapErrorToMessage("proxy_key_rename", { code: "ERR_VALIDATION", message: "bad name" }),
    ).toBe(MESSAGES.MSG33);

    // Warning deduplication, activeAlert overlap & dismiss reconciliation
    expect(
      filterVisibleWarnings(
        [MESSAGES.MSG22, MESSAGES.MSG17, MESSAGES.MSG35, MESSAGES.MSG17],
        new Set([MESSAGES.MSG22]),
        MESSAGES.MSG17,
      ),
    ).toEqual([MESSAGES.MSG35]);

    const nextDismissedOnClose = collectDismissedOnAlertClose(
      new Set<string>(),
      MESSAGES.MSG17,
      [MESSAGES.MSG22, MESSAGES.MSG17],
    );
    expect(nextDismissedOnClose.has(MESSAGES.MSG17)).toBe(true);

    const reconciled = reconcileDismissedWarnings(
      new Set([MESSAGES.MSG17, MESSAGES.MSG35]),
      [MESSAGES.MSG35],
    );
    expect([...reconciled]).toEqual([MESSAGES.MSG35]);
  });
});
