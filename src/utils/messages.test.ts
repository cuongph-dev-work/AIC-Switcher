import { describe, expect, it } from "vitest";
import { normalizeErrorPayload } from "../tauri";
import {
  MESSAGES,
  filterVisibleWarnings,
  formatFailoverToast,
  formatMsg,
  formatPrimeNowError,
  getDefaultUpstreamError,
  getProxyStatusMeta,
  mapErrorToMessage,
  redactSensitiveUiText,
  shouldShowProxyStartButton,
} from "./messages";
import { getAgyRowStatus } from "./quota";

describe("message catalog, error mapping, and edge helpers", () => {
  it("contains all MSG01..MSG32 messages and interpolates placeholders", () => {
    expect(Object.keys(MESSAGES)).toHaveLength(32);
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
    expect(performance.now() - redosStart).toBeLessThan(250);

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

    // Step 2.2 security redaction hardening checks:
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
    expect(performance.now() - cookieStressStart).toBeLessThan(250);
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
});
