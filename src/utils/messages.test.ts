import { describe, expect, it } from "vitest";
import { normalizeErrorPayload } from "../tauri";
import {
  MESSAGES,
  filterVisibleWarnings,
  formatFailoverToast,
  formatMsg,
  formatPrimeNowError,
  mapErrorToMessage,
  shouldShowProxyStartButton,
} from "./messages";

describe("message catalog, error mapping, and edge helpers", () => {
  it("contains all MSG01..MSG29 messages and interpolates placeholders", () => {
    expect(Object.keys(MESSAGES)).toHaveLength(29);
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

    expect(normalizeErrorPayload("Plain failure")).toEqual({
      code: "ERR_UPSTREAM",
      message: "Plain failure",
    });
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
  });
});
