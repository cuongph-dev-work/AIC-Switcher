import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildUsageRange,
  createStaleRequestGuard,
  formatDeltaPp,
  formatDataAge,
  formatDurationMs,
  formatOpsCounter,
  formatOpsPercent,
  formatSignedOpsCounter,
  formatSlotLabel,
  mapOpsErrorToMessage,
  splitTodayRuns,
} from "./opsFormat";
import {
  createEmptyScheduleRule,
  normalizeScheduleRulesForSave,
  validateRevisionCounter,
  validateScheduleRules,
  validateScheduleTime,
  validateUsageModel,
  validateUsageRange,
} from "./opsValidation";
import type { ScheduleRule, WakeupRun } from "../types";

describe("opsFormat", () => {
  afterEach(() => {
    vi.useRealTimers();
  });
  it("distinguishes missing null values from genuine zeros and preserves large decimal integers", () => {
    expect(formatOpsCounter(null)).toBe("—");
    expect(formatOpsCounter(undefined)).toBe("—");
    expect(formatOpsCounter(0)).toBe("0");
    expect(formatOpsCounter("0")).toBe("0");
    expect(formatOpsCounter("9007199254740993")).toBe("9,007,199,254,740,993");

    expect(formatSignedOpsCounter(7000)).toBe("+7,000");
    expect(formatSignedOpsCounter("-9007199254740995")).toBe("-9,007,199,254,740,995");
    expect(formatSignedOpsCounter(0)).toBe("0");
    expect(formatSignedOpsCounter(null)).toBe("—");

    expect(formatOpsPercent(null)).toBe("—");
    expect(formatOpsPercent(0)).toBe("0.0%");
    expect(formatOpsPercent((90 / 110) * 100)).toBe("81.8%");

    expect(formatDeltaPp(-60)).toBe("-60.0 pp");
    expect(formatDeltaPp(null)).toBe("—");

    expect(formatDurationMs(null)).toBe("—");
    expect(formatDurationMs(0)).toBe("0 ms");
    expect(formatDurationMs(1450)).toBe("1.45 s");
  });

  it("maps standard backend error codes to Vietnamese copy without leaking internals", () => {
    expect(mapOpsErrorToMessage({ code: "ERR_VALIDATION", message: "raw bad input" })).toBe(
      "Kiểm tra dữ liệu đã chọn.",
    );
    expect(mapOpsErrorToMessage({ code: "ERR_UNAUTHORIZED", message: "bad origin" })).toBe(
      "Cửa sổ này không được phép.",
    );
    expect(mapOpsErrorToMessage({ code: "ERR_NOT_FOUND", message: "missing" })).toBe(
      "Mục không còn tồn tại.",
    );
    expect(mapOpsErrorToMessage({ code: "ERR_CONFLICT", message: "rev mismatch" })).toBe(
      "Dữ liệu đã thay đổi hoặc tác vụ đang chạy.",
    );
    expect(mapOpsErrorToMessage({ code: "ERR_INVALID_STATE", message: "expired" })).toBe(
      "Thao tác không khả dụng.",
    );
  });

  it("separates yesterday 23:59 retryable runs after midnight and drops yesterday expired runs", () => {
    const runs: WakeupRun[] = [
      {
        id: "run-yesterday-retryable",
        ruleId: "rule-1",
        accountId: "cdx_1",
        dueAt: "2026-12-16T23:59:00Z",
        status: "failed",
        reason: "preflight",
        retryable: true,
        sentAt: null,
        finishedAt: "2026-12-16T23:59:05Z",
      },
      {
        id: "run-yesterday-expired",
        ruleId: "rule-1",
        accountId: "cdx_1",
        dueAt: "2026-12-16T22:00:00Z",
        status: "failed",
        reason: "expired",
        retryable: false,
        sentAt: null,
        finishedAt: "2026-12-16T22:05:01Z",
      },
      {
        id: "run-today",
        ruleId: "rule-1",
        accountId: "cdx_1",
        dueAt: "2026-12-17T08:00:00Z",
        status: "confirmed",
        reason: null,
        retryable: false,
        sentAt: "2026-12-17T08:00:01Z",
        finishedAt: "2026-12-17T08:00:03Z",
      },
    ];

    const split = splitTodayRuns(runs, "2026-12-17", "UTC");
    expect(split.todayRuns.map((r) => r.id)).toEqual(["run-today"]);
    expect(split.yesterdayRetryableRuns.map((r) => r.id)).toEqual(["run-yesterday-retryable"]);
  });

  it("ignores stale responses when newer filter sequence starts", () => {
    const guard = createStaleRequestGuard();
    const first = guard.next();
    const second = guard.next();
    expect(guard.isCurrent(first)).toBe(false);
    expect(guard.isCurrent(second)).toBe(true);
    guard.invalidate();
    expect(guard.isCurrent(second)).toBe(false);
  });

  it("formats deleted slots consistently as Slot đã xóa", () => {
    const map = new Map<string, string>([["cdx_1", "Work Pro"]]);
    expect(formatSlotLabel("cdx_1", map)).toBe("Work Pro");
    expect(formatSlotLabel("cdx_deleted", map)).toBe("Slot đã xóa");
    expect(formatSlotLabel(null, map)).toBe("—");
  });

  it("converts custom local date ranges with inclusive end date into UTC half-open [from, to)", () => {
    const range = buildUsageRange("custom", "2026-12-01", "2026-12-01");
    expect(validateUsageRange(range.from, range.to)).toEqual({ ok: true });
    expect(Date.parse(range.to) - Date.parse(range.from)).toBe(86_400_000);
  });
});

describe("opsValidation", () => {
  const validSlots = new Set(["default-codex", "cdx_a1b2c3d4"]);

  it("creates disabled initial schedule rules by default", () => {
    const rule = createEmptyScheduleRule("default-codex");
    expect(rule.enabled).toBe(false);
    expect(rule.days.length).toBeGreaterThan(0);
    expect(validateScheduleRules([rule], validSlots)).toEqual({ ok: true });
  });

  it("rejects duplicate slot × day × time even when disabled", () => {
    const base: ScheduleRule = {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000001",
      accountId: "cdx_a1b2c3d4",
      enabled: false,
      days: [1, 3],
      time: "08:30",
    };
    const dup: ScheduleRule = {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000002",
      accountId: "cdx_a1b2c3d4",
      enabled: false,
      days: [3],
      time: "08:30",
    };
    const res = validateScheduleRules([base, dup], validSlots);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.fieldSelector).toBe(
        '[data-testid="schedule-time-8c2f4f0e-4d5a-4b11-9b34-000000000002"]',
      );
    }
  });

  it("enforces edge boundaries (empty days, duplicate day, day 0/8, duplicate id, whitespace time, max 100)", () => {
    const emptyDays = validateScheduleRules(
      [
        {
          id: "id-empty",
          accountId: "default-codex",
          enabled: false,
          days: [],
          time: "09:00",
        },
      ],
      validSlots,
    );
    expect(emptyDays).toMatchObject({
      ok: false,
      fieldSelector: '[data-testid="schedule-days-id-empty"] button',
    });

    const dupDayInRule = validateScheduleRules(
      [
        {
          id: "id-dup-day",
          accountId: "default-codex",
          enabled: false,
          days: [2, 2],
          time: "09:00",
        },
      ],
      validSlots,
    );
    expect(dupDayInRule).toMatchObject({
      ok: false,
      fieldSelector: '[data-testid="schedule-days-id-dup-day"] button',
    });

    for (const badDay of [0, 8]) {
      expect(
        validateScheduleRules(
          [
            {
              id: `id-bad-${badDay}`,
              accountId: "default-codex",
              enabled: false,
              days: [badDay],
              time: "09:00",
            },
          ],
          validSlots,
        ).ok,
      ).toBe(false);
    }

    const dupRuleId = validateScheduleRules(
      [
        {
          id: "same-id",
          accountId: "default-codex",
          enabled: false,
          days: [1],
          time: "09:00",
        },
        {
          id: "same-id",
          accountId: "cdx_a1b2c3d4",
          enabled: false,
          days: [2],
          time: "10:00",
        },
      ],
      validSlots,
    );
    expect(dupRuleId.ok).toBe(false);

    const paddedTime: ScheduleRule = {
      id: "id-trimmed",
      accountId: "default-codex",
      enabled: false,
      days: [1],
      time: " 09:00 ",
    };
    expect(validateScheduleRules([paddedTime], validSlots)).toEqual({ ok: true });
    expect(normalizeScheduleRulesForSave([paddedTime])[0]?.time).toBe("09:00");

    expect(
      validateScheduleRules(
        [
          {
            id: "id-bad-time",
            accountId: "default-codex",
            enabled: false,
            days: [1],
            time: "24:00",
          },
        ],
        validSlots,
      ).ok,
    ).toBe(false);

    const tooMany: ScheduleRule[] = Array.from({ length: 101 }, (_, i) => ({
      id: `rule-${i}`,
      accountId: i < 60 ? "default-codex" : "cdx_a1b2c3d4",
      enabled: false,
      days: [1],
      time: `${String(Math.floor(i / 60)).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}`,
    }));
    expect(validateScheduleRules(tooMany, validSlots)).toMatchObject({
      ok: false,
      fieldSelector: '[data-testid="schedule-save"]',
    });
  });

  it("rejects usage range <= 0 or > 31 days and validates observed models", () => {
    expect(validateUsageRange("2026-12-10T00:00:00Z", "2026-12-10T00:00:00Z").ok).toBe(false);
    expect(validateUsageRange("2026-11-01T00:00:00Z", "2026-12-03T00:00:00Z").ok).toBe(false);
    expect(validateUsageRange("2026-11-01T00:00:00Z", "2026-12-02T00:00:00Z").ok).toBe(true);

    expect(validateUsageModel("gpt-5.3-codex", ["gpt-5.3-codex"])).toEqual({
      ok: true,
      value: "gpt-5.3-codex",
    });
    expect(validateUsageModel("unknown", ["gpt-5.3-codex"])).toEqual({
      ok: true,
      value: "unknown",
    });
    expect(validateUsageModel("arbitrary-user-input", ["gpt-5.3-codex"]).ok).toBe(false);

    // Non-existent calendar dates must not roll over into next month
    expect(buildUsageRange("custom", "2026-02-31", "2026-03-01")).toEqual({
      from: "invalid",
      to: "invalid",
    });

    // Reject CSS selector injection or delimiter characters in rule.id
    for (const unsafeId of ['rule"]', "a\\b", "rule id", "rule\nline"]) {
      expect(
        validateScheduleRules(
          [
            {
              id: unsafeId,
              accountId: "default-codex",
              enabled: false,
              days: [1],
              time: "09:00",
            },
          ],
          validSlots,
        ),
      ).toMatchObject({
        ok: false,
        fieldSelector: '[data-testid="schedule-save"]',
        ruleId: undefined,
      });
    }

    // Deterministic formatDataAge boundary & NaN fallback assertions
    vi.useFakeTimers();
    const frozenNow = Date.parse("2026-12-17T10:30:00Z");
    vi.setSystemTime(frozenNow);

    expect(formatDataAge(null, frozenNow)).toEqual({
      label: "Chưa có mẫu",
      stale: true,
    });
    expect(formatDataAge("not-a-date", frozenNow)).toEqual({
      label: "Không rõ",
      stale: true,
    });
    expect(formatDataAge("2026-12-17T10:29:15Z", frozenNow)).toEqual({
      label: "vừa xong",
      stale: false,
    });
    expect(formatDataAge("2026-12-17T10:21:00Z", frozenNow)).toEqual({
      label: "9 phút trước",
      stale: false,
    });
    expect(formatDataAge("2026-12-17T10:20:00Z", frozenNow)).toEqual({
      label: "10 phút trước",
      stale: true,
    });
    expect(formatDataAge("2026-12-17T08:00:00Z", frozenNow)).toEqual({
      label: "2 giờ trước",
      stale: true,
    });
    expect(formatDataAge("2026-12-17T10:35:00Z", frozenNow)).toEqual({
      label: "vừa xong",
      stale: false,
    });
    expect(formatDataAge("2026-12-17T08:00:00Z", Number.NaN)).toEqual({
      label: "2 giờ trước",
      stale: true,
    });

    // Runtime coercion guards for non-string rule.id / time and non-array days
    expect(
      validateScheduleRules(
        [
          {
            id: 123 as unknown as string,
            accountId: "default-codex",
            enabled: false,
            days: [1],
            time: "09:00",
          },
        ],
        validSlots,
      ),
    ).toMatchObject({
      ok: false,
      fieldSelector: '[data-testid="schedule-save"]',
      ruleId: undefined,
    });

    const coerced = normalizeScheduleRulesForSave([
      {
        id: "r1",
        accountId: "default-codex",
        enabled: false,
        days: "1,2" as unknown as number[],
        time: 900 as unknown as string,
      },
      null as unknown as ReturnType<typeof createEmptyScheduleRule>,
    ]);
    expect(coerced[0]).toMatchObject({ days: [], time: "" });
    expect(coerced[1]).toMatchObject({ id: "", accountId: "", enabled: false, days: [], time: "" });
    expect(validateScheduleRules(coerced, validSlots).ok).toBe(false);

    expect(validateScheduleTime(900 as unknown as string)).toBe(false);
    expect(validateScheduleTime(null as unknown as string)).toBe(false);
    expect(validateScheduleRules(null as unknown as [], validSlots).ok).toBe(false);
    expect(validateScheduleRules([null as unknown as ReturnType<typeof createEmptyScheduleRule>], validSlots).ok).toBe(false);
    expect(
      validateScheduleRules(
        [
          {
            ...createEmptyScheduleRule("default-codex"),
            enabled: "true" as unknown as boolean,
          },
        ],
        validSlots,
      ).ok,
    ).toBe(false);
    expect(
      validateScheduleRules(
        [
          {
            ...createEmptyScheduleRule("default-codex"),
            time: 900 as unknown as string,
          },
        ],
        validSlots,
      ).ok,
    ).toBe(false);
    expect(validateRevisionCounter([42] as unknown as string)).toBe(false);
    expect(validateRevisionCounter({} as unknown as string)).toBe(false);
    expect(validateUsageRange(123 as unknown as string, "2026-12-17T10:00:00Z").ok).toBe(false);
    expect(validateUsageModel(123 as unknown as string, ["gpt-5.4"]).ok).toBe(false);

    const sparseDays: number[] = [];
    sparseDays[0] = 1;
    sparseDays[2] = 3;
    expect(
      validateScheduleRules(
        [
          {
            ...createEmptyScheduleRule("default-codex"),
            days: sparseDays,
          },
        ],
        validSlots,
      ).ok,
    ).toBe(false);
  });
});
