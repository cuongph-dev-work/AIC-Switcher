import type { OpsCounter, ScheduleRule } from "../types";

export type OpsValidationResult =
  | { ok: true }
  | { ok: false; message: string; fieldSelector: string; ruleId?: string };

const TIME_24H_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
const MAX_SCHEDULE_RULES = 100;
const MAX_USAGE_RANGE_MS = 31 * 86_400_000;
const SAFE_RULE_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

export function generateOpsUuid(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function createEmptyScheduleRule(accountId: string): ScheduleRule {
  return {
    id: generateOpsUuid(),
    accountId,
    enabled: false,
    days: [1, 2, 3, 4, 5],
    time: "09:00",
  };
}

export function validateScheduleTime(time: string): boolean {
  if (typeof time !== "string") {
    return false;
  }
  return TIME_24H_RE.test(time.trim());
}

export function validateRevisionCounter(rev: OpsCounter): boolean {
  if (typeof rev === "number") {
    return Number.isInteger(rev) && rev >= 0 && rev <= Number.MAX_SAFE_INTEGER;
  }
  if (typeof rev !== "string") {
    return false;
  }
  return /^\d+$/.test(rev);
}

function hasInvalidScheduleDays(days: readonly unknown[]): boolean {
  for (let idx = 0; idx < days.length; idx += 1) {
    if (!(idx in days)) {
      return true;
    }
    const day = days[idx];
    if (typeof day !== "number" || !Number.isInteger(day) || day < 1 || day > 7) {
      return true;
    }
  }
  return false;
}

export function normalizeScheduleRulesForSave(
  rules: readonly ScheduleRule[],
): ScheduleRule[] {
  if (!Array.isArray(rules as unknown)) return [];
  return rules.map((rule) => {
    if (!rule || typeof rule !== "object") {
      return {
        id: "",
        accountId: "",
        enabled: false,
        days: [],
        time: "",
      };
    }
    return {
      id: rule.id,
      accountId: rule.accountId,
      enabled: rule.enabled,
      days: Array.isArray(rule.days as unknown) ? [...rule.days] : [],
      time: typeof rule.time === "string" ? rule.time.trim() : "",
    };
  });
}

export function validateScheduleRules(
  rules: readonly ScheduleRule[],
  validAccountIds: ReadonlySet<string>,
): OpsValidationResult {
  if (!Array.isArray(rules as unknown)) {
    return {
      ok: false,
      message: "Danh sách lịch không hợp lệ.",
      fieldSelector: '[data-testid="schedule-save"]',
    };
  }
  if (rules.length > MAX_SCHEDULE_RULES) {
    return {
      ok: false,
      message: `Tối đa ${MAX_SCHEDULE_RULES} lịch đánh thức.`,
      fieldSelector: '[data-testid="schedule-save"]',
    };
  }

  const seenIds = new Set<string>();
  const seenOccurrences = new Set<string>();

  for (const rule of rules) {
    if (
      !rule ||
      typeof rule !== "object" ||
      typeof rule.id !== "string" ||
      !rule.id ||
      !SAFE_RULE_ID_REGEX.test(rule.id) ||
      seenIds.has(rule.id)
    ) {
      return {
        ok: false,
        message: "Mã lịch không hợp lệ hoặc bị trùng.",
        fieldSelector: '[data-testid="schedule-save"]',
        ruleId: undefined,
      };
    }
    seenIds.add(rule.id);

    if (typeof rule.enabled !== "boolean") {
      return {
        ok: false,
        message: "Trạng thái bật/tắt của lịch không hợp lệ.",
        fieldSelector: '[data-testid="schedule-save"]',
        ruleId: rule.id,
      };
    }

    if (
      typeof rule.accountId !== "string" ||
      !rule.accountId ||
      !validAccountIds.has(rule.accountId)
    ) {
      return {
        ok: false,
        message: "Mỗi lịch phải chọn một slot Codex hiện có.",
        fieldSelector: `[data-testid="schedule-slot-${rule.id}"]`,
        ruleId: rule.id,
      };
    }

    if (
      !Array.isArray(rule.days as unknown) ||
      rule.days.length === 0 ||
      hasInvalidScheduleDays(rule.days)
    ) {
      return {
        ok: false,
        message: "Chọn ít nhất một thứ trong tuần (Thứ 2 đến Chủ nhật).",
        fieldSelector: `[data-testid="schedule-days-${rule.id}"] button`,
        ruleId: rule.id,
      };
    }

    if (!validateScheduleTime(rule.time)) {
      return {
        ok: false,
        message: "Giờ hẹn phải theo định dạng 24h HH:mm (00:00 đến 23:59).",
        fieldSelector: `[data-testid="schedule-time-${rule.id}"]`,
        ruleId: rule.id,
      };
    }

    const normalizedTime = rule.time.trim();
    const daysSeenInRule = new Set<number>();
    for (const day of rule.days) {
      if (daysSeenInRule.has(day)) {
        return {
          ok: false,
          message: "Không được chọn trùng thứ trong cùng một lịch.",
          fieldSelector: `[data-testid="schedule-days-${rule.id}"] button`,
          ruleId: rule.id,
        };
      }
      daysSeenInRule.add(day);

      const occKey = `${rule.accountId}|${day}|${normalizedTime}`;
      if (seenOccurrences.has(occKey)) {
        return {
          ok: false,
          message: "Không được trùng slot, thứ và phút (kể cả khi lịch đang tắt).",
          fieldSelector: `[data-testid="schedule-time-${rule.id}"]`,
          ruleId: rule.id,
        };
      }
      seenOccurrences.add(occKey);
    }
  }

  return { ok: true };
}

export function validateUsageRange(fromIso: string, toIso: string): OpsValidationResult {
  if (typeof fromIso !== "string" || typeof toIso !== "string") {
    return {
      ok: false,
      message: "Khoảng thời gian Usage phải dương (mốc bắt đầu trước mốc kết thúc).",
      fieldSelector: '[data-testid="usage-range-start"]',
    };
  }
  const fromMs = Date.parse(fromIso);
  const toMs = Date.parse(toIso);
  if (Number.isNaN(fromMs) || Number.isNaN(toMs) || fromMs >= toMs) {
    return {
      ok: false,
      message: "Khoảng thời gian Usage phải dương (mốc bắt đầu trước mốc kết thúc).",
      fieldSelector: '[data-testid="usage-range-start"]',
    };
  }
  if (toMs - fromMs > MAX_USAGE_RANGE_MS) {
    return {
      ok: false,
      message: "Khoảng thời gian Usage tối đa 31 ngày.",
      fieldSelector: '[data-testid="usage-range-end"]',
    };
  }
  return { ok: true };
}

export function validateUsageModel(
  model: string | null | undefined,
  observedModels: readonly string[],
): { ok: true; value: string | null } | { ok: false; message: string; fieldSelector: string } {
  if (model === null || model === undefined) {
    return { ok: true, value: null };
  }
  if (typeof model !== "string") {
    return {
      ok: false,
      message: "Chỉ chọn model đã ghi nhận trong danh sách hoặc unknown.",
      fieldSelector: '[data-testid="usage-model"]',
    };
  }
  const trimmed = model.trim();
  if (trimmed === "") {
    return { ok: true, value: null };
  }
  if (trimmed === "unknown" || (Array.isArray(observedModels) && observedModels.includes(trimmed))) {
    return { ok: true, value: trimmed };
  }
  return {
    ok: false,
    message: "Chỉ chọn model đã ghi nhận trong danh sách hoặc unknown.",
    fieldSelector: '[data-testid="usage-model"]',
  };
}
