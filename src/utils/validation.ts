import type { CodexAccount, FailoverThreshold } from "../types";
import { MESSAGES } from "./messages";

export type ValidationResult<T = string> =
  | { ok: true; value: T }
  | { ok: false; message: string };

const CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F-\u009F]/;
const DIGITS_ONLY_REGEX = /^\d+$/;

export const MAX_PROXY_EXTRA_KEYS = 20;

export function validateAccountName(raw: string): ValidationResult<string> {
  if (CONTROL_CHAR_REGEX.test(raw)) {
    return { ok: false, message: MESSAGES.MSG01 };
  }
  const trimmed = raw.trim();
  const charLen = [...trimmed].length;
  if (charLen < 1 || charLen > 64) {
    return { ok: false, message: MESSAGES.MSG01 };
  }
  return { ok: true, value: trimmed };
}

export function validateProxyKeyName(raw: string): ValidationResult<string> {
  if (CONTROL_CHAR_REGEX.test(raw)) {
    return { ok: false, message: MESSAGES.MSG33 };
  }
  const trimmed = raw.trim();
  const charLen = [...trimmed].length;
  if (charLen < 1 || charLen > 64) {
    return { ok: false, message: MESSAGES.MSG33 };
  }
  return { ok: true, value: trimmed };
}

function parseStrictInt(raw: string | number): number | null {
  if (typeof raw === "number") {
    return Number.isInteger(raw) ? raw : null;
  }
  const trimmed = raw.trim();
  if (!DIGITS_ONLY_REGEX.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function validateWeeklyThreshold(
  raw: string | number,
): ValidationResult<number> {
  const num = parseStrictInt(raw);
  if (num === null || num < 1 || num > 99) {
    return { ok: false, message: MESSAGES.MSG02 };
  }
  return { ok: true, value: num };
}

export function validateFailoverPct(
  val: number,
): ValidationResult<FailoverThreshold> {
  if (val === 10 || val === 5 || val === 0) {
    return { ok: true, value: val };
  }
  return { ok: false, message: MESSAGES.MSG03 };
}

export function validatePoolEnable(
  account: Pick<CodexAccount, "state" | "weeklyLock">,
): { ok: true } | { ok: false; message: string } {
  if (
    account.state === "needs-login" ||
    Boolean(account.weeklyLock?.enabled && account.weeklyLock.locked)
  ) {
    return { ok: false, message: MESSAGES.MSG04 };
  }
  return { ok: true };
}

export function validateProxyPort(raw: string | number): ValidationResult<number> {
  const port = parseStrictInt(raw);
  if (port === null || port < 1024 || port > 65535) {
    return { ok: false, message: MESSAGES.MSG14 };
  }
  return { ok: true, value: port };
}

export function validateProxyMaxBodyMb(
  raw: string | number,
): ValidationResult<number> {
  const mb = parseStrictInt(raw);
  if (mb === null || mb < 2 || mb > 256) {
    return { ok: false, message: MESSAGES.MSG29 };
  }
  return { ok: true, value: mb };
}
