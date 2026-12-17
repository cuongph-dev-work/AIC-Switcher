import type {
  AntigravityAccount,
  AntigravityBucketGroup,
  AntigravityBucketGroupId,
  CodexAccount,
  ProxyConfig,
  ProxyStatus,
  QuotaWindow,
  WeeklyLock,
} from "../types";
import { redactSensitiveUiText } from "./messages";

export type QuotaTone = "empty" | "locked" | "safe" | "slate" | "amber" | "critical";

export interface QuotaPresentation {
  tone: QuotaTone;
  fillColor: string;
  textColor: string;
  label: string;
  barPct: number;
}

export type CodexRowStatusKind =
  | "needs-login"
  | "weekly-lock"
  | "cooling-down"
  | "errored"
  | "exhausted"
  | "serving"
  | "paused"
  | "standby"
  | "ready";

export type CodexRowTone = "critical" | "amber" | "pine" | "muted";

export type TrayGlyph =
  | "alert-red"
  | "lock"
  | "dot-amber"
  | "alert-amber"
  | "dot-red"
  | "check-green"
  | "dot-gray";

export interface CodexRowStatus {
  level: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
  kind: CodexRowStatusKind;
  label: string;
  tone: CodexRowTone;
  poolDisabled: boolean;
  trayGlyph: TrayGlyph;
  resetCreditsCount?: number;
}

const COLOR_WELL = "#EAECEF";
const COLOR_LOCKED = "#9AA3B0";
const COLOR_SAFE = "#148568";
const COLOR_SLATE = "#4E5763";
const COLOR_AMBER_FILL = "#C2610C";
const COLOR_AMBER_TEXT = "#B45309";
const COLOR_CRITICAL_FILL = "#DC2626";
const COLOR_CRITICAL_TEXT = "#C53030";
const COLOR_INK_PRIMARY = "#121519";
const COLOR_INK_SECONDARY = "#2A303A";
const COLOR_INK_MUTED = "#5B6472";

function clampPct(pct: number): number {
  return Math.max(0, Math.min(100, pct));
}

export function formatRemainingPct(
  remainingPct: number | null | undefined,
  hasError: boolean,
): string {
  if (remainingPct == null || Number.isNaN(remainingPct)) {
    return "—";
  }
  const rounded = Math.round(clampPct(remainingPct));
  return hasError ? `~${rounded}%` : `${rounded}%`;
}

function emptyPresentation(): QuotaPresentation {
  return {
    tone: "empty",
    fillColor: COLOR_WELL,
    textColor: COLOR_INK_MUTED,
    label: "—",
    barPct: 0,
  };
}

export function codexFiveHourTone(
  remainingPct: number | null | undefined,
  failoverRemainingPct: number,
  weeklyLocked: boolean,
  hasError = false,
): QuotaPresentation {
  if (weeklyLocked) {
    const valid = remainingPct != null && !Number.isNaN(remainingPct);
    return {
      tone: "locked",
      fillColor: COLOR_LOCKED,
      textColor: COLOR_INK_MUTED,
      label: formatRemainingPct(remainingPct, hasError),
      barPct: valid ? clampPct(remainingPct) : 0,
    };
  }
  if (remainingPct == null || Number.isNaN(remainingPct)) {
    return emptyPresentation();
  }
  const barPct = clampPct(remainingPct);
  const label = formatRemainingPct(remainingPct, hasError);
  if (remainingPct <= failoverRemainingPct) {
    return {
      tone: "critical",
      fillColor: COLOR_CRITICAL_FILL,
      textColor: COLOR_CRITICAL_TEXT,
      label,
      barPct,
    };
  }
  if (remainingPct <= 20.0) {
    return {
      tone: "amber",
      fillColor: COLOR_AMBER_FILL,
      textColor: COLOR_AMBER_TEXT,
      label,
      barPct,
    };
  }
  return {
    tone: "safe",
    fillColor: COLOR_SAFE,
    textColor: COLOR_INK_PRIMARY,
    label,
    barPct,
  };
}

export function codexWeeklyTone(
  remainingPct: number | null | undefined,
  weeklyLock: WeeklyLock | null | undefined,
  hasError = false,
): QuotaPresentation {
  if (remainingPct == null || Number.isNaN(remainingPct)) {
    return emptyPresentation();
  }
  const barPct = clampPct(remainingPct);
  const label = formatRemainingPct(remainingPct, hasError);
  const weeklyWarningCutoff = weeklyLock?.enabled
    ? Math.max(weeklyLock.remainingThreshold, 20.0)
    : 20.0;

  if (remainingPct <= weeklyWarningCutoff) {
    return {
      tone: "amber",
      fillColor: COLOR_AMBER_FILL,
      textColor: COLOR_AMBER_TEXT,
      label,
      barPct,
    };
  }
  return {
    tone: "slate",
    fillColor: COLOR_SLATE,
    textColor: COLOR_INK_PRIMARY,
    label,
    barPct,
  };
}

export function agyFiveHourTone(
  remainingPct: number | null | undefined,
  hasError = false,
): QuotaPresentation {
  if (remainingPct == null || Number.isNaN(remainingPct)) {
    return emptyPresentation();
  }
  const barPct = clampPct(remainingPct);
  const label = formatRemainingPct(remainingPct, hasError);
  if (remainingPct <= 5.0) {
    return {
      tone: "critical",
      fillColor: COLOR_CRITICAL_FILL,
      textColor: COLOR_CRITICAL_TEXT,
      label,
      barPct,
    };
  }
  if (remainingPct <= 20.0) {
    return {
      tone: "amber",
      fillColor: COLOR_AMBER_FILL,
      textColor: COLOR_AMBER_TEXT,
      label,
      barPct,
    };
  }
  return {
    tone: "safe",
    fillColor: COLOR_SAFE,
    textColor: COLOR_INK_PRIMARY,
    label,
    barPct,
  };
}

export function agyWeeklyTone(
  remainingPct: number | null | undefined,
  hasError = false,
): QuotaPresentation {
  if (remainingPct == null || Number.isNaN(remainingPct)) {
    return emptyPresentation();
  }
  const barPct = clampPct(remainingPct);
  const label = formatRemainingPct(remainingPct, hasError);
  if (remainingPct <= 20.0) {
    return {
      tone: "amber",
      fillColor: COLOR_AMBER_FILL,
      textColor: COLOR_AMBER_TEXT,
      label,
      barPct,
    };
  }
  return {
    tone: "slate",
    fillColor: COLOR_SLATE,
    textColor: COLOR_INK_SECONDARY,
    label,
    barPct,
  };
}

export function getCodexRowStatus(
  account: CodexAccount,
  proxyConfig: Pick<ProxyConfig, "failoverRemainingPct">,
  proxyStatus: Pick<ProxyStatus, "state" | "servingAccountId">,
  nowMs = Date.now(),
): CodexRowStatus {
  if (account.state === "needs-login") {
    return {
      level: 1,
      kind: "needs-login",
      label: "Needs login",
      tone: "critical",
      poolDisabled: true,
      trayGlyph: "alert-red",
    };
  }

  if (account.weeklyLock?.enabled && account.weeklyLock.locked) {
    return {
      level: 2,
      kind: "weekly-lock",
      label: `Weekly lock ≤ ${account.weeklyLock.remainingThreshold}%`,
      tone: "amber",
      poolDisabled: true,
      trayGlyph: "lock",
    };
  }

  if (account.runtimeState === "coolingDown") {
    const parsedUntil = account.cooldownUntil ? Date.parse(account.cooldownUntil) : NaN;
    const remainingSeconds =
      Number.isFinite(parsedUntil) && Number.isFinite(nowMs)
        ? Math.max(1, Math.ceil((parsedUntil - nowMs) / 1000))
        : 60;
    return {
      level: 3,
      kind: "cooling-down",
      label: `Cooling ${remainingSeconds}s`,
      tone: "amber",
      poolDisabled: false,
      trayGlyph: "dot-amber",
    };
  }

  if (account.runtimeState === "errored") {
    return {
      level: 4,
      kind: "errored",
      label: "Temporary error",
      tone: "critical",
      poolDisabled: false,
      trayGlyph: "alert-amber",
    };
  }

  const fiveHourPct = account.quota?.fiveHour?.remainingPct ?? null;
  const belowFailover =
    fiveHourPct != null &&
    !Number.isNaN(fiveHourPct) &&
    fiveHourPct <= proxyConfig.failoverRemainingPct;

  if (account.state === "exhausted" || belowFailover) {
    const label =
      account.state === "exhausted" || fiveHourPct === 0 ? "Exhausted" : "Below threshold";
    return {
      level: 5,
      kind: "exhausted",
      label,
      tone: "critical",
      poolDisabled: false,
      trayGlyph: "dot-red",
    };
  }

  if (
    account.id === proxyStatus.servingAccountId &&
    proxyStatus.state === "running"
  ) {
    return {
      level: 6,
      kind: "serving",
      label: "✓ Serving live traffic",
      tone: "pine",
      poolDisabled: false,
      trayGlyph: "check-green",
    };
  }

  if (!account.poolEnabled) {
    return {
      level: 7,
      kind: "paused",
      label: "Paused from pool",
      tone: "muted",
      poolDisabled: false,
      trayGlyph: "dot-gray",
    };
  }

  const resetCreditsCount = account.quota?.resetCreditsAvailable ?? 0;
  if (fiveHourPct === 100.0 || resetCreditsCount > 0) {
    return {
      level: 8,
      kind: "standby",
      label: "Standby",
      tone: "muted",
      poolDisabled: false,
      trayGlyph: "dot-gray",
      resetCreditsCount: resetCreditsCount > 0 ? resetCreditsCount : undefined,
    };
  }

  return {
    level: 8,
    kind: "ready",
    label: "Ready",
    tone: "muted",
    poolDisabled: false,
    trayGlyph: "dot-gray",
  };
}

export function canPrimeNow(
  account: CodexAccount,
  proxyStatus: Pick<ProxyStatus, "servingAccountId">,
): boolean {
  return (
    account.quota?.primeAvailable === true &&
    account.state !== "needs-login" &&
    !(account.weeklyLock?.enabled === true && account.weeklyLock.locked) &&
    account.id !== proxyStatus.servingAccountId
  );
}

export function sortAntigravityAccounts(
  accounts: readonly AntigravityAccount[],
): AntigravityAccount[] {
  return [...accounts].sort((a, b) => {
    const ta = a.lastUsedAt ? Date.parse(a.lastUsedAt) : NaN;
    const tb = b.lastUsedAt ? Date.parse(b.lastUsedAt) : NaN;
    const aValid = Number.isFinite(ta);
    const bValid = Number.isFinite(tb);
    if (aValid && bValid && ta !== tb) {
      return tb - ta;
    }
    if (aValid !== bValid) {
      return aValid ? -1 : 1;
    }
    return a.email.localeCompare(b.email, "en", { sensitivity: "base" });
  });
}

export function formatQuotaTooltip(
  window: QuotaWindow | null | undefined,
  quotaError?: string | null,
): string {
  const parts: string[] = [];
  if (window?.remainingPct != null && !Number.isNaN(window.remainingPct)) {
    parts.push(`${window.remainingPct.toFixed(1)}% remaining`);
  } else {
    parts.push("Quota unavailable");
  }
  if (window?.resetAt) {
    const dt = new Date(window.resetAt);
    if (!Number.isNaN(dt.getTime())) {
      parts.push(`Resets ${dt.toLocaleString()}`);
    }
  }
  if (quotaError) {
    const safeError = redactSensitiveUiText(quotaError).trim();
    if (safeError) {
      parts.push(`Cached (${safeError})`);
    }
  }
  return parts.join(" · ");
}

export type AgyRowStatus = "needs-login" | "active" | "idle";

export function getAgyRowStatus(
  account: Pick<AntigravityAccount, "id" | "state">,
  activeAntigravityAccountId: string | null,
): AgyRowStatus {
  if (account.state === "needs-login") {
    return "needs-login";
  }
  if (account.id === activeAntigravityAccountId) {
    return "active";
  }
  return "idle";
}

function parseResetDiffParts(
  resetAt: string | null | undefined,
  nowMs: number,
): { expired: boolean; days: number; hours: number; mins: number } | null {
  if (!resetAt || !Number.isFinite(nowMs)) return null;
  const target = Date.parse(resetAt);
  if (!Number.isFinite(target)) return null;
  const diffSec = Math.floor((target - nowMs) / 1000);
  if (diffSec <= 0) {
    return { expired: true, days: 0, hours: 0, mins: 0 };
  }
  return {
    expired: false,
    days: Math.floor(diffSec / 86_400),
    hours: Math.floor((diffSec % 86_400) / 3600),
    mins: Math.floor((diffSec % 3600) / 60),
  };
}

export function formatResetCountdown(
  resetAt: string | null | undefined,
  nowMs = Date.now(),
): string {
  const parts = parseResetDiffParts(resetAt, nowMs);
  if (!parts) return "—";
  if (parts.expired) return "Resetting soon";
  if (parts.days > 0) return `Resets in ${parts.days}d ${parts.hours}h`;
  if (parts.hours > 0) return `Resets in ${parts.hours}h ${parts.mins}m`;
  return `Resets in ${Math.max(1, parts.mins)}m`;
}

export function formatCompactResetCountdown(
  window: QuotaWindow | null | undefined,
  options?: { showIdleWhenFull?: boolean; nowMs?: number },
): string {
  const nowMs = options?.nowMs ?? Date.now();
  const parts = parseResetDiffParts(window?.resetAt, nowMs);
  if (parts) {
    if (parts.expired) return "Soon";
    if (parts.days > 0) return `${parts.days}d ${parts.hours}h`;
    if (parts.hours > 0) return `${parts.hours}h ${parts.mins}m`;
    return `${Math.max(1, parts.mins)}m`;
  }
  if (options?.showIdleWhenFull && !window?.resetAt && window?.remainingPct === 100) {
    return "Idle";
  }
  return "—";
}

export function formatRelativeTime(
  iso: string | null | undefined,
  nowMs = Date.now(),
): string {
  if (!iso || !Number.isFinite(nowMs)) return "Never";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "Never";
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) return "Just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

export function getAgyBucket(
  account: AntigravityAccount,
  group: AntigravityBucketGroupId,
): AntigravityBucketGroup | null {
  return account.quota?.antigravityBuckets?.find((b) => b.group === group) ?? null;
}

export function getCodexClockTickIntervalMs(
  accountCount: number,
  hasCoolingAccount: boolean,
): number | null {
  if (!Number.isFinite(accountCount) || accountCount <= 0) return null;
  return hasCoolingAccount ? 1000 : 60_000;
}
